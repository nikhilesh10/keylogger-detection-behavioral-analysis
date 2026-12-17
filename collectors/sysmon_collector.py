import json
from pathlib import Path
import xml.etree.ElementTree as ET
from typing import Any, Callable, Dict, List, Optional
import win32evtlog

from config.settings import SECURITY_CHANNEL, SYSMON_CHANNEL
from database.db_manager import DatabaseManager


TARGET_SYSMON_IDS = {1, 3, 11, 13}  # 1: ProcessCreate, 3: NetworkConnect, 11: FileCreate, 13: RegistryValueSet
TARGET_SECURITY_IDS = {4698}        # 4698: Scheduled Task Created
BATCH_SIZE = 100
DEFAULT_CHECKPOINT_PATH = Path("data") / "event_checkpoints.json"


class WindowsEventCollector:
    """Reads new Sysmon and Windows Security events with pagination and persistent checkpointing."""

    def __init__(
        self,
        db: DatabaseManager,
        checkpoint_path: Path = DEFAULT_CHECKPOINT_PATH,
        evt_query_fn: Optional[Callable[..., Any]] = None,
        evt_next_fn: Optional[Callable[..., Any]] = None,
        evt_render_fn: Optional[Callable[..., Any]] = None,
    ):
        self.db = db
        self.checkpoint_path = Path(checkpoint_path)
        self._evt_query = evt_query_fn or win32evtlog.EvtQuery
        self._evt_next = evt_next_fn or win32evtlog.EvtNext
        self._evt_render = evt_render_fn or win32evtlog.EvtRender
        self._last_record_ids: Dict[str, int] = self._load_checkpoints()

    def _load_checkpoints(self) -> Dict[str, int]:
        if not self.checkpoint_path.is_file():
            return {}
        try:
            data = json.loads(self.checkpoint_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {str(k): int(v) for k, v in data.items()}
        except (OSError, ValueError, TypeError):
            pass
        return {}

    def _save_checkpoints(self) -> None:
        try:
            self.checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
            self.checkpoint_path.write_text(
                json.dumps(self._last_record_ids, indent=2),
                encoding="utf-8",
            )
        except OSError:
            pass

    @staticmethod
    def _parse_event_xml(xml_str: str) -> Dict[str, Any]:
        root = ET.fromstring(xml_str)
        ns = {"ns": "http://schemas.microsoft.com/win/2004/08/events/event"}

        system = root.find("ns:System", ns)
        event_id = int(system.find("ns:EventID", ns).text)
        record_id = int(system.find("ns:EventRecordID", ns).text)
        time_created = system.find("ns:TimeCreated", ns).attrib.get("SystemTime", "")

        event_data: Dict[str, str] = {}
        data_node = root.find("ns:EventData", ns)
        if data_node is not None:
            for item in data_node.findall("ns:Data", ns):
                name = item.attrib.get("Name")
                if name:
                    event_data[name] = item.text or ""

        return {
            "event_id": event_id,
            "record_id": record_id,
            "timestamp": time_created,
            "data": event_data,
        }

    def _baseline_channel(self, channel: str) -> Optional[int]:
        """Reads only the newest EventRecordID on first run so old history isn't flooded."""
        try:
            query = self._evt_query(
                channel,
                win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection,
                "*",
            )
            events = self._evt_next(query, 1)
            if not events:
                return 0
            xml_str = self._evt_render(events[0], win32evtlog.EvtRenderEventXml)
            parsed = self._parse_event_xml(xml_str)
            return parsed["record_id"]
        except Exception:
            return None

    def _poll_channel(self, channel: str, target_ids: set, source_label: str) -> List[Dict[str, Any]]:
        collected: List[Dict[str, Any]] = []

        if channel not in self._last_record_ids:
            baseline = self._baseline_channel(channel)
            if baseline is None:
                return collected
            self._last_record_ids[channel] = baseline
            self._save_checkpoints()
            return collected

        last_seen = self._last_record_ids[channel]
        xpath = f"*[System[EventRecordID > {last_seen}]]"

        try:
            query = self._evt_query(
                channel,
                win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryForwardDirection,
                xpath,
            )
        except Exception:
            return collected

        newest_record_id = last_seen
        insert_failed = False

        try:
            while not insert_failed:
                events = self._evt_next(query, BATCH_SIZE)
                if not events:
                    break

                for evt in events:
                    xml_str = self._evt_render(evt, win32evtlog.EvtRenderEventXml)
                    parsed = self._parse_event_xml(xml_str)
                    rec_id = parsed["record_id"]
                    ev_id = parsed["event_id"]

                    if ev_id not in target_ids:
                        newest_record_id = max(newest_record_id, rec_id)
                        continue

                    data = parsed["data"]
                    pid_raw = data.get("ProcessId") or data.get("NewProcessId")
                    pid = int(pid_raw, 0) if pid_raw else None
                    image = data.get("Image") or data.get("NewProcessName") or ""

                    if source_label == "SecurityLog" and ev_id == 4698:
                        task_name = data.get("TaskName") or "ScheduledTask"
                        proc_name = task_name.split("\\")[-1]
                        cmd = ""
                    else:
                        proc_name = image.split("\\")[-1] if image else data.get("SubjectUserName", "unknown")
                        cmd = data.get("CommandLine", "")

                    normalized = {
                        "timestamp": parsed["timestamp"],
                        "source": source_label,
                        "event_id": ev_id,
                        "process_id": pid,
                        "process_name": proc_name,
                        "image_path": image,
                        "command_line": cmd,
                        "details": data,
                    }

                    try:
                        self.db.insert_event(**normalized)
                    except Exception:
                        # Stop before advancing checkpoint so this event is retried next poll
                        insert_failed = True
                        break

                    collected.append(normalized)
                    newest_record_id = max(newest_record_id, rec_id)
        finally:
            if newest_record_id > last_seen:
                self._last_record_ids[channel] = newest_record_id
                self._save_checkpoints()

        return collected

    def collect_all(self) -> List[Dict[str, Any]]:
        events = []
        events.extend(self._poll_channel(SYSMON_CHANNEL, TARGET_SYSMON_IDS, "Sysmon"))
        events.extend(self._poll_channel(SECURITY_CHANNEL, TARGET_SECURITY_IDS, "SecurityLog"))
        return events