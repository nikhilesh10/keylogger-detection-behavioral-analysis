import xml.etree.ElementTree as ET
from typing import Any, Dict, List
import win32evtlog

from config.settings import SECURITY_CHANNEL, SYSMON_CHANNEL
from database.db_manager import DatabaseManager


TARGET_SYSMON_IDS = {1, 3, 11, 13}  # 1: ProcessCreate, 3: NetworkConnect, 11: FileCreate, 13: RegistryValueSet
TARGET_SECURITY_IDS = {4698}        # 4698: Scheduled Task Created


class WindowsEventCollector:
    """Reads new Sysmon and Windows Security events using win32evtlog."""

    def __init__(self, db: DatabaseManager):
        self.db = db
        self._last_record_ids: Dict[str, int] = {}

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

    def _poll_channel(self, channel: str, target_ids: set, source_label: str) -> List[Dict[str, Any]]:
        collected: List[Dict[str, Any]] = []
        try:
            query = win32evtlog.EvtQuery(
                channel,
                win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection,
                "*",
            )
        except Exception:
            # Channel missing (e.g., Sysmon not installed) or insufficient privileges
            return collected

        last_seen = self._last_record_ids.get(channel, 0)
        newest_record_id = last_seen

        try:
            events = win32evtlog.EvtNext(query, 50)
            for evt in events:
                xml_str = win32evtlog.EvtRender(evt, win32evtlog.EvtRenderEventXml)
                parsed = self._parse_event_xml(xml_str)
                rec_id = parsed["record_id"]

                if rec_id > newest_record_id:
                    newest_record_id = rec_id

                # On first run, baseline current record ID so we don't flood old history
                if last_seen == 0:
                    continue

                if rec_id <= last_seen:
                    break

                ev_id = parsed["event_id"]
                if ev_id not in target_ids:
                    continue

                data = parsed["data"]
                pid_raw = data.get("ProcessId") or data.get("NewProcessId")
                pid = int(pid_raw, 0) if pid_raw else None
                image = data.get("Image") or data.get("NewProcessName") or ""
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

                self.db.insert_event(**normalized)
                collected.append(normalized)
        finally:
            if newest_record_id > last_seen:
                self._last_record_ids[channel] = newest_record_id

        return collected

    def collect_all(self) -> List[Dict[str, Any]]:
        events = []
        events.extend(self._poll_channel(SYSMON_CHANNEL, TARGET_SYSMON_IDS, "Sysmon"))
        events.extend(self._poll_channel(SECURITY_CHANNEL, TARGET_SECURITY_IDS, "SecurityLog"))
        return events