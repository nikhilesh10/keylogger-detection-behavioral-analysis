import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from collectors.sysmon_collector import WindowsEventCollector
from detection.behavioral_analyzer import BehavioralAnalyzer
from detection.yara_scanner import YaraScanner


class FakeDB:
    """Isolated in-memory database double for deterministic unit tests."""

    def __init__(self, allowlisted: set | None = None):
        self.events: List[Dict[str, Any]] = []
        self.alerts: List[Dict[str, Any]] = []
        self.allowlisted = set(allowlisted or set())

    def insert_event(self, **kwargs) -> None:
        self.events.append(kwargs)

    def create_alert(self, **kwargs) -> int:
        self.alerts.append(kwargs)
        return len(self.alerts)

    def is_allowlisted(self, sha256: str) -> bool:
        return sha256 in self.allowlisted


class FakeYaraScanner:
    def __init__(self, hits: Dict[str, List[str]] | None = None):
        self.hits = hits or {}

    def scan_file(self, file_path: str) -> List[str]:
        return self.hits.get(file_path, [])


def test_benign_process_no_alert():
    db = FakeDB()
    analyzer = BehavioralAnalyzer(db=db, yara_scanner=FakeYaraScanner())
    benign = [{
        "process_id": 1001,
        "process_name": "notepad.exe",
        "image_path": r"C:\Windows\System32\notepad.exe",
        "command_line": "notepad.exe",
        "sha256": "abc123",
        "has_user32_dll": True,
        "is_signed": True,
    }]
    assert analyzer.evaluate_processes(benign) == 0
    assert db.alerts == []


def test_user32_alone_does_not_alert():
    db = FakeDB()
    analyzer = BehavioralAnalyzer(db=db, yara_scanner=FakeYaraScanner())
    gui_app = [{
        "process_id": 2002,
        "process_name": "custom_gui.exe",
        "image_path": r"D:\Apps\custom_gui.exe",
        "command_line": "custom_gui.exe",
        "sha256": "def456",
        "has_user32_dll": True,
        "is_signed": False,
    }]
    assert analyzer.evaluate_processes(gui_app) == 0
    assert db.alerts == []


def test_ordinary_outbound_https_not_flagged_as_c2():
    db = FakeDB()
    analyzer = BehavioralAnalyzer(db=db, yara_scanner=FakeYaraScanner())
    analyzer.ingest_telemetry_event({
        "source": "Sysmon",
        "event_id": 3,
        "process_id": 3003,
        "image_path": r"C:\Program Files\Browser\browser.exe",
        "details": {"DestinationIp": "93.184.216.34", "DestinationPort": "443"},
    })
    assert "SUSPICIOUS_OUTBOUND_CONNECTION" not in analyzer._pid_indicators[3003]


def test_known_bad_ip_and_suspicious_path_flagged():
    db = FakeDB()
    analyzer = BehavioralAnalyzer(
        db=db,
        yara_scanner=FakeYaraScanner(),
        known_bad_ips={"203.0.113.55"},
    )
    analyzer.ingest_telemetry_event({
        "source": "Sysmon",
        "event_id": 3,
        "process_id": 3004,
        "image_path": r"C:\Users\Test\AppData\Local\Temp\agent.exe",
        "details": {"DestinationIp": "203.0.113.55", "DestinationPort": "443"},
    })
    proc = [{
        "process_id": 3004,
        "process_name": "agent.exe",
        "image_path": r"C:\Users\Test\AppData\Local\Temp\agent.exe",
        "command_line": "agent.exe",
        "sha256": "badip01",
        "has_user32_dll": True,
        "is_signed": False,
    }]
    assert analyzer.evaluate_processes(proc) == 1
    alert = db.alerts[0]
    assert alert["risk_score"] == 60  # 25 + 15 + 15 + 5
    assert alert["severity"] == "MEDIUM"


def test_suspicious_keylogger_classification_and_score():
    db = FakeDB()
    sim_path = r"C:\Users\Test\AppData\Local\Temp\kl.py"
    scanner = FakeYaraScanner(hits={sim_path: ["Python_Keylogger_Libraries"]})
    analyzer = BehavioralAnalyzer(db=db, yara_scanner=scanner)

    analyzer.ingest_telemetry_event({
        "source": "Sysmon",
        "event_id": 13,
        "process_id": 4004,
        "details": {"TargetObject": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\KL"},
    })
    proc = [{
        "process_id": 4004,
        "process_name": "python.exe",
        "image_path": sim_path,
        "command_line": f"python.exe {sim_path}",
        "sha256": "susp01",
        "has_user32_dll": True,
        "is_signed": False,
    }]
    assert analyzer.evaluate_processes(proc) == 1
    alert = db.alerts[0]
    assert alert["risk_score"] == 120  # 45 + 30 + 25 + 15 + 5
    assert alert["severity"] == "CRITICAL"


def test_false_positive_allowlist_and_explorer():
    db = FakeDB(allowlisted={"trustedhash"})
    analyzer = BehavioralAnalyzer(db=db, yara_scanner=FakeYaraScanner())
    procs = [
        {
            "process_id": 5001,
            "process_name": "tool.exe",
            "image_path": r"C:\Users\Test\AppData\Local\Temp\tool.exe",
            "command_line": "tool.exe",
            "sha256": "trustedhash",
            "has_user32_dll": True,
            "is_signed": False,
        },
        {
            "process_id": 5002,
            "process_name": "explorer.exe",
            "image_path": r"C:\Windows\explorer.exe",
            "command_line": "explorer.exe",
            "sha256": "explorerhash",
            "has_user32_dll": True,
            "is_signed": False,
        },
    ]
    assert analyzer.evaluate_processes(procs) == 0
    assert db.alerts == []


def test_scheduled_task_4698_without_pid():
    db = FakeDB()
    analyzer = BehavioralAnalyzer(db=db, yara_scanner=FakeYaraScanner())
    analyzer.ingest_telemetry_event({
        "source": "SecurityLog",
        "event_id": 4698,
        "process_id": None,
        "process_name": "StealthUpdater",
        "details": {
            "TaskName": r"\StealthUpdater",
            "TaskContent": r"<Command>powershell.exe</Command><Arguments>C:\Users\Test\AppData\Local\Temp\run.ps1</Arguments>",
        },
    })
    assert len(db.alerts) == 1
    assert db.alerts[0]["process_id"] is None
    assert db.alerts[0]["risk_score"] == 55  # 30 + 25


def test_yara_scanner_matches_real_rules(tmp_path):
    scanner = YaraScanner()
    sample = tmp_path / "sample.py"
    sample.write_text('import pynput.keyboard\n# WH_KEYBOARD_LL SetWindowsHookEx\n', encoding="utf-8")
    matches = scanner.scan_file(str(sample))
    assert "Python_Keylogger_Libraries" in matches


def test_sysmon_xml_parsing():
    xml = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <EventID>13</EventID>
        <EventRecordID>1050</EventRecordID>
        <TimeCreated SystemTime="2026-12-17T05:00:00.000Z" />
      </System>
      <EventData>
        <Data Name="ProcessId">777</Data>
        <Data Name="TargetObject">HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Demo</Data>
      </EventData>
    </Event>"""
    parsed = WindowsEventCollector._parse_event_xml(xml)
    assert parsed["event_id"] == 13
    assert parsed["record_id"] == 1050
    assert parsed["data"]["ProcessId"] == "777"


def test_event_collection_continuity_and_checkpointing(tmp_path):
    def make_event_xml(rec_id: int) -> str:
        return f"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System>
            <EventID>1</EventID>
            <EventRecordID>{rec_id}</EventRecordID>
            <TimeCreated SystemTime="2026-12-17T05:00:00.000Z" />
          </System>
          <EventData>
            <Data Name="ProcessId">{rec_id}</Data>
            <Data Name="Image">C:\\Temp\\app_{rec_id}.exe</Data>
          </EventData>
        </Event>"""

    # Simulate 125 events arriving across two EvtNext pages (100 + 25)
    all_xml = [make_event_xml(i) for i in range(11, 136)]
    state = {"idx": 0}

    def fake_query(channel, flags, xpath):
        return (channel, xpath)

    def fake_next(query, count):
        start = state["idx"]
        chunk = all_xml[start:start + count]
        state["idx"] += len(chunk)
        return chunk

    def fake_render(evt, flag):
        return evt

    checkpoint_file = tmp_path / "checkpoints.json"
    checkpoint_file.write_text(
        '{"Microsoft-Windows-Sysmon/Operational": 10}',
        encoding="utf-8",
    )

    db = FakeDB()
    collector = WindowsEventCollector(
        db=db,
        checkpoint_path=checkpoint_file,
        evt_query_fn=fake_query,
        evt_next_fn=fake_next,
        evt_render_fn=fake_render,
    )

    events = collector._poll_channel("Microsoft-Windows-Sysmon/Operational", {1}, "Sysmon")
    assert len(events) == 125
    assert collector._last_record_ids["Microsoft-Windows-Sysmon/Operational"] == 135
    assert '"Microsoft-Windows-Sysmon/Operational": 135' in checkpoint_file.read_text(encoding="utf-8")


def test_routine_scheduled_task_no_alert():
    db = FakeDB()
    analyzer = BehavioralAnalyzer(db=db, yara_scanner=FakeYaraScanner())
    analyzer.ingest_telemetry_event({
        "source": "SecurityLog",
        "event_id": 4698,
        "process_id": None,
        "process_name": "VendorUpdater",
        "details": {
            "TaskName": r"\VendorUpdater",
            "TaskContent": r"<Command>C:\Program Files\Vendor\updater.exe</Command>",
        },
    })
    assert db.alerts == []


def test_duplicate_event_no_duplicate_alert():
    db = FakeDB()
    analyzer = BehavioralAnalyzer(db=db, yara_scanner=FakeYaraScanner())
    event = {
        "source": "SecurityLog",
        "event_id": 4698,
        "process_id": None,
        "process_name": "StealthUpdater",
        "details": {
            "TaskName": r"\StealthUpdater",
            "TaskContent": r"<Command>powershell.exe</Command><Arguments>C:\Users\Test\AppData\Local\Temp\run.ps1</Arguments>",
        },
    }
    analyzer.ingest_telemetry_event(event)
    analyzer.ingest_telemetry_event(event)
    assert len(db.alerts) == 1


def test_event_insert_failure_does_not_skip_checkpoint(tmp_path):
    class FailingDB(FakeDB):
        def insert_event(self, **kwargs) -> None:
            if kwargs.get("process_id") == 12:
                raise RuntimeError("Simulated SQLite write failure")
            super().insert_event(**kwargs)

    def make_xml(rec_id: int) -> str:
        return f"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System>
            <EventID>1</EventID>
            <EventRecordID>{rec_id}</EventRecordID>
            <TimeCreated SystemTime="2026-12-17T05:00:00.000Z" />
          </System>
          <EventData>
            <Data Name="ProcessId">{rec_id}</Data>
            <Data Name="Image">C:\\Temp\\app_{rec_id}.exe</Data>
          </EventData>
        </Event>"""

    all_xml = [make_xml(11), make_xml(12), make_xml(13)]
    state = {"idx": 0}

    def fake_next(query, count):
        chunk = all_xml[state["idx"]:state["idx"] + count]
        state["idx"] += len(chunk)
        return chunk

    checkpoint_file = tmp_path / "checkpoints.json"
    checkpoint_file.write_text('{"Microsoft-Windows-Sysmon/Operational": 10}', encoding="utf-8")

    db = FailingDB()
    collector = WindowsEventCollector(
        db=db,
        checkpoint_path=checkpoint_file,
        evt_query_fn=lambda ch, fl, xp: (ch, xp),
        evt_next_fn=fake_next,
        evt_render_fn=lambda evt, flag: evt,
    )

    events = collector._poll_channel("Microsoft-Windows-Sysmon/Operational", {1}, "Sysmon")
    assert len(events) == 1  # Only record 11 succeeded
    assert collector._last_record_ids["Microsoft-Windows-Sysmon/Operational"] == 11
    assert '"Microsoft-Windows-Sysmon/Operational": 11' in checkpoint_file.read_text(encoding="utf-8")