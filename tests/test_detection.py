def run_offline_verification() -> None:
    """Runs deterministic offline checks with real assertions."""
    from detection.behavioral_analyzer import BehavioralAnalyzer
    from detection.yara_scanner import YaraScanner

    class _MemoryDB:
        def __init__(self):
            self.alerts = []

        def insert_event(self, **kwargs):
            pass

        def create_alert(self, **kwargs):
            self.alerts.append(kwargs)
            return len(self.alerts)

        def is_allowlisted(self, sha256):
            return False

    db = _MemoryDB()
    analyzer = BehavioralAnalyzer(db=db, yara_scanner=YaraScanner())

    # 1. Benign signed system process must not alert
    benign = [{
        "process_id": 1001,
        "process_name": "notepad.exe",
        "image_path": r"C:\Windows\System32\notepad.exe",
        "command_line": "notepad.exe",
        "sha256": "benign01",
        "has_user32_dll": True,
        "is_signed": True,
    }]
    assert analyzer.evaluate_processes(benign) == 0, "Benign system process triggered an alert"

    # 2. Correlated suspicious indicators must alert with expected severity
    analyzer.ingest_telemetry_event({
        "source": "Sysmon",
        "event_id": 13,
        "process_id": 99999,
        "details": {"TargetObject": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\TestKL"},
    })
    suspicious = [{
        "process_id": 99999,
        "process_name": "python.exe",
        "image_path": r"C:\Users\Test\AppData\Local\Temp\test_kl.exe",
        "command_line": r"python.exe C:\Users\Test\AppData\Local\Temp\test_kl.py",
        "sha256": "susp01",
        "has_user32_dll": True,
        "is_signed": False,
    }]
    created = analyzer.evaluate_processes(suspicious)
    assert created == 1, f"Expected 1 alert for suspicious process, got {created}"
    assert db.alerts[0]["risk_score"] >= 75, f"Expected HIGH/CRITICAL score, got {db.alerts[0]['risk_score']}"
    assert db.alerts[0]["severity"] in ("HIGH", "CRITICAL")