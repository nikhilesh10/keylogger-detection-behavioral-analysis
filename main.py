import time
from config.settings import POLL_INTERVAL
from database.db_manager import DatabaseManager
from collectors.process_monitor import ProcessMonitor
from collectors.sysmon_collector import WindowsEventCollector
from collectors.file_monitor import FileMonitor
from detection.yara_scanner import YaraScanner
from detection.behavioral_analyzer import BehavioralAnalyzer


def run_engine() -> None:
    print("[*] Initializing Keylogger Detection & Behavioral Analysis Engine...")
    db = DatabaseManager()
    yara_scanner = YaraScanner()
    analyzer = BehavioralAnalyzer(db=db, yara_scanner=yara_scanner)

    process_monitor = ProcessMonitor(db=db)
    event_collector = WindowsEventCollector(db=db)
    file_monitor = FileMonitor(db=db, on_event_callback=analyzer.ingest_telemetry_event)

    file_monitor.start()
    print("[+] File Integrity Monitor started on Startup & %TEMP% directories.")
    print(f"[+] Polling processes and Windows Event Logs every {POLL_INTERVAL}s (Press Ctrl+C to stop)...\n")

    try:
        while True:
            # 1. Collect Sysmon & Security Event Logs
            new_events = event_collector.collect_all()
            for ev in new_events:
                analyzer.ingest_telemetry_event(ev)

            # 2. Scan active processes and DLLs
            active_procs = process_monitor.scan_running_processes()

            # 3. Correlate indicators and generate alerts
            new_alerts = analyzer.evaluate_processes(active_procs)
            if new_alerts > 0:
                print(f"[!] ALERT: {new_alerts} new suspicious behavior alert(s) logged to SQLite!")

            time.sleep(POLL_INTERVAL)
    except KeyboardInterrupt:
        print("\n[*] Stopping detection engine...")
    finally:
        file_monitor.stop()
        print("[+] Shutdown complete.")


if __name__ == "__main__":
    run_engine()