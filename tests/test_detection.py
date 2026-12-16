import ctypes
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from database.db_manager import DatabaseManager
from detection.behavioral_analyzer import BehavioralAnalyzer
from detection.yara_scanner import YaraScanner


SIMULATED_PAYLOAD = '''import ctypes
import os
import time

# Benign strings matching keylogger detection rules (does NOT capture any keystrokes)
SIGNATURE_MARKER_1 = "pynput.keyboard"
SIGNATURE_MARKER_2 = "WH_KEYBOARD_LL"
SIGNATURE_MARKER_3 = "SetWindowsHookEx"

# Load user32.dll into process memory
user32 = ctypes.windll.user32

# Write a harmless dummy log file in %TEMP%
log_path = os.path.join(os.environ["TEMP"], "sim_keystrokes_dummy.log")
with open(log_path, "w", encoding="utf-8") as f:
    f.write("[SIMULATION] Benign test entry - no real keys logged.\\n")

time.sleep(8)
'''


def run_live_simulation() -> None:
    """Spawns a harmless benign process in %TEMP% so main.py detects and alerts on it."""
    temp_dir = Path(os.environ["TEMP"])
    sim_script = temp_dir / "benign_keylogger_sim.py"
    dummy_log = temp_dir / "sim_keystrokes_dummy.log"

    print(f"[*] Writing harmless simulator script to: {sim_script}")
    sim_script.write_text(SIMULATED_PAYLOAD, encoding="utf-8")

    print("[*] Launching simulator process (Make sure main.py is running in another terminal!)...")
    proc = subprocess.Popen([sys.executable, str(sim_script)])
    try:
        proc.wait(timeout=12)
    finally:
        if sim_script.exists():
            sim_script.unlink()
        if dummy_log.exists():
            dummy_log.unlink()
        print("[+] Simulation complete and temporary files cleaned up.")


def run_unit_verification() -> None:
    """Runs an offline correlation check against BehavioralAnalyzer and verifies SQLite alert creation."""
    db = DatabaseManager()
    scanner = YaraScanner()
    analyzer = BehavioralAnalyzer(db=db, yara_scanner=scanner)

    temp_script = Path(os.environ["TEMP"]) / "unit_test_sim.py"
    temp_script.write_text(SIMULATED_PAYLOAD, encoding="utf-8")

    try:
        # Simulate Sysmon Event 13 (Registry Run key persistence) for fake PID 99999
        analyzer.ingest_telemetry_event({
            "source": "Sysmon",
            "event_id": 13,
            "process_id": 99999,
            "details": {"TargetObject": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater"},
        })

        # Simulate active process running from %TEMP% with user32.dll loaded
        mock_process = [{
            "process_id": 99999,
            "process_name": "python.exe",
            "image_path": str(temp_script),
            "command_line": f'python.exe "{temp_script}"',
            "sha256": None,
            "has_user32_dll": True,
            "is_signed": False,
        }]

        created = analyzer.evaluate_processes(mock_process)
        print(f"[+] Unit test complete. Alerts generated: {created}")
    finally:
        if temp_script.exists():
            temp_script.unlink()


if __name__ == "__main__":
    if "--live" in sys.argv:
        run_live_simulation()
    else:
        run_unit_verification()