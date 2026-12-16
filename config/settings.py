import os
from pathlib import Path

# Base project directory
BASE_DIR = Path(__file__).resolve().parent.parent

# Database settings
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)
DB_PATH = DATA_DIR / "keylogger_detection.db"
SCHEMA_PATH = BASE_DIR / "database" / "schema.sql"

# YARA rules directory
RULES_DIR = BASE_DIR / "rules"

# Windows Event Log channels
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
SECURITY_CHANNEL = "Security"

# Monitored Windows Startup & Temp paths for File Integrity Monitoring
MONITORED_PATHS = [
    os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
    os.path.expandvars(r"%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
    os.path.expandvars(r"%TEMP%"),
]

# Risk Scoring Thresholds
RISK_THRESHOLDS = {
    "LOW": 25,
    "MEDIUM": 50,
    "HIGH": 75,
    "CRITICAL": 90,
}

# Collector polling interval (seconds)
POLL_INTERVAL = 3