# Keylogger Detection & Behavioral Analysis System

A modular, locally hosted defensive security platform for Windows that detects keystroke-logging activity through **behavioral telemetry correlation**, **on-demand YARA inspection**, and **MITRE ATT&CK mapping**, paired with an interactive **Streamlit SOC triage dashboard**.

## System Architecture

```text
[Windows Telemetry Sources]
 ├── Sysmon (Event IDs 1, 3, 11, 13) ──┐
 ├── Windows Security Log (ID 4698) ───┼──> [collectors/] ──> [SQLite DB]
 ├── Live Process & DLL Inspector ─────┤                          │
 └── Startup & %TEMP% File Monitor ────┘                          ▼
                                                         [detection/]
                                                   (Behavioral Correlation,
                                                    YARA Scanner & MITRE)
                                                                  │
                                                                  ▼
                                                         [dashboard/app.py]
                                                       (Streamlit SOC Triage)