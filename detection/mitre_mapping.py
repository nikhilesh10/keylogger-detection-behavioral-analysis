from typing import Dict, List, Tuple

INDICATOR_METADATA: Dict[str, Dict[str, str]] = {
    "USER32_CONTEXT_LOADED": {
        "technique": "T1056.001 - Input Capture: Keylogging (Weak Context)",
        "step": "Note that user32.dll is loaded by most GUI processes; corroborate with hooking APIs, path anomalies, or persistence before escalating.",
    },
    "SUSPICIOUS_EXECUTION_PATH": {
        "technique": "T1204.002 - User Execution: Malicious File",
        "step": "Check file origin (Zone.Identifier / Mark-of-the-Web) and parent process tree for binaries executing out of %TEMP% or %APPDATA%.",
    },
    "UNSIGNED_BINARY": {
        "technique": "T1036 - Masquerading",
        "step": "Compute SHA-256 hash, check reputation in VirusTotal, and verify whether the publisher is a legitimate internal or vendor tool.",
    },
    "YARA_KEYLOGGER_MATCH": {
        "technique": "T1056.001 - Input Capture: Keylogging",
        "step": "Quarantine or suspend the process immediately and statically inspect extracted strings/imports for keystroke capture routines.",
    },
    "REGISTRY_PERSISTENCE": {
        "technique": "T1547.001 - Boot or Logon Autostart Execution: Registry Run Keys",
        "step": "Inspect HKCU/HKLM Run and RunOnce registry keys (Sysmon Event ID 13) and remove unauthorized startup entries.",
    },
    "STARTUP_FOLDER_DROP": {
        "technique": "T1547.001 - Boot or Logon Autostart Execution: Startup Folder",
        "step": "Review newly created files/shortcuts in Windows Startup directories and trace the creator process.",
    },
    "SCHEDULED_TASK_PERSISTENCE": {
        "technique": "T1053.005 - Scheduled Task/Job: Scheduled Task",
        "step": "Audit Task Scheduler (Security Event ID 4698) for tasks launching scripts or binaries from user-writable folders.",
    },
    "SUSPICIOUS_LOG_FILE_WRITE": {
        "technique": "T1074.001 - Data Staged: Local Data Staging",
        "step": "Inspect newly created .log/.txt/.dat files in %TEMP% or %APPDATA% for captured keystroke buffers or window titles.",
    },
    "SUSPICIOUS_OUTBOUND_CONNECTION": {
        "technique": "T1041 - Exfiltration Over C2 Channel",
        "step": "Review destination IP, port, and process identity in Sysmon Event ID 3; check reputation before blocking at the host firewall.",
    },
}


def map_indicators(indicators: List[str]) -> Tuple[List[str], str]:
    """Returns deduplicated MITRE ATT&CK techniques and numbered investigation steps."""
    techniques: List[str] = []
    steps: List[str] = []

    for idx, code in enumerate(indicators, start=1):
        meta = INDICATOR_METADATA.get(code)
        if not meta:
            continue
        if meta["technique"] not in techniques:
            techniques.append(meta["technique"])
        steps.append(f"{idx}. {meta['step']}")

    if not techniques:
        techniques.append("T1056.001 - Input Capture: Keylogging")
    if not steps:
        steps.append("1. Review process command line, parent process, and network connections for anomalous behavior.")

    return techniques, "\n".join(steps)