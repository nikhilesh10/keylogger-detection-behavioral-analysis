from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Set

from config.settings import RISK_THRESHOLDS
from database.db_manager import DatabaseManager
from detection.mitre_mapping import map_indicators
from detection.yara_scanner import YaraScanner


SUSPICIOUS_PATH_FRAGMENTS = (
    "\\appdata\\local\\temp",
    "\\appdata\\roaming",
    "\\appdata\\local\\",
    "\\users\\public",
    "\\programdata\\",
)

# Trusted Windows system directories to reduce noise from OS components
TRUSTED_PATH_PREFIXES = (
    "c:\\windows\\system32",
    "c:\\windows\\syswow64",
    "c:\\windows\\winsxs",
    "c:\\program files\\",
    "c:\\program files (x86)\\",
)

INDICATOR_WEIGHTS: Dict[str, int] = {
    "USER32_HOOK_CAPABLE": 20,
    "SUSPICIOUS_EXECUTION_PATH": 25,
    "UNSIGNED_BINARY": 15,
    "YARA_KEYLOGGER_MATCH": 45,
    "REGISTRY_PERSISTENCE": 30,
    "STARTUP_FOLDER_DROP": 35,
    "SCHEDULED_TASK_PERSISTENCE": 30,
    "SUSPICIOUS_LOG_FILE_WRITE": 25,
    "OUTBOUND_C2_CONNECTION": 25,
}


class BehavioralAnalyzer:
    """Correlates process telemetry, Windows Event Logs, FIM events, and YARA hits."""

    def __init__(self, db: DatabaseManager, yara_scanner: YaraScanner):
        self.db = db
        self.yara_scanner = yara_scanner
        self._pid_indicators: Dict[int, Set[str]] = defaultdict(set)
        self._alerted_signatures: Set[str] = set()

    @staticmethod
    def _classify_severity(score: int) -> str:
        if score >= RISK_THRESHOLDS["CRITICAL"]:
            return "CRITICAL"
        if score >= RISK_THRESHOLDS["HIGH"]:
            return "HIGH"
        if score >= RISK_THRESHOLDS["MEDIUM"]:
            return "MEDIUM"
        return "LOW"

    def ingest_telemetry_event(self, event: Dict[str, Any]) -> None:
        """Maps Sysmon, Security Log, and FileMonitor events to behavioral indicators per PID."""
        source = event.get("source")
        ev_id = event.get("event_id")
        pid = event.get("process_id")
        details = event.get("details") or {}

        if source == "Sysmon" and pid:
            if ev_id == 13:  # RegistryValueSet
                target_obj = details.get("TargetObject", "").lower()
                if "\\currentversion\\run" in target_obj:
                    self._pid_indicators[pid].add("REGISTRY_PERSISTENCE")

            elif ev_id == 11:  # FileCreate
                target_file = details.get("TargetFilename", "").lower()
                if "\\startup\\" in target_file:
                    self._pid_indicators[pid].add("STARTUP_FOLDER_DROP")
                elif any(target_file.endswith(ext) for ext in (".log", ".txt", ".dat", ".bin")) and (
                    "\\temp\\" in target_file or "\\appdata\\" in target_file
                ):
                    self._pid_indicators[pid].add("SUSPICIOUS_LOG_FILE_WRITE")

            elif ev_id == 3:  # NetworkConnect
                dest_ip = details.get("DestinationIp", "")
                if dest_ip and not dest_ip.startswith(("127.", "::1")):
                    self._pid_indicators[pid].add("OUTBOUND_C2_CONNECTION")

        elif source == "SecurityLog" and ev_id == 4698 and pid:
            self._pid_indicators[pid].add("SCHEDULED_TASK_PERSISTENCE")

        elif source == "FileMonitor":
            if details.get("is_startup_folder"):
                file_path = event.get("image_path", "")
                yara_hits = self.yara_scanner.scan_file(file_path)
                indicators = ["STARTUP_FOLDER_DROP"]
                if yara_hits:
                    indicators.append("YARA_KEYLOGGER_MATCH")
                score = sum(INDICATOR_WEIGHTS[i] for i in indicators)
                techniques, steps = map_indicators(indicators)
                sig_key = f"FIM:{file_path}:{','.join(sorted(indicators))}"
                if sig_key not in self._alerted_signatures:
                    self._alerted_signatures.add(sig_key)
                    self.db.create_alert(
                        severity=self._classify_severity(score),
                        risk_score=score,
                        process_name=Path(file_path).name,
                        image_path=file_path,
                        indicators=[f"{i} ({', '.join(yara_hits)})" if i == "YARA_KEYLOGGER_MATCH" else i for i in indicators],
                        mitre_techniques=techniques,
                        recommended_steps=steps,
                    )

    def evaluate_processes(self, processes: List[Dict[str, Any]]) -> int:
        """Scores active processes using correlated indicators and creates alerts above MEDIUM threshold."""
        alerts_created = 0

        for proc in processes:
            pid = proc["process_id"]
            exe_path = proc.get("image_path") or ""
            exe_lower = exe_path.lower()
            sha256 = proc.get("sha256")

            if sha256 and self.db.is_allowlisted(sha256):
                continue

            indicators = set(self._pid_indicators.get(pid, set()))

            is_trusted_dir = any(exe_lower.startswith(prefix) for prefix in TRUSTED_PATH_PREFIXES)
            is_suspicious_dir = any(frag in exe_lower for frag in SUSPICIOUS_PATH_FRAGMENTS)

            if is_suspicious_dir:
                indicators.add("SUSPICIOUS_EXECUTION_PATH")

            if not proc.get("is_signed") and not is_trusted_dir:
                indicators.add("UNSIGNED_BINARY")

            if proc.get("has_user32_dll") and not is_trusted_dir:
                indicators.add("USER32_HOOK_CAPABLE")

            # Run YARA scan only when at least one behavioral/path flag is already raised
            yara_hits: List[str] = []
            if indicators and not is_trusted_dir:
                yara_hits = self.yara_scanner.scan_file(exe_path)
                if yara_hits:
                    indicators.add("YARA_KEYLOGGER_MATCH")

                # Also scan Python script target if running via python.exe / pythonw.exe
                cmd = proc.get("command_line", "")
                if proc["process_name"].lower() in ("python.exe", "pythonw.exe") and cmd:
                    for token in cmd.split():
                        clean_tok = token.strip('"').strip("'")
                        if clean_tok.lower().endswith((".py", ".pyw")) and Path(clean_tok).is_file():
                            script_hits = self.yara_scanner.scan_file(clean_tok)
                            if script_hits:
                                yara_hits.extend(script_hits)
                                indicators.add("YARA_KEYLOGGER_MATCH")

            score = sum(INDICATOR_WEIGHTS.get(ind, 10) for ind in indicators)

            # Require correlated evidence (score >= MEDIUM threshold and at least 2 indicators, or a direct YARA hit)
            if score >= RISK_THRESHOLDS["MEDIUM"] and (len(indicators) >= 2 or "YARA_KEYLOGGER_MATCH" in indicators):
                sorted_inds = sorted(indicators)
                dedup_key = f"{pid}:{exe_lower}:{','.join(sorted_inds)}"
                if dedup_key in self._alerted_signatures:
                    continue

                self._alerted_signatures.add(dedup_key)
                techniques, steps = map_indicators(sorted_inds)

                formatted_inds = [
                    f"YARA_KEYLOGGER_MATCH ({', '.join(set(yara_hits))})" if i == "YARA_KEYLOGGER_MATCH" else i
                    for i in sorted_inds
                ]

                alert_id = self.db.create_alert(
                    severity=self._classify_severity(score),
                    risk_score=score,
                    process_id=pid,
                    process_name=proc["process_name"],
                    image_path=exe_path,
                    sha256=sha256,
                    indicators=formatted_inds,
                    mitre_techniques=techniques,
                    recommended_steps=steps,
                )
                if alert_id:
                    alerts_created += 1

        return alerts_created