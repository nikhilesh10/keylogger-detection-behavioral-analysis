from collections import defaultdict
import ipaddress
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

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

# Trusted Windows system directories (including C:\Windows\ for explorer.exe)
TRUSTED_PATH_PREFIXES = (
    "c:\\windows\\system32",
    "c:\\windows\\syswow64",
    "c:\\windows\\winsxs",
    "c:\\windows\\explorer.exe",
    "c:\\program files\\",
    "c:\\program files (x86)\\",
)

COMMON_BENIGN_PORTS = {53, 80, 123, 443}
SUSPICIOUS_TASK_KEYWORDS = ("powershell", "pwsh", "cmd.exe", "wscript", "cscript", "mshta", "python")

INDICATOR_WEIGHTS: Dict[str, int] = {
    "USER32_CONTEXT_LOADED": 5,           # Weak contextual signal only
    "SUSPICIOUS_EXECUTION_PATH": 25,
    "UNSIGNED_BINARY": 15,
    "YARA_KEYLOGGER_MATCH": 45,
    "REGISTRY_PERSISTENCE": 30,
    "STARTUP_FOLDER_DROP": 35,
    "SCHEDULED_TASK_PERSISTENCE": 30,
    "SUSPICIOUS_LOG_FILE_WRITE": 25,
    "SUSPICIOUS_OUTBOUND_CONNECTION": 15, # Contextual, not confirmed C2
}

WEAK_INDICATORS = {"USER32_CONTEXT_LOADED"}


class BehavioralAnalyzer:
    """Correlates process telemetry, Windows Event Logs, FIM events, and YARA hits."""

    def __init__(
        self,
        db: DatabaseManager,
        yara_scanner: YaraScanner,
        known_bad_ips: Optional[Set[str]] = None,
    ):
        self.db = db
        self.yara_scanner = yara_scanner
        self.known_bad_ips: Set[str] = set(known_bad_ips or set())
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

    def _is_suspicious_connection(self, dest_ip: str, dest_port: Optional[int], image_path: str) -> bool:
        """Evaluates network context instead of treating all outbound traffic as C2."""
        if not dest_ip:
            return False

        if dest_ip in self.known_bad_ips:
            return True

        try:
            ip_obj = ipaddress.ip_address(dest_ip)
            if (
                ip_obj.is_loopback
                or ip_obj.is_private
                or ip_obj.is_link_local
                or ip_obj.is_multicast
                or ip_obj.is_reserved
            ):
                return False
        except ValueError:
            return False

        img_lower = (image_path or "").lower()
        is_suspicious_path = any(frag in img_lower for frag in SUSPICIOUS_PATH_FRAGMENTS)
        is_unusual_port = dest_port is not None and dest_port not in COMMON_BENIGN_PORTS

        # Require suspicious execution path OR a non-standard port before flagging
        return is_suspicious_path or is_unusual_port

    def _handle_scheduled_task_event(self, event: Dict[str, Any]) -> None:
        """Correlates Security Event ID 4698 using TaskName/TaskContent (no PID required)."""
        details = event.get("details") or {}
        task_name = details.get("TaskName") or event.get("process_name") or "ScheduledTask"
        task_content = (details.get("TaskContent") or "").lower()

        indicators = ["SCHEDULED_TASK_PERSISTENCE"]
        has_suspicious_path = any(frag in task_content for frag in SUSPICIOUS_PATH_FRAGMENTS)
        has_suspicious_exec = any(kw in task_content for kw in SUSPICIOUS_TASK_KEYWORDS)

        if has_suspicious_path:
            indicators.append("SUSPICIOUS_EXECUTION_PATH")

        # Ignore routine vendor/OS tasks unless they target user-writable paths or script hosts
        if not (has_suspicious_path or has_suspicious_exec):
            return

        sorted_inds = sorted(indicators)
        sig_key = f"TASK:{task_name.lower()}:{','.join(sorted_inds)}"
        if sig_key in self._alerted_signatures:
            return

        score = sum(INDICATOR_WEIGHTS.get(i, 10) for i in sorted_inds)
        if score < RISK_THRESHOLDS["MEDIUM"] and not has_suspicious_path:
            return

        self._alerted_signatures.add(sig_key)
        techniques, steps = map_indicators(sorted_inds)
        self.db.create_alert(
            severity=self._classify_severity(score),
            risk_score=score,
            process_id=None,
            process_name=task_name.split("\\")[-1],
            image_path=task_name,
            indicators=sorted_inds,
            mitre_techniques=techniques,
            recommended_steps=steps,
        )

    def ingest_telemetry_event(self, event: Dict[str, Any]) -> None:
        """Maps Sysmon, Security Log, and FileMonitor events to behavioral indicators."""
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
                port_raw = details.get("DestinationPort")
                dest_port = int(port_raw) if port_raw and str(port_raw).isdigit() else None
                image_path = event.get("image_path") or details.get("Image", "")
                if self._is_suspicious_connection(dest_ip, dest_port, image_path):
                    self._pid_indicators[pid].add("SUSPICIOUS_OUTBOUND_CONNECTION")

        elif source == "SecurityLog" and ev_id == 4698:
            self._handle_scheduled_task_event(event)

        elif source == "FileMonitor" and details.get("is_startup_folder"):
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
                    indicators=[
                        f"{i} ({', '.join(yara_hits)})" if i == "YARA_KEYLOGGER_MATCH" else i
                        for i in indicators
                    ],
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
                indicators.add("USER32_CONTEXT_LOADED")

            strong_indicators = indicators - WEAK_INDICATORS

            # Only invoke YARA when a non-weak indicator is raised outside trusted OS dirs
            yara_hits: List[str] = []
            if strong_indicators and not is_trusted_dir:
                yara_hits = self.yara_scanner.scan_file(exe_path)
                if yara_hits:
                    indicators.add("YARA_KEYLOGGER_MATCH")
                    strong_indicators.add("YARA_KEYLOGGER_MATCH")

                cmd = proc.get("command_line", "")
                if proc["process_name"].lower() in ("python.exe", "pythonw.exe") and cmd:
                    for token in cmd.split():
                        clean_tok = token.strip('"').strip("'")
                        if clean_tok.lower().endswith((".py", ".pyw")) and Path(clean_tok).is_file():
                            script_hits = self.yara_scanner.scan_file(clean_tok)
                            if script_hits:
                                yara_hits.extend(script_hits)
                                indicators.add("YARA_KEYLOGGER_MATCH")
                                strong_indicators.add("YARA_KEYLOGGER_MATCH")

            score = sum(INDICATOR_WEIGHTS.get(ind, 10) for ind in indicators)

            # Never alert on weak contextual signals alone; require score >= MEDIUM and strong corroboration
            if score >= RISK_THRESHOLDS["MEDIUM"] and (
                len(strong_indicators) >= 2 or "YARA_KEYLOGGER_MATCH" in strong_indicators
            ):
                sorted_inds = sorted(indicators)
                dedup_key = f"{pid}:{exe_lower}:{','.join(sorted_inds)}"
                if dedup_key in self._alerted_signatures:
                    continue

                self._alerted_signatures.add(dedup_key)
                techniques, steps = map_indicators(sorted_inds)

                formatted_inds = [
                    f"YARA_KEYLOGGER_MATCH ({', '.join(sorted(set(yara_hits)))})"
                    if i == "YARA_KEYLOGGER_MATCH"
                    else i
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