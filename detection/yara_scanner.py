from pathlib import Path
from typing import Dict, List
import yara

from config.settings import RULES_DIR


class YaraScanner:
    """Compiles YARA rules from rules/ and scans suspicious binaries/scripts on demand."""

    def __init__(self, rules_dir: Path = RULES_DIR):
        self.rules_dir = rules_dir
        self._scan_cache: Dict[str, List[str]] = {}
        self.rules = self._compile_rules()

    def _compile_rules(self):
        yar_files = {
            f.stem: str(f)
            for f in self.rules_dir.glob("*.yar")
            if f.is_file()
        }
        if not yar_files:
            return None
        return yara.compile(filepaths=yar_files)

    def scan_file(self, file_path: str) -> List[str]:
        if not self.rules or not file_path:
            return []
        if file_path in self._scan_cache:
            return self._scan_cache[file_path]

        target = Path(file_path)
        if not target.is_file():
            return []

        try:
            # Skip huge binaries (> 25 MB) to keep real-time scanning fast
            if target.stat().st_size > 25 * 1024 * 1024:
                self._scan_cache[file_path] = []
                return []

            matches = self.rules.match(str(target), timeout=5)
            matched_names = [m.rule for m in matches]
            self._scan_cache[file_path] = matched_names
            return matched_names
        except Exception:
            self._scan_cache[file_path] = []
            return []