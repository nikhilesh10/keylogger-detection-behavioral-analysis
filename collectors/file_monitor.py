import os
from pathlib import Path
from typing import Callable, Dict, Any, Optional
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler, FileSystemEvent

from config.settings import MONITORED_PATHS
from database.db_manager import DatabaseManager


SUSPICIOUS_EXTENSIONS = {".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".py", ".pyw", ".scr", ".lnk"}
LOG_EXTENSIONS = {".log", ".txt", ".dat", ".bin", ".tmp"}


class _FIMHandler(FileSystemEventHandler):
    def __init__(self, db: DatabaseManager, on_event_callback: Optional[Callable[[Dict[str, Any]], None]] = None):
        self.db = db
        self.on_event_callback = on_event_callback

    def _handle(self, event: FileSystemEvent, action: str) -> None:
        if event.is_directory:
            return
        file_path = event.src_path
        ext = Path(file_path).suffix.lower()
        is_startup = "startup" in file_path.lower()

        # Only log Startup folder changes, dropped binaries/scripts, or potential keystroke dump files in Temp
        if not (is_startup or ext in SUSPICIOUS_EXTENSIONS or ext in LOG_EXTENSIONS):
            return

        details = {
            "action": action,
            "file_path": file_path,
            "extension": ext,
            "is_startup_folder": is_startup,
        }

        self.db.insert_event(
            source="FileMonitor",
            process_name="filesystem",
            image_path=file_path,
            details=details,
        )

        if self.on_event_callback:
            self.on_event_callback({
                "source": "FileMonitor",
                "process_name": Path(file_path).name,
                "image_path": file_path,
                "details": details,
            })

    def on_created(self, event: FileSystemEvent) -> None:
        self._handle(event, "CREATED")

    def on_modified(self, event: FileSystemEvent) -> None:
        self._handle(event, "MODIFIED")


class FileMonitor:
    """Watches Startup folders and %TEMP% for persistence drops and keystroke log files."""

    def __init__(self, db: DatabaseManager, on_event_callback: Optional[Callable[[Dict[str, Any]], None]] = None):
        self.db = db
        self.observer = Observer()
        self.handler = _FIMHandler(db, on_event_callback)

    def start(self) -> None:
        for path_str in MONITORED_PATHS:
            if os.path.isdir(path_str):
                self.observer.schedule(self.handler, path_str, recursive=False)
        self.observer.start()

    def stop(self) -> None:
        self.observer.stop()
        self.observer.join(timeout=5)