import ctypes
from ctypes import wintypes
import hashlib
from pathlib import Path
from typing import Any, Dict, List, Optional
import psutil

from database.db_manager import DatabaseManager


class ProcessMonitor:
    """Inspects live processes for input-hooking capabilities, signatures, and metadata."""

    def __init__(self, db: DatabaseManager):
        self.db = db
        self._hash_cache: Dict[str, str] = {}
        self._sig_cache: Dict[str, bool] = {}

    def get_sha256(self, file_path: str) -> Optional[str]:
        if not file_path:
            return None
        if file_path in self._hash_cache:
            return self._hash_cache[file_path]
        try:
            p = Path(file_path)
            if not p.is_file():
                return None
            h = hashlib.sha256()
            with open(p, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
            digest = h.hexdigest()
            self._hash_cache[file_path] = digest
            return digest
        except (PermissionError, OSError):
            return None

    def is_file_signed(self, file_path: str) -> bool:
        """Checks Windows Authenticode signature via WinVerifyTrust."""
        if not file_path:
            return False
        if file_path in self._sig_cache:
            return self._sig_cache[file_path]
        try:
            class WINTRUST_FILE_INFO(ctypes.Structure):
                _fields_ = [
                    ("cbStruct", wintypes.DWORD),
                    ("pcwszFilePath", wintypes.LPCWSTR),
                    ("hFile", wintypes.HANDLE),
                    ("pgKnownSubject", ctypes.c_void_p),
                ]

            class WINTRUST_DATA(ctypes.Structure):
                _fields_ = [
                    ("cbStruct", wintypes.DWORD),
                    ("pPolicyCallbackData", ctypes.c_void_p),
                    ("pSIPClientData", ctypes.c_void_p),
                    ("dwUIChoice", wintypes.DWORD),
                    ("fdwRevocationChecks", wintypes.DWORD),
                    ("dwUnionChoice", wintypes.DWORD),
                    ("pFile", ctypes.POINTER(WINTRUST_FILE_INFO)),
                    ("dwStateAction", wintypes.DWORD),
                    ("hWVTStateData", wintypes.HANDLE),
                    ("pwszURLReference", wintypes.LPCWSTR),
                    ("dwProvFlags", wintypes.DWORD),
                    ("dwUIContext", wintypes.DWORD),
                ]

            class GUID(ctypes.Structure):
                _fields_ = [
                    ("Data1", wintypes.DWORD),
                    ("Data2", wintypes.WORD),
                    ("Data3", wintypes.WORD),
                    ("Data4", wintypes.BYTE * 8),
                ]

            # WINTRUST_ACTION_GENERIC_VERIFY_V2
            policy_guid = GUID(
                0x00AAC56B, 0xCD44, 0x11D0,
                (wintypes.BYTE * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE)
            )

            file_info = WINTRUST_FILE_INFO(
                cbStruct=ctypes.sizeof(WINTRUST_FILE_INFO),
                pcwszFilePath=file_path,
                hFile=None,
                pgKnownSubject=None,
            )
            trust_data = WINTRUST_DATA(
                cbStruct=ctypes.sizeof(WINTRUST_DATA),
                pPolicyCallbackData=None,
                pSIPClientData=None,
                dwUIChoice=2,           # WTD_UI_NONE
                fdwRevocationChecks=0,  # WTD_REVOKE_NONE (fast offline check)
                dwUnionChoice=1,        # WTD_CHOICE_FILE
                pFile=ctypes.pointer(file_info),
                dwStateAction=0,
                hWVTStateData=None,
                pwszURLReference=None,
                dwProvFlags=0x00000080, # WTD_CACHE_ONLY_URL_RETRIEVAL
                dwUIContext=0,
            )

            wintrust = ctypes.windll.wintrust
            result = wintrust.WinVerifyTrust(None, ctypes.byref(policy_guid), ctypes.byref(trust_data))
            signed = (result == 0)
            self._sig_cache[file_path] = signed
            return signed
        except Exception:
            self._sig_cache[file_path] = False
            return False

    def scan_running_processes(self) -> List[Dict[str, Any]]:
        """Scans active processes, inspects loaded DLLs, and updates SQLite metadata."""
        snapshots = []
        attrs = ["pid", "name", "exe", "cmdline", "username", "ppid"]

        for proc in psutil.process_iter(attrs=attrs):
            try:
                info = proc.info
                pid = info["pid"]
                name = info["name"] or "unknown"
                exe_path = info["exe"] or ""
                if not exe_path:
                    continue

                # Inspect loaded DLLs for user32.dll (used by SetWindowsHookEx / GetAsyncKeyState)
                has_user32 = False
                try:
                    for dll in proc.memory_maps():
                        if dll.path and dll.path.lower().endswith("user32.dll"):
                            has_user32 = True
                            break
                except (psutil.AccessDenied, psutil.NoSuchProcess):
                    pass

                sha256 = self.get_sha256(exe_path)
                signed = self.is_file_signed(exe_path)

                parent_name = None
                if info.get("ppid"):
                    try:
                        parent_name = psutil.Process(info["ppid"]).name()
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass

                self.db.upsert_process_metadata(
                    process_id=pid,
                    process_name=name,
                    image_path=exe_path,
                    sha256=sha256,
                    parent_process=parent_name,
                    user_account=info.get("username"),
                    has_user32_dll=has_user32,
                    is_signed=signed,
                )

                snapshots.append({
                    "process_id": pid,
                    "process_name": name,
                    "image_path": exe_path,
                    "command_line": " ".join(info.get("cmdline") or []),
                    "parent_process": parent_name,
                    "user_account": info.get("username"),
                    "sha256": sha256,
                    "has_user32_dll": has_user32,
                    "is_signed": signed,
                })
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        return snapshots
