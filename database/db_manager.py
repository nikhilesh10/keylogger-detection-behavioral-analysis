import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from config.settings import DB_PATH, SCHEMA_PATH


class DatabaseManager:
    def __init__(self, db_path: Path = DB_PATH):
        self.db_path = db_path
        self.init_db()

    @contextmanager
    def get_connection(self):
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_db(self) -> None:
        """Initialize database tables from schema.sql."""
        with open(SCHEMA_PATH, "r", encoding="utf-8") as f:
            schema_sql = f.read()
        with self.get_connection() as conn:
            conn.executescript(schema_sql)

    @staticmethod
    def _utc_now() -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    # --- EVENTS ---
    def insert_event(
        self,
        source: str,
        process_name: str,
        event_id: Optional[int] = None,
        process_id: Optional[int] = None,
        image_path: Optional[str] = None,
        command_line: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
        timestamp: Optional[str] = None,
    ) -> int:
        ts = timestamp or self._utc_now()
        details_json = json.dumps(details or {})
        with self.get_connection() as conn:
            cursor = conn.execute(
                """
                INSERT INTO events (timestamp, source, event_id, process_id, process_name, image_path, command_line, details)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (ts, source, event_id, process_id, process_name, image_path, command_line, details_json),
            )
            return cursor.lastrowid

    # --- PROCESS METADATA ---
    def upsert_process_metadata(
        self,
        process_id: int,
        process_name: str,
        image_path: str,
        sha256: Optional[str] = None,
        parent_process: Optional[str] = None,
        user_account: Optional[str] = None,
        has_user32_dll: bool = False,
        is_signed: bool = False,
    ) -> None:
        now = self._utc_now()
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO process_metadata (
                    process_id, process_name, image_path, sha256, parent_process,
                    user_account, has_user32_dll, is_signed, first_seen, last_seen
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(process_id, image_path) DO UPDATE SET
                    last_seen = excluded.last_seen,
                    sha256 = COALESCE(excluded.sha256, process_metadata.sha256),
                    has_user32_dll = MAX(process_metadata.has_user32_dll, excluded.has_user32_dll),
                    is_signed = MAX(process_metadata.is_signed, excluded.is_signed)
                """,
                (
                    process_id,
                    process_name,
                    image_path,
                    sha256,
                    parent_process,
                    user_account,
                    int(has_user32_dll),
                    int(is_signed),
                    now,
                    now,
                ),
            )

    # --- ALERTS ---
    def create_alert(
        self,
        severity: str,
        risk_score: int,
        process_name: str,
        indicators: List[str],
        mitre_techniques: List[str],
        process_id: Optional[int] = None,
        image_path: Optional[str] = None,
        sha256: Optional[str] = None,
        recommended_steps: Optional[str] = None,
    ) -> Optional[int]:
        # Skip if hash is allowlisted
        if sha256 and self.is_allowlisted(sha256):
            return None

        ts = self._utc_now()
        with self.get_connection() as conn:
            cursor = conn.execute(
                """
                INSERT INTO alerts (
                    timestamp, severity, risk_score, process_id, process_name,
                    image_path, sha256, mitre_techniques, indicators, recommended_steps
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    severity,
                    risk_score,
                    process_id,
                    process_name,
                    image_path,
                    sha256,
                    ", ".join(mitre_techniques),
                    json.dumps(indicators),
                    recommended_steps,
                ),
            )
            return cursor.lastrowid

    def get_alerts(self, status: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        query = "SELECT * FROM alerts"
        params: List[Any] = []
        if status:
            query += " WHERE status = ?"
            params.append(status)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)

        with self.get_connection() as conn:
            rows = conn.execute(query, params).fetchall()
            return [dict(row) for row in rows]

    def update_alert_status(self, alert_id: int, status: str, notes: Optional[str] = None) -> None:
        with self.get_connection() as conn:
            conn.execute(
                "UPDATE alerts SET status = ?, analyst_notes = COALESCE(?, analyst_notes) WHERE id = ?",
                (status, notes, alert_id),
            )

    # --- ALLOWLIST ---
    def add_to_allowlist(self, sha256: str, process_name: str, reason: str = "Analyst verified") -> None:
        with self.get_connection() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO allowlist (sha256, process_name, reason) VALUES (?, ?, ?)",
                (sha256.lower(), process_name, reason),
            )

    def is_allowlisted(self, sha256: str) -> bool:
        with self.get_connection() as conn:
            row = conn.execute(
                "SELECT 1 FROM allowlist WHERE sha256 = ?", (sha256.lower(),)
            ).fetchone()
            return row is not None