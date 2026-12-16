"""SQLite persistence layer for CyberShield AI scan history, statistics, and feedback."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Dict, Iterator, List, Optional


class DatabaseManager:
    """Manages SQLite schema initialization and CRUD operations."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self.init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def init_db(self) -> None:
        """Create required SQLite tables if they do not yet exist."""
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_type TEXT NOT NULL,
                    content_preview TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    risk_level TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    result_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS contacts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    email TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    message TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )

    def save_scan(
        self,
        scan_type: str,
        content_preview: str,
        risk_score: int,
        risk_level: str,
        summary: str,
        result_payload: dict,
    ) -> int:
        """Insert a scan record and return its new row ID."""
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        payload_with_meta = dict(result_payload)
        payload_with_meta["content_preview"] = content_preview
        payload_with_meta["created_at"] = timestamp

        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO scans (scan_type, content_preview, risk_score, risk_level, summary, result_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_type,
                    content_preview,
                    risk_score,
                    risk_level,
                    summary,
                    json.dumps(payload_with_meta),
                    timestamp,
                ),
            )
            return int(cursor.lastrowid)

    def list_scans(self, limit: int = 50) -> List[Dict]:
        """Return recent scan history entries without exposing oversized raw payloads."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, scan_type, content_preview, risk_score, risk_level, summary, created_at
                FROM scans
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(row) for row in rows]

    def get_scan(self, scan_id: int) -> Optional[Dict]:
        """Return a single full scan record including parsed result_json."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT id, scan_type, content_preview, risk_score, risk_level, summary, result_json, created_at
                FROM scans
                WHERE id = ?
                """,
                (scan_id,),
            ).fetchone()
            if not row:
                return None
            record = dict(row)
            record["result"] = json.loads(record.pop("result_json"))
            return record

    def delete_scan(self, scan_id: int) -> bool:
        """Delete a single scan record; return True if a row was deleted."""
        with self._connect() as conn:
            cursor = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            return cursor.rowcount > 0

    def clear_scans(self) -> int:
        """Delete all scan history records; return number of deleted rows."""
        with self._connect() as conn:
            cursor = conn.execute("DELETE FROM scans")
            return int(cursor.rowcount)

    def save_contact(self, name: str, email: str, subject: str, message: str) -> int:
        """Persist a contact/feedback submission."""
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO contacts (name, email, subject, message, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (name, email, subject, message, timestamp),
            )
            return int(cursor.lastrowid)

    def get_stats(self) -> Dict[str, int]:
        """Compute live platform scan statistics from SQLite."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_scans,
                    COALESCE(SUM(CASE WHEN risk_level = 'HIGH RISK' THEN 1 ELSE 0 END), 0) AS high_risk_detected,
                    COALESCE(SUM(CASE WHEN risk_level = 'MEDIUM RISK' THEN 1 ELSE 0 END), 0) AS medium_risk_detected,
                    COALESCE(SUM(CASE WHEN risk_level = 'LOW RISK' THEN 1 ELSE 0 END), 0) AS low_risk_detected,
                    COALESCE(SUM(CASE WHEN scan_type = 'url' THEN 1 ELSE 0 END), 0) AS urls_scanned,
                    COALESCE(SUM(CASE WHEN scan_type = 'apk' THEN 1 ELSE 0 END), 0) AS apks_inspected
                FROM scans
                """
            ).fetchone()
            return dict(row) if row else {
                "total_scans": 0,
                "high_risk_detected": 0,
                "medium_risk_detected": 0,
                "low_risk_detected": 0,
                "urls_scanned": 0,
                "apks_inspected": 0,
            }
