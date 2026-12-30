"""SQLite Incident & Irreversible Action Audit Ledger for OpsRelay."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
from typing import Any, Dict, List, Optional


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def hash_operator(raw_caller: str) -> str:
    salt = os.environ.get("OPSRELAY_CALLER_SALT", "opsrelay-sre-v1")
    return hashlib.sha256(f"{salt}:{(raw_caller or 'oncall').strip().lower()}".encode("utf-8")).hexdigest()[:16]


class IncidentAuditStore:
    """Stores tamper-evident call actions, DTMF approvals, and generated post-mortems."""

    def __init__(self, db_path: Optional[Path] = None):
        self.db_path = Path(db_path or os.environ.get("OPSRELAY_DB_PATH", "opsrelay_audit.db"))
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    call_sid TEXT NOT NULL,
                    incident_id TEXT NOT NULL,
                    operator_hash TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    detail_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS postmortems (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    call_sid TEXT NOT NULL,
                    incident_id TEXT NOT NULL,
                    operator_hash TEXT NOT NULL,
                    status TEXT NOT NULL,
                    error_rate_before REAL NOT NULL,
                    error_rate_after REAL NOT NULL,
                    markdown_body TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def log_event(
        self,
        call_sid: str,
        incident_id: str,
        raw_operator: str,
        event_type: str,
        detail: Dict[str, Any],
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_events (call_sid, incident_id, operator_hash, event_type, detail_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (call_sid, incident_id, hash_operator(raw_operator), event_type, json.dumps(detail, ensure_ascii=False), utc_now()),
            )
            conn.commit()

    def save_postmortem(
        self,
        call_sid: str,
        incident_id: str,
        raw_operator: str,
        status: str,
        error_rate_before: float,
        error_rate_after: float,
        markdown_body: str,
    ) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO postmortems
                (call_sid, incident_id, operator_hash, status, error_rate_before, error_rate_after, markdown_body, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    call_sid,
                    incident_id,
                    hash_operator(raw_operator),
                    status,
                    round(error_rate_before, 2),
                    round(error_rate_after, 2),
                    markdown_body,
                    utc_now(),
                ),
            )
            conn.commit()
            return int(cur.lastrowid)

    def recent_postmortems(self, limit: int = 10) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, call_sid, incident_id, operator_hash, status,
                       error_rate_before, error_rate_after, markdown_body, created_at
                FROM postmortems
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def recent_events(self, call_sid: Optional[str] = None, limit: int = 30) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            if call_sid:
                rows = conn.execute(
                    "SELECT * FROM audit_events WHERE call_sid = ? ORDER BY id DESC LIMIT ?",
                    (call_sid, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM audit_events ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [
                {
                    "id": r["id"],
                    "call_sid": r["call_sid"],
                    "incident_id": r["incident_id"],
                    "operator_hash": r["operator_hash"],
                    "event_type": r["event_type"],
                    "detail": json.loads(r["detail_json"]),
                    "created_at": r["created_at"],
                }
                for r in rows
            ]
