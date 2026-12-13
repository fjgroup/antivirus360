"""SQLite state: scan cache and incident log (WAL mode)."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS file_cache (
    path TEXT PRIMARY KEY,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL,
    rules_version TEXT NOT NULL,
    verdict TEXT NOT NULL,
    findings INTEGER NOT NULL DEFAULT 0,
    scanned_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    site TEXT NOT NULL DEFAULT '',
    path TEXT NOT NULL,
    action TEXT NOT NULL,
    severity TEXT NOT NULL,
    rule_ids TEXT NOT NULL DEFAULT '[]',
    incident_uuid TEXT,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incidents_site ON incidents(site, created_at);
"""


class StateStore:
    def __init__(self, path: str | Path = "/var/lib/antivirus360/state.db") -> None:
        target = str(path)
        if target != ":memory:":
            Path(target).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._connection = sqlite3.connect(target, check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        with self._lock:
            self._connection.execute("PRAGMA journal_mode=WAL")
            self._connection.execute("PRAGMA synchronous=NORMAL")
            self._connection.executescript(SCHEMA)
            self._connection.commit()

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    # -- scan cache --------------------------------------------------------
    def get_cached(self, path: str, sha256: str, rules_version: str) -> dict[str, Any] | None:
        row = self._connection.execute(
            "SELECT verdict, findings FROM file_cache "
            "WHERE path = ? AND sha256 = ? AND rules_version = ?",
            (path, sha256, rules_version),
        ).fetchone()
        return dict(row) if row else None

    def put_cache(
        self,
        path: str,
        sha256: str,
        size: int,
        mtime_ns: int,
        rules_version: str,
        verdict: str,
        findings: int,
    ) -> None:
        with self._lock:
            self._connection.execute(
                "INSERT INTO file_cache "
                "(path, sha256, size, mtime_ns, rules_version, verdict, findings, scanned_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(path) DO UPDATE SET sha256=excluded.sha256, size=excluded.size, "
                "mtime_ns=excluded.mtime_ns, rules_version=excluded.rules_version, "
                "verdict=excluded.verdict, findings=excluded.findings, scanned_at=excluded.scanned_at",
                (path, sha256, size, mtime_ns, rules_version, verdict, findings, time.time()),
            )
            self._connection.commit()

    # -- incidents ---------------------------------------------------------
    def record_incident(
        self,
        *,
        path: str,
        action: str,
        severity: str,
        rule_ids: list[str],
        site: str = "",
        incident_uuid: str | None = None,
    ) -> int:
        with self._lock:
            cursor = self._connection.execute(
                "INSERT INTO incidents (site, path, action, severity, rule_ids, incident_uuid, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (site, path, action, severity, json.dumps(rule_ids), incident_uuid, time.time()),
            )
            self._connection.commit()
            return int(cursor.lastrowid or 0)

    def list_incidents(self, site: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        if site:
            rows = self._connection.execute(
                "SELECT * FROM incidents WHERE site = ? ORDER BY created_at DESC LIMIT ?",
                (site, limit),
            ).fetchall()
        else:
            rows = self._connection.execute(
                "SELECT * FROM incidents ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            try:
                item["rule_ids"] = json.loads(item["rule_ids"])
            except (TypeError, json.JSONDecodeError):
                item["rule_ids"] = []
            out.append(item)
        return out
