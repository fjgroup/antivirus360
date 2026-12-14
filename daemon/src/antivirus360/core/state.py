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
CREATE TABLE IF NOT EXISTS whitelist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    site TEXT NOT NULL DEFAULT '',
    path TEXT NOT NULL,
    sha256 TEXT,
    rule_ids TEXT NOT NULL DEFAULT '[]',
    note TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_whitelist_site ON whitelist(site, path);
CREATE TABLE IF NOT EXISTS hash_blacklist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256 TEXT NOT NULL UNIQUE,
    size INTEGER NOT NULL DEFAULT 0,
    path TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);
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
            # Migración: la tabla hash_blacklist añadió 'size' después.
            columns = {
                row[1] for row in self._connection.execute("PRAGMA table_info(hash_blacklist)")
            }
            if "size" not in columns:
                self._connection.execute(
                    "ALTER TABLE hash_blacklist ADD COLUMN size INTEGER NOT NULL DEFAULT 0"
                )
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
        """Registra un incidente; si ya existe uno idéntico (sitio+ruta+reglas) lo actualiza."""
        normalized = sorted(rule_ids)
        with self._lock:
            rows = self._connection.execute(
                "SELECT id, rule_ids FROM incidents WHERE site = ? AND path = ? ORDER BY id DESC",
                (site, path),
            ).fetchall()
            for row in rows:
                try:
                    existing = json.loads(row["rule_ids"])
                except (TypeError, json.JSONDecodeError):
                    continue
                if sorted(str(rule) for rule in existing) == normalized:
                    self._connection.execute(
                        "UPDATE incidents SET action = ?, severity = ?, created_at = ? WHERE id = ?",
                        (action, severity, time.time(), row["id"]),
                    )
                    self._connection.commit()
                    return int(row["id"])
            cursor = self._connection.execute(
                "INSERT INTO incidents (site, path, action, severity, rule_ids, incident_uuid, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (site, path, action, severity, json.dumps(rule_ids), incident_uuid, time.time()),
            )
            self._connection.commit()
            return int(cursor.lastrowid or 0)

    def clear_incidents(self, path: str, site: str = "") -> int:
        """Elimina los incidentes de una ruta (tras una limpieza correcta)."""
        with self._lock:
            cursor = self._connection.execute(
                "DELETE FROM incidents WHERE path = ? AND site = ?", (path, site)
            )
            self._connection.commit()
            return int(cursor.rowcount or 0)

    # -- hash blacklist (aprendizaje) --------------------------------------
    def add_hash(self, sha256: str, path: str = "", note: str = "", size: int = 0) -> int:
        with self._lock:
            self._connection.execute(
                "INSERT INTO hash_blacklist (sha256, size, path, note, created_at) "
                "VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(sha256) DO UPDATE SET size = excluded.size, "
                "path = excluded.path, note = excluded.note",
                (sha256, size, path, note, time.time()),
            )
            self._connection.commit()
            row = self._connection.execute(
                "SELECT id FROM hash_blacklist WHERE sha256 = ?", (sha256,)
            ).fetchone()
            return int(row["id"]) if row else 0

    def list_hashes(self, limit: int = 200) -> list[dict[str, Any]]:
        rows = self._connection.execute(
            "SELECT * FROM hash_blacklist ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(row) for row in rows]

    def remove_hash(self, row_id: int) -> bool:
        with self._lock:
            cursor = self._connection.execute(
                "DELETE FROM hash_blacklist WHERE id = ?", (row_id,)
            )
            self._connection.commit()
            return bool(cursor.rowcount)

    def hashes(self) -> set[str]:
        rows = self._connection.execute("SELECT sha256 FROM hash_blacklist").fetchall()
        return {row["sha256"] for row in rows}

    def hash_sizes(self) -> set[int]:
        """Tamaños aprendidos: pre-filtro barato antes de leer un archivo saltado."""
        rows = self._connection.execute(
            "SELECT DISTINCT size FROM hash_blacklist WHERE size > 0"
        ).fetchall()
        return {int(row["size"]) for row in rows}

    # -- whitelist ---------------------------------------------------------
    def add_whitelist(
        self,
        *,
        path: str,
        site: str = "",
        sha256: str | None = None,
        rule_ids: list[str] | None = None,
        note: str = "",
    ) -> dict[str, Any]:
        with self._lock:
            cursor = self._connection.execute(
                "INSERT INTO whitelist (site, path, sha256, rule_ids, note, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (site, path, sha256, json.dumps(rule_ids or []), note, time.time()),
            )
            self._connection.commit()
            row_id = int(cursor.lastrowid or 0)
        return {
            "id": row_id,
            "site": site,
            "path": path,
            "sha256": sha256,
            "rule_ids": rule_ids or [],
            "note": note,
        }

    def list_whitelist(self, site: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        if site:
            rows = self._connection.execute(
                "SELECT * FROM whitelist WHERE site = ? ORDER BY created_at DESC LIMIT ?",
                (site, limit),
            ).fetchall()
        else:
            rows = self._connection.execute(
                "SELECT * FROM whitelist ORDER BY created_at DESC LIMIT ?", (limit,)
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

    def remove_whitelist(self, row_id: int, site: str | None = None) -> bool:
        with self._lock:
            if site:
                row = self._connection.execute(
                    "SELECT path FROM whitelist WHERE id = ? AND site = ?", (row_id, site)
                ).fetchone()
            else:
                row = self._connection.execute(
                    "SELECT path FROM whitelist WHERE id = ?", (row_id,)
                ).fetchone()
            if row is None:
                return False
            self._connection.execute("DELETE FROM whitelist WHERE id = ?", (row_id,))
            # El veredicto cacheado pudo quedar suprimido: se invalida para re-escanear.
            self._connection.execute("DELETE FROM file_cache WHERE path = ?", (row["path"],))
            self._connection.commit()
            return True

    def is_whitelisted(self, path: str, sha256: str, rule_id: str) -> bool:
        """True when path+content (or path alone) and rule_id match a whitelist entry."""
        rows = self._connection.execute(
            "SELECT sha256, rule_ids FROM whitelist WHERE path = ?", (path,)
        ).fetchall()
        for row in rows:
            if row["sha256"] and row["sha256"] != sha256:
                continue
            try:
                rules = json.loads(row["rule_ids"])
            except (TypeError, json.JSONDecodeError):
                rules = []
            if not rules or rule_id in rules:
                return True
        return False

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
