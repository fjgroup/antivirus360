"""SQLite state: scan cache and incident log (WAL mode)."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable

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
    engine TEXT NOT NULL DEFAULT 'a360',
    sha256 TEXT NOT NULL DEFAULT '',
    run_id TEXT NOT NULL DEFAULT '',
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
CREATE TABLE IF NOT EXISTS comparisons (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    created_at REAL NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    site TEXT NOT NULL DEFAULT '',
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL DEFAULT '',
    antivirus360 INTEGER NOT NULL DEFAULT 0,
    clamav INTEGER NOT NULL DEFAULT 0,
    our_rules TEXT NOT NULL DEFAULT '[]',
    clamav_detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_comparisons_run ON comparisons(run_id, id);
CREATE INDEX IF NOT EXISTS idx_comparisons_created ON comparisons(created_at);
CREATE TABLE IF NOT EXISTS waf_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL UNIQUE,
    source TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    ip TEXT NOT NULL DEFAULT '',
    site TEXT NOT NULL DEFAULT '',
    uri TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'medium',
    detail TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_waf_events_site ON waf_events(site, created_at);
CREATE INDEX IF NOT EXISTS idx_waf_events_created ON waf_events(created_at);
CREATE TABLE IF NOT EXISTS waf_settings (
    site TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    created_at REAL NOT NULL,
    PRIMARY KEY (site, rule_id)
);
"""


class StateStore:
    def __init__(self, path: str | Path = "/var/lib/antivirus360/state.db") -> None:
        target = str(path)
        if target != ":memory:":
            Path(target).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._connection = sqlite3.connect(target, timeout=30.0, check_same_thread=False)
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
            # Migración: incidents ganó motor, hash y ejecución.
            incident_columns = {
                row[1] for row in self._connection.execute("PRAGMA table_info(incidents)")
            }
            for column, ddl in {
                "engine": "ALTER TABLE incidents ADD COLUMN engine TEXT NOT NULL DEFAULT 'a360'",
                "sha256": "ALTER TABLE incidents ADD COLUMN sha256 TEXT NOT NULL DEFAULT ''",
                "run_id": "ALTER TABLE incidents ADD COLUMN run_id TEXT NOT NULL DEFAULT ''",
            }.items():
                if column not in incident_columns:
                    self._connection.execute(ddl)
            self._connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_incidents_engine ON incidents(engine, created_at)"
            )
            self._connection.commit()

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    # -- scan cache --------------------------------------------------------
    def get_cached(self, path: str, sha256: str, rules_version: str) -> dict[str, Any] | None:
        with self._lock:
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
        engine: str = "a360",
        sha256: str = "",
        run_id: str = "",
    ) -> int:
        """Registra un incidente; si ya existe uno idéntico (sitio+ruta+motor+reglas) lo actualiza."""
        row_id, _created = self.record_incident_event(
            path=path,
            action=action,
            severity=severity,
            rule_ids=rule_ids,
            site=site,
            incident_uuid=incident_uuid,
            engine=engine,
            sha256=sha256,
            run_id=run_id,
        )
        return row_id

    def record_incident_event(
        self,
        *,
        path: str,
        action: str,
        severity: str,
        rule_ids: list[str],
        site: str = "",
        incident_uuid: str | None = None,
        engine: str = "a360",
        sha256: str = "",
        run_id: str = "",
    ) -> tuple[int, bool]:
        """Como record_incident, pero indica si el incidente es nuevo (para avisar una sola vez)."""
        normalized = sorted(rule_ids)
        with self._lock:
            rows = self._connection.execute(
                "SELECT id, rule_ids FROM incidents "
                "WHERE site = ? AND path = ? AND engine = ? ORDER BY id DESC",
                (site, path, engine),
            ).fetchall()
            for row in rows:
                try:
                    existing = json.loads(row["rule_ids"])
                except (TypeError, json.JSONDecodeError):
                    continue
                if sorted(str(rule) for rule in existing) == normalized:
                    self._connection.execute(
                        "UPDATE incidents SET action = ?, severity = ?, sha256 = ?, "
                        "run_id = ?, created_at = ? WHERE id = ?",
                        (action, severity, sha256, run_id, time.time(), row["id"]),
                    )
                    self._connection.commit()
                    return int(row["id"]), False
            cursor = self._connection.execute(
                "INSERT INTO incidents (site, path, action, severity, rule_ids, incident_uuid, "
                "engine, sha256, run_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    site,
                    path,
                    action,
                    severity,
                    json.dumps(rule_ids),
                    incident_uuid,
                    engine,
                    sha256,
                    run_id,
                    time.time(),
                ),
            )
            self._connection.commit()
            return int(cursor.lastrowid or 0), True

    def clear_incidents(self, path: str, site: str = "", engine: str | None = None) -> int:
        """Elimina los incidentes de una ruta (tras una limpieza correcta)."""
        query = "DELETE FROM incidents WHERE path = ? AND site = ?"
        params: list[Any] = [path, site]
        if engine is not None:
            query += " AND engine = ?"
            params.append(engine)
        with self._lock:
            cursor = self._connection.execute(query, params)
            self._connection.commit()
            return int(cursor.rowcount or 0)

    # -- comparaciones A360 vs ClamAV en sitios ---------------------------
    def add_comparison(self, target: str, rows: list[dict[str, Any]]) -> str:
        run_id = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + uuid.uuid4().hex[:8]
        now = time.time()
        with self._lock:
            self._connection.executemany(
                "INSERT INTO comparisons (run_id, created_at, target, site, path, sha256, "
                "antivirus360, clamav, our_rules, clamav_detail) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        run_id,
                        now,
                        target,
                        row.get("site", ""),
                        row["path"],
                        row.get("sha256", ""),
                        int(bool(row.get("antivirus360"))),
                        int(bool(row.get("clamav"))),
                        json.dumps(row.get("our_rules", [])),
                        row.get("clamav_detail", ""),
                    )
                    for row in rows
                ],
            )
            self._connection.commit()
        return run_id

    def list_comparison_runs(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT run_id, target, min(created_at) AS created_at, count(*) AS files, "
                "sum(CASE WHEN antivirus360=1 AND clamav=1 THEN 1 ELSE 0 END) AS both_hits, "
                "sum(CASE WHEN antivirus360=1 AND clamav=0 THEN 1 ELSE 0 END) AS only_a360, "
                "sum(CASE WHEN antivirus360=0 AND clamav=1 THEN 1 ELSE 0 END) AS only_clam "
                "FROM comparisons GROUP BY run_id, target "
                "ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def prune_comparisons(self, days: int = 180, now: float | None = None) -> int:
        """Borra comparaciones con más de `days` días (0 desactiva la retención)."""
        if days <= 0:
            return 0
        cutoff = (time.time() if now is None else now) - days * 86400
        with self._lock:
            cursor = self._connection.execute(
                "DELETE FROM comparisons WHERE created_at < ?", (cutoff,)
            )
            self._connection.commit()
            return int(cursor.rowcount or 0)

    # -- WAF events --------------------------------------------------------
    def add_waf_event(
        self,
        *,
        fingerprint: str,
        source: str,
        rule_id: str,
        ip: str = "",
        site: str = "",
        uri: str = "",
        severity: str = "medium",
        detail: str = "",
        created_at: float | None = None,
    ) -> dict[str, Any] | None:
        with self._lock:
            cursor = self._connection.execute(
                "INSERT OR IGNORE INTO waf_events "
                "(fingerprint, source, rule_id, ip, site, uri, severity, detail, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    fingerprint,
                    source,
                    rule_id,
                    ip,
                    site,
                    uri,
                    severity,
                    detail,
                    time.time() if created_at is None else created_at,
                ),
            )
            self._connection.commit()
            if cursor.rowcount == 0:
                return None
            row = self._connection.execute(
                "SELECT * FROM waf_events WHERE id = ?", (cursor.lastrowid,)
            ).fetchone()
        return dict(row) if row else None

    def list_waf_events(self, site: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        query = "SELECT * FROM waf_events"
        params: list[Any] = []
        if site:
            query += " WHERE site = ?"
            params.append(site)
        query += " ORDER BY created_at DESC, id DESC LIMIT ?"
        params.append(max(1, limit))
        with self._lock:
            rows = self._connection.execute(query, params).fetchall()
        return [dict(row) for row in rows]

    def count_waf_events(self, site: str | None = None) -> int:
        query = "SELECT COUNT(*) FROM waf_events"
        params: tuple[Any, ...] = ()
        if site:
            query += " WHERE site = ?"
            params = (site,)
        with self._lock:
            row = self._connection.execute(query, params).fetchone()
        return int(row[0]) if row else 0

    def set_waf_rule(self, site: str, rule_id: str, disabled: bool) -> None:
        with self._lock:
            if disabled:
                self._connection.execute(
                    "INSERT OR IGNORE INTO waf_settings (site, rule_id, created_at) VALUES (?, ?, ?)",
                    (site, rule_id, time.time()),
                )
            else:
                self._connection.execute(
                    "DELETE FROM waf_settings WHERE site = ? AND rule_id = ?", (site, rule_id)
                )
            self._connection.commit()

    def list_waf_rules(self, site: str) -> list[str]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT rule_id FROM waf_settings WHERE site = ? ORDER BY rule_id", (site,)
            ).fetchall()
        return [str(row[0]) for row in rows]

    def prune_waf_events(self, days: int) -> int:
        if days <= 0:
            return 0
        cutoff = time.time() - days * 86400
        with self._lock:
            cursor = self._connection.execute(
                "DELETE FROM waf_events WHERE created_at < ?", (cutoff,)
            )
            self._connection.commit()
        return cursor.rowcount

    def prune_file_cache(self, exists: Callable[[str], bool] | None = None) -> int:
        """Elimina entradas de la caché cuyo archivo ya no existe en disco."""
        check = exists or os.path.exists
        with self._lock:
            rows = self._connection.execute("SELECT path FROM file_cache").fetchall()
        stale = [row["path"] for row in rows if not check(row["path"])]
        if not stale:
            return 0
        with self._lock:
            self._connection.executemany(
                "DELETE FROM file_cache WHERE path = ?", [(path,) for path in stale]
            )
            self._connection.commit()
        return len(stale)

    def list_comparison_rows(self, run_id: str, limit: int = 1000) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT * FROM comparisons WHERE run_id = ? ORDER BY id LIMIT ?", (run_id, limit)
            ).fetchall()
        out: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            try:
                item["our_rules"] = json.loads(item["our_rules"])
            except (TypeError, json.JSONDecodeError):
                item["our_rules"] = []
            item["antivirus360"] = bool(item["antivirus360"])
            item["clamav"] = bool(item["clamav"])
            out.append(item)
        return out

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
        with self._lock:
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
        with self._lock:
            rows = self._connection.execute("SELECT sha256 FROM hash_blacklist").fetchall()
        return {row["sha256"] for row in rows}

    def hash_sizes(self) -> set[int]:
        """Tamaños aprendidos: pre-filtro barato antes de leer un archivo saltado."""
        with self._lock:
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
        with self._lock:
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
        with self._lock:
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
        with self._lock:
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
