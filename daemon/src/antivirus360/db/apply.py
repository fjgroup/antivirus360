"""Apply database findings with a Vault snapshot and hash re-verification."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from ..vault import Vault, VaultError, unified_diff
from .scan import Database, DbFinding


def apply_findings(
    database: Database,
    findings: list[DbFinding],
    vault: Vault,
    *,
    site: str = "",
    dry_run: bool = True,
    source: str = "",
) -> dict[str, list[dict[str, Any]]]:
    applied: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []

    for finding in findings:
        base = {"table": finding.table, "column": finding.column, "keys": finding.keys}
        if not finding.cleanable or finding.replacement is None:
            skipped.append({**base, "reason": "requiere revisión manual"})
            continue
        row = database.fetch_row(finding.table, finding.keys, [finding.column])
        current = row.get(finding.column) if row else None
        if not isinstance(current, str):
            skipped.append({**base, "reason": "la fila ya no existe"})
            continue
        digest = hashlib.sha256(current.encode("utf-8", "replace")).hexdigest()
        if digest != finding.original_sha256:
            skipped.append({**base, "reason": "el valor cambió desde el escaneo"})
            continue

        snapshot = {
            "table": finding.table,
            "keys": finding.keys,
            "column": finding.column,
            "original": current,
            "replacement": finding.replacement,
            "rule_ids": finding.rule_ids,
        }
        entry = vault.store_blob(
            site=site,
            action="db_surgical",
            identifier=f"{finding.table}.{finding.column}",
            original=json.dumps(snapshot, ensure_ascii=False).encode("utf-8"),
            proposed=finding.replacement.encode("utf-8"),
            diff=unified_diff(
                current.encode("utf-8"), finding.replacement.encode("utf-8"), f"{finding.table}.{finding.column}"
            ),
            extra={
                "kind": "db_row",
                "table": finding.table,
                "keys": finding.keys,
                "column": finding.column,
                "source": source,
            },
        )
        record = {**base, "incident_id": entry.incident_id, "dry_run": dry_run}
        if not dry_run:
            database.update(finding.table, finding.keys, finding.column, finding.replacement)
            record["written"] = True
        applied.append(record)

    return {"applied": applied, "skipped": skipped}


def restore_snapshot(
    database: Database,
    vault: Vault,
    incident_id: str,
) -> dict[str, Any]:
    """Restaura en la BD el valor original guardado en un snapshot del Vault."""
    entry = vault.load(incident_id)
    metadata = entry.metadata
    if metadata.get("kind") != "db_row":
        raise VaultError("este incidente no es un snapshot de fila de BD")
    try:
        raw = vault.read_original(incident_id)
    except (OSError, EOFError) as exc:
        raise VaultError("snapshot corrupto: no se pudo leer el original") from exc
    if hashlib.sha256(raw).hexdigest() != metadata.get("sha256_before"):
        raise VaultError("snapshot corrupto: el hash no coincide con los metadatos")
    try:
        snapshot = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VaultError("snapshot de BD inválido") from exc
    table = snapshot.get("table")
    column = snapshot.get("column")
    keys = snapshot.get("keys")
    original = snapshot.get("original")
    if not isinstance(table, str) or not isinstance(column, str) or not isinstance(keys, dict):
        raise VaultError("snapshot de BD incompleto")
    database.update(table, keys, column, str(original))
    vault.mark_restored(incident_id)
    return {"incident_id": incident_id, "table": table, "column": column, "keys": keys}


def restore_snapshot_from_source(vault: Vault, incident_id: str) -> dict[str, Any]:
    """Reconecta a la BD a partir de la ruta de configuración guardada y restaura la fila."""
    entry = vault.load(incident_id)
    metadata = entry.metadata
    if metadata.get("kind") != "db_row":
        raise VaultError("este incidente no es un snapshot de fila de BD")
    source = metadata.get("source")
    if not isinstance(source, str) or not source:
        raise VaultError("el snapshot no guarda la ruta de configuración de la BD")
    from .backend import PYMYSQL_AVAILABLE, PymysqlDatabase
    from .discover import discover_databases

    if not PYMYSQL_AVAILABLE:
        raise VaultError("pymysql no está instalado")
    source_raw = Path(source)
    if source_raw.is_symlink():
        raise VaultError("ruta de configuración de BD insegura (symlink)")
    source_path = source_raw.resolve()
    credentials = discover_databases(source_path.parent)
    credential = next(
        (item for item in credentials if Path(item.source).resolve() == source_path), None
    )
    if credential is None:
        raise VaultError(f"no se encontraron credenciales de BD en {source_path}")
    database = PymysqlDatabase(credential)
    try:
        return restore_snapshot(database, vault, incident_id)
    finally:
        database.close()
