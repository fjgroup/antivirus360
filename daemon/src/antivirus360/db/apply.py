"""Apply database findings with a Vault snapshot and hash re-verification."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from ..vault import Vault, unified_diff
from .scan import Database, DbFinding


def apply_findings(
    database: Database,
    findings: list[DbFinding],
    vault: Vault,
    *,
    site: str = "",
    dry_run: bool = True,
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
            extra={"kind": "db_row", "table": finding.table, "keys": finding.keys},
        )
        record = {**base, "incident_id": entry.incident_id, "dry_run": dry_run}
        if not dry_run:
            database.update(finding.table, finding.keys, finding.column, finding.replacement)
            record["written"] = True
        applied.append(record)

    return {"applied": applied, "skipped": skipped}
