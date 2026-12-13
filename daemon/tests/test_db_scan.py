from __future__ import annotations

from pathlib import Path
from typing import Any, Iterator

from antivirus360.db import apply_findings, looks_serialized, scan_database, serialize
from antivirus360.vault import Vault


class FakeDatabase:
    def __init__(self, tables: dict[str, list[dict[str, Any]]]) -> None:
        self.data = tables
        self.updated: list[tuple[str, dict[str, Any], str, str]] = []

    def tables(self) -> list[str]:
        return list(self.data)

    def columns(self, table: str) -> list[tuple[str, str, bool]]:
        rows = self.data[table]
        sample = rows[0] if rows else {}
        columns: list[tuple[str, str, bool]] = []
        for name, value in sample.items():
            if name == "id":
                columns.append((name, "int", True))
            elif isinstance(value, str):
                columns.append((name, "longtext", False))
            else:
                columns.append((name, "int", False))
        return columns

    def iter_rows(
        self, table: str, columns: list[str], key_columns: list[str], batch: int = 500
    ) -> Iterator[dict[str, Any]]:
        for row in self.data[table]:
            yield {name: row[name] for name in columns}

    def fetch_row(
        self, table: str, keys: dict[str, Any], columns: list[str]
    ) -> dict[str, Any] | None:
        for row in self.data[table]:
            if all(row[key] == value for key, value in keys.items()):
                return {name: row[name] for name in columns}
        return None

    def update(self, table: str, keys: dict[str, Any], column: str, value: str) -> None:
        for row in self.data[table]:
            if all(row[key] == item for key, item in keys.items()):
                row[column] = value
                self.updated.append((table, keys, column, value))


def test_scan_and_apply_serialized_widget(tmp_path: Path) -> None:
    payload = serialize(
        {"title": "x", "content": '<iframe src="http://evil" width="0" height="0"></iframe>legit'}
    )
    database = FakeDatabase(
        {"wp_options": [{"id": 1, "option_name": "widget_text", "option_value": payload}]}
    )

    findings = scan_database(database)

    assert len(findings) == 1
    finding = findings[0]
    assert "A360-DB-HIDDEN-IFRAME" in finding.rule_ids
    assert finding.cleanable
    assert finding.replacement is not None
    assert looks_serialized(finding.replacement)
    assert "iframe" not in finding.replacement
    assert "legit" in finding.replacement

    vault = Vault(tmp_path / "vault")
    result = apply_findings(database, findings, vault, site="site1", dry_run=False)

    assert len(result["applied"]) == 1
    assert database.updated
    assert "iframe" not in database.data["wp_options"][0]["option_value"]
    assert len(vault.list()) == 1


def test_non_cleanable_is_reported_but_not_written(tmp_path: Path) -> None:
    database = FakeDatabase(
        {"wp_options": [{"id": 1, "option_name": "x", "option_value": "eval(base64_decode('x'));"}]}
    )

    findings = scan_database(database)

    assert len(findings) == 1
    assert findings[0].cleanable is False
    assert findings[0].replacement is None

    vault = Vault(tmp_path / "vault")
    result = apply_findings(database, findings, vault, dry_run=False)

    assert result["applied"] == []
    assert result["skipped"]
    assert database.updated == []
    assert vault.list() == []


def test_apply_skips_when_value_changed(tmp_path: Path) -> None:
    payload = serialize({"content": "<script>eval('x')</script>"})
    database = FakeDatabase(
        {"wp_options": [{"id": 1, "option_name": "x", "option_value": payload}]}
    )
    findings = scan_database(database)
    assert findings

    database.data["wp_options"][0]["option_value"] = serialize({"content": "changed"})
    vault = Vault(tmp_path / "vault")
    result = apply_findings(database, findings, vault, dry_run=False)

    assert result["applied"] == []
    assert result["skipped"][0]["reason"] == "el valor cambió desde el escaneo"
    assert database.updated == []
    assert vault.list() == []
