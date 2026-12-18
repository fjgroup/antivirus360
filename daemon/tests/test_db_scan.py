from __future__ import annotations

from pathlib import Path
from typing import Any, Iterator

import pytest

from antivirus360.db import (
    analyze_value,
    apply_findings,
    looks_serialized,
    restore_snapshot,
    scan_database,
    serialize,
)
from antivirus360.vault import Vault, VaultError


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


def test_cleanable_rules_remove_the_whole_payload_not_just_the_opening() -> None:
    value = '<p>antes</p><script>eval(atob("ZG9jdW1lbnQ="));</script><p>después</p>'

    finding = analyze_value("wp_options", "option_value", {"id": 1}, value)

    assert finding is not None
    assert finding.cleanable
    assert finding.replacement == "<p>antes</p><p>después</p>"


def test_fromcharcode_is_removed_as_a_complete_call() -> None:
    digits = ",".join("104" for _ in range(24))
    value = f'hola String.fromCharCode({digits}) fin'

    finding = analyze_value("wp_options", "option_value", {"id": 1}, value)

    assert finding is not None
    assert finding.cleanable
    assert finding.replacement == "hola  fin"


def test_wordpress_url_hijack_is_reported() -> None:
    database = FakeDatabase(
        {
            "wp_options": [
                {"id": 1, "option_name": "siteurl", "option_value": "http://192.0.2.10"},
                {"id": 2, "option_name": "home", "option_value": "https://ejemplo.test"},
            ]
        }
    )

    findings = scan_database(database)

    rules = {rule for finding in findings for rule in finding.rule_ids}
    assert "A360-DB-WP-URL-IP" in rules
    assert "A360-DB-WP-URL-MISMATCH" in rules
    assert all(not finding.cleanable for finding in findings if finding.rule_ids[0].startswith("A360-DB-WP-URL"))


def test_js_skimmer_with_atob_is_reported_but_not_cleaned() -> None:
    value = (
        "<script>var s=document.createElement('script');"
        "s.text=atob('ZWNobyAx');document.head.appendChild(s);</script>"
    )

    finding = analyze_value("wp_posts", "post_content", {"ID": 7}, value)

    assert finding is not None
    assert "A360-DB-JS-SKIM-ATOB" in finding.rule_ids
    assert finding.cleanable is False
    assert finding.replacement is None


def test_spam_anchor_is_removed_completely() -> None:
    value = 'texto <a href="https://pharm.example/viagra">comprar</a> texto'

    finding = analyze_value("wp_options", "option_value", {"id": 1}, value)

    assert finding is not None
    assert finding.cleanable
    assert finding.replacement == "texto  texto"


def test_unparseable_serialized_value_is_reported_but_not_cleanable() -> None:
    value = 'a:1:{i:0;s:999:"<script>eval(x);</script>";}'

    finding = analyze_value("wp_options", "option_value", {"id": 1}, value)

    assert finding is not None
    assert "A360-DB-SCRIPT-EVAL" in finding.rule_ids
    assert finding.cleanable is False
    assert finding.replacement is None


def test_serialized_reference_survives_cleaning() -> None:
    payload = 'O:8:"stdClass":2:{s:1:"a";s:25:"<script>eval(x);</script>";s:1:"b";R:2;}'

    finding = analyze_value("wp_options", "option_value", {"id": 1}, payload)

    assert finding is not None
    assert finding.replacement is not None
    assert "R:2;" in finding.replacement
    assert "<script>" not in finding.replacement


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


def test_apply_stores_source_and_restore_rolls_back_row(tmp_path: Path) -> None:
    payload = serialize(
        {"title": "x", "content": '<iframe src="http://evil" width="0" height="0"></iframe>legit'}
    )
    database = FakeDatabase(
        {"wp_options": [{"id": 1, "option_name": "widget_text", "option_value": payload}]}
    )
    findings = scan_database(database)
    vault = Vault(tmp_path / "vault")
    result = apply_findings(
        database,
        findings,
        vault,
        site="site1",
        dry_run=False,
        source="/home/virtual/site1/shadow/var/www/html/wp-config.php",
    )

    incident_id = result["applied"][0]["incident_id"]
    entry = vault.load(incident_id)
    assert entry.metadata["kind"] == "db_row"
    assert entry.metadata["source"] == "/home/virtual/site1/shadow/var/www/html/wp-config.php"
    cleaned = database.data["wp_options"][0]["option_value"]
    assert "iframe" not in cleaned

    restored = restore_snapshot(database, vault, incident_id)
    assert restored["table"] == "wp_options"
    assert restored["column"] == "option_value"
    assert restored["keys"] == {"id": 1}
    assert database.data["wp_options"][0]["option_value"] == payload
    assert vault.load(incident_id).metadata["restored_at"]


def test_restore_snapshot_rejects_corruption_and_non_db(tmp_path: Path) -> None:
    database = FakeDatabase({"wp_options": [{"id": 1, "option_name": "x", "option_value": "v"}]})
    vault = Vault(tmp_path / "vault")
    not_db = vault.store_blob(
        site="site1",
        action="db_surgical",
        identifier="x.y",
        original=b"{}",
        extra={"kind": "blob"},
    )
    with pytest.raises(VaultError, match="no es un snapshot"):
        restore_snapshot(database, vault, not_db.incident_id)

    payload = serialize({"content": "<script>eval('x')</script>"})
    database = FakeDatabase(
        {"wp_options": [{"id": 1, "option_name": "x", "option_value": payload}]}
    )
    findings = scan_database(database)
    result = apply_findings(database, findings, vault, site="site1", dry_run=False)
    incident_id = result["applied"][0]["incident_id"]
    entry = vault.load(incident_id)
    original_file = entry.directory / "original.bak.gz"
    # Corrompe el snapshot para verificar la comprobación de hash.
    original_file.write_bytes(b"corrupto")
    with pytest.raises(VaultError, match="corrupto"):
        restore_snapshot(database, vault, incident_id)


def test_pymysql_iter_rows_uses_offset_when_non_keyset_and_handles_empty_keys() -> None:
    from antivirus360.db.backend import PymysqlDatabase

    executed: list[tuple[str, tuple[Any, ...]]] = []
    batches = [
        [{"val": "a"}, {"val": "b"}],
        [{"val": "c"}],
    ]

    class FakeCursor:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def execute(self, query: str, params: tuple[Any, ...]) -> None:
            executed.append((query, params))

        def fetchall(self):
            return batches.pop(0) if batches else []

    class FakeConnection:
        def cursor(self):
            return FakeCursor()

    db = object.__new__(PymysqlDatabase)
    db.connection = FakeConnection()  # type: ignore[assignment]

    rows = list(db.iter_rows("wp_options", ["val"], [], batch=2))
    assert [row["val"] for row in rows] == ["a", "b", "c"]
    assert executed == [
        ("SELECT `val` FROM `wp_options` LIMIT %s OFFSET %s", (2, 0)),
        ("SELECT `val` FROM `wp_options` LIMIT %s OFFSET %s", (2, 2)),
    ]


def test_db_detects_eval_decode_document_write_and_meta_refresh() -> None:
    f1 = analyze_value("wp_posts", "post_content", {"ID": 1}, "<?php eval(gzinflate('abc'));")
    assert f1 is not None and "A360-DB-EVAL-DECODE" in f1.rule_ids

    f2 = analyze_value(
        "wp_posts", "post_content", {"ID": 2}, "document.write('<script src=//evil.invalid/x.js>');"
    )
    assert f2 is not None and "A360-DB-DOCUMENT-WRITE-SCRIPT" in f2.rule_ids

    f3 = analyze_value(
        "wp_options",
        "option_value",
        {"id": 3},
        '<meta http-equiv="refresh" content="0;url=https://evil.invalid/phish">',
    )
    assert f3 is not None and "A360-DB-META-REFRESH-PHISH" in f3.rule_ids


