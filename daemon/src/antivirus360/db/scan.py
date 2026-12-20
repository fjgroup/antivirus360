"""Serialization-aware database scanning for CMS content."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any, Callable, Iterator, Protocol

import ipaddress
from urllib.parse import urlsplit

from ..models import Severity
from .serialized import SerializationError, looks_serialized, map_strings, serialize, unserialize

TEXT_TYPES = {"tinytext", "text", "mediumtext", "longtext", "varchar", "char", "json"}
MAX_VALUE_SIZE = 10 * 1024 * 1024


class Database(Protocol):
    def tables(self) -> list[str]: ...

    def columns(self, table: str) -> list[tuple[str, str, bool]]: ...

    def iter_rows(
        self, table: str, columns: list[str], key_columns: list[str], batch: int = 500
    ) -> Iterator[dict[str, Any]]: ...

    def fetch_row(
        self, table: str, keys: dict[str, Any], columns: list[str]
    ) -> dict[str, Any] | None: ...

    def update(self, table: str, keys: dict[str, Any], column: str, value: str) -> None: ...


@dataclass
class DbFinding:
    table: str
    column: str
    keys: dict[str, Any]
    rule_ids: list[str]
    severity: Severity
    paths: list[str]
    snippet: str
    cleanable: bool
    replacement: str | None
    original_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "table": self.table,
            "column": self.column,
            "keys": self.keys,
            "rule_ids": self.rule_ids,
            "severity": self.severity.value,
            "paths": self.paths,
            "snippet": self.snippet,
            "cleanable": self.cleanable,
            "original_sha256": self.original_sha256,
        }


_RULES: tuple[tuple[str, re.Pattern[str], Severity, bool], ...] = (
    (
        "A360-DB-HIDDEN-IFRAME",
        re.compile(
            r"<iframe\b[^>]*(?:display\s*:\s*none|width\s*=\s*['\"]?0|height\s*=\s*['\"]?0)[^>]*>.*?</iframe>",
            re.IGNORECASE | re.DOTALL,
        ),
        Severity.HIGH,
        True,
    ),
    (
        "A360-DB-SCRIPT-EVAL",
        re.compile(
            r"<script\b[^>]*>\s*(?:eval|document\.write\s*\(\s*unescape).*?</script\s*>",
            re.IGNORECASE | re.DOTALL,
        ),
        Severity.HIGH,
        True,
    ),
    (
        "A360-DB-FROMCHARCODE",
        re.compile(r"String\.fromCharCode\s*\((?:\s*\d+\s*,){20,}\s*\d+\s*\)", re.IGNORECASE),
        Severity.HIGH,
        True,
    ),
    (
        "A360-DB-EVAL-BASE64",
        re.compile(r"eval\s*\(\s*base64_decode", re.IGNORECASE),
        Severity.CRITICAL,
        False,
    ),
    (
        "A360-DB-EVAL-DECODE",
        re.compile(r"\beval\s*\(\s*(?:gzinflate|gzuncompress|str_rot13|hex2bin)\s*\(", re.IGNORECASE),
        Severity.CRITICAL,
        False,
    ),
    (
        "A360-DB-DOCUMENT-WRITE-SCRIPT",
        re.compile(r"document\.write\s*\(\s*['\"]<\s*script\b", re.IGNORECASE),
        Severity.HIGH,
        False,
    ),
    (
        "A360-DB-META-REFRESH-PHISH",
        re.compile(
            r"<meta\b[^>]+http-equiv\s*=\s*['\"]?refresh['\"]?[^>]+url\s*=\s*https?://",
            re.IGNORECASE,
        ),
        Severity.HIGH,
        False,
    ),
    (
        "A360-DB-PHP-INPUT",
        re.compile(r"\$_(?:POST|GET|REQUEST|COOKIE)\s*\[", re.IGNORECASE),
        Severity.HIGH,
        False,
    ),
    (
        "A360-DB-SPAM-LINK",
        re.compile(
            r"<a\b[^>]+href=['\"]https?://[^'\"]*(?:viagra|cialis|casino|porn|payday|pharm)[^>]*>.*?</a\s*>",
            re.IGNORECASE | re.DOTALL,
        ),
        Severity.MEDIUM,
        True,
    ),
)


def analyze_value(table: str, column: str, keys: dict[str, Any], value: str) -> DbFinding | None:
    if not value or len(value) > MAX_VALUE_SIZE:
        return None
    digest = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()

    if looks_serialized(value):
        try:
            parsed = unserialize(value)
        except SerializationError:
            # No se puede re-serializar sin corromper la estructura: se escanea el
            # string crudo para no perder la detección, pero nunca se propone reemplazo.
            return _analyze_raw(table, column, keys, value, digest, allow_clean=False)
        state = _State()

        def transform(leaf: str) -> str:
            return state.inspect(leaf)

        new_tree, changes = map_strings(parsed, transform)
        if not state.rule_ids:
            return None
        replacement = serialize(new_tree) if state.cleanable else None
        return DbFinding(
            table=table,
            column=column,
            keys=keys,
            rule_ids=sorted(set(state.rule_ids)),
            severity=state.severity,
            paths=[_format_path(path) for path, _, _ in changes],
            snippet=state.snippet,
            cleanable=state.cleanable,
            replacement=replacement,
            original_sha256=digest,
        )

    return _analyze_raw(table, column, keys, value, digest, allow_clean=True)


def _analyze_raw(
    table: str,
    column: str,
    keys: dict[str, Any],
    value: str,
    digest: str,
    *,
    allow_clean: bool,
) -> DbFinding | None:
    state = _State()
    cleaned = state.inspect(value)
    if not state.rule_ids:
        return None
    cleanable = state.cleanable and allow_clean
    return DbFinding(
        table=table,
        column=column,
        keys=keys,
        rule_ids=sorted(set(state.rule_ids)),
        severity=state.severity,
        paths=["$"],
        snippet=state.snippet,
        cleanable=cleanable,
        replacement=cleaned if cleanable else None,
        original_sha256=digest,
    )


def scan_database(
    database: Database,
    *,
    tables: list[str] | None = None,
    max_rows: int = 100_000,
    progress: Callable[[str], None] | None = None,
) -> list[DbFinding]:
    findings: list[DbFinding] = []
    # siteurl/home de WordPress vistos en la pasada, para cruzarlos al final.
    wp_urls: dict[str, tuple[str, str, str, dict[str, Any]]] = {}
    for table in tables or database.tables():
        if progress:
            progress(table)
        columns = database.columns(table)
        text_columns = [name for name, type_name, _ in columns if type_name.lower() in TEXT_TYPES]
        key_columns = [name for name, _, is_primary in columns if is_primary]
        if not text_columns or not key_columns:
            continue
        rows = 0
        for row in database.iter_rows(table, text_columns + key_columns, key_columns):
            rows += 1
            if rows > max_rows:
                break
            keys = {key: row[key] for key in key_columns}
            for column in text_columns:
                value = row.get(column)
                if not isinstance(value, str) or not value:
                    continue
                finding = analyze_value(table, column, keys, value)
                if finding is not None:
                    findings.append(finding)
            option_name = row.get("option_name")
            option_value = row.get("option_value")
            if (
                isinstance(option_name, str)
                and option_name in {"siteurl", "home"}
                and isinstance(option_value, str)
                and option_value
                and "option_value" in row
            ):
                wp_urls.setdefault(
                    option_name, (table, "option_value", option_value, keys)
                )
    findings.extend(_wordpress_url_findings(wp_urls))
    return findings


def _url_host(value: str) -> str:
    try:
        return urlsplit(value).hostname or ""
    except ValueError:
        return ""


def _wordpress_url_findings(
    wp_urls: dict[str, tuple[str, str, str, dict[str, Any]]],
) -> list[DbFinding]:
    """Detecta secuestro de las URL de WordPress (siteurl vs home o IP directa)."""
    findings: list[DbFinding] = []

    def add(rule: str, severity: Severity, item: tuple[str, str, str, dict[str, Any]]) -> None:
        table, column, value, keys = item
        findings.append(
            DbFinding(
                table=table,
                column=column,
                keys=keys,
                rule_ids=[rule],
                severity=severity,
                paths=["$"],
                snippet=value[:160],
                cleanable=False,
                replacement=None,
                original_sha256=hashlib.sha256(value.encode("utf-8", "replace")).hexdigest(),
            )
        )

    for name, item in wp_urls.items():
        host = _url_host(item[2])
        if not host:
            continue
        try:
            ipaddress.ip_address(host)
        except ValueError:
            continue
        add("A360-DB-WP-URL-IP", Severity.HIGH, item)

    if "siteurl" in wp_urls and "home" in wp_urls:
        site_host = _url_host(wp_urls["siteurl"][2])
        home_host = _url_host(wp_urls["home"][2])
        if site_host and home_host and site_host != home_host:
            add("A360-DB-WP-URL-MISMATCH", Severity.HIGH, wp_urls["siteurl"])
    return findings


_ATOB_RE = re.compile(r"\batob\s*\(", re.IGNORECASE)
_INJECT_SCRIPT_RE = re.compile(r"document\.write|createElement\s*\(\s*['\"]script", re.IGNORECASE)


class _State:
    def __init__(self) -> None:
        self.rule_ids: list[str] = []
        self.severity = Severity.INFO
        self.snippet = ""
        self.cleanable = True

    def inspect(self, value: str) -> str:
        cleaned = value
        for rule_id, pattern, severity, auto_clean in _RULES:
            matches = list(pattern.finditer(cleaned))
            if not matches:
                continue
            self.rule_ids.append(rule_id)
            if severity.rank > self.severity.rank:
                self.severity = severity
            if not self.snippet:
                self.snippet = matches[0].group(0)[:160]
            if auto_clean:
                cleaned = pattern.sub("", cleaned)
            else:
                self.cleanable = False
        # Skimmer moderno: evaluación lineal sin lookaheads polinomiales.
        atob_match = _ATOB_RE.search(cleaned)
        if atob_match and _INJECT_SCRIPT_RE.search(cleaned):
            self.rule_ids.append("A360-DB-JS-SKIM-ATOB")
            if Severity.HIGH.rank > self.severity.rank:
                self.severity = Severity.HIGH
            if not self.snippet:
                self.snippet = atob_match.group(0)[:160]
            self.cleanable = False
        return cleaned


def _format_path(path: tuple[Any, ...]) -> str:
    out = "$"
    for part in path:
        out += f"[{part}]" if isinstance(part, int) else f"['{part}']"
    return out
