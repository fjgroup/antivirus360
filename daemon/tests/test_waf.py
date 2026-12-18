from __future__ import annotations

from pathlib import Path

from antivirus360.core import StateStore
from antivirus360.waf import (
    ban_ip,
    collect_events,
    ingest_events,
    parse_modsecurity,
    parse_snuffleupagus,
)

MODSEC_LINE = (
    "[Thu Dec 17 12:00:00.123456 2026] [security2:error] [pid 123:tid 456] "
    "[client 203.0.113.5:54321] ModSecurity: Access denied with code 403 (phase 2). "
    'Matched "Operator Rx" against variable REQUEST_URI (Value: "/wp-content/uploads/evil.php") '
    '[file "modsecurity.conf"] [line "12"] [id "900001"] [msg "A360-900001: PHP en subida"] '
    '[hostname "www.ejemplo.test"] [uri "/wp-content/uploads/evil.php"] [unique_id "abc"]'
)

SNUFFLE_LINE = (
    "[Thu Dec 17 12:00:00 2026] [php-fpm] snuffleupagus: [client 198.51.100.7] "
    "blocked sp.disable_functions (eval)"
)


def test_parse_modsecurity_event() -> None:
    event = parse_modsecurity(MODSEC_LINE, {"site1": "ejemplo.test"})

    assert event is not None
    assert event.rule_id == "900001"
    assert event.ip == "203.0.113.5"
    assert event.site == "site1"
    assert event.uri == "/wp-content/uploads/evil.php"
    assert event.severity.value == "high"


def test_parse_snuffleupagus_event() -> None:
    event = parse_snuffleupagus(SNUFFLE_LINE)

    assert event is not None
    assert event.rule_id == "sp.disable_functions"
    assert event.ip == "198.51.100.7"
    assert event.source == "snuffleupagus"


def test_collect_and_ingest_dedupes(tmp_path: Path) -> None:
    log = tmp_path / "error_log"
    log.write_text(MODSEC_LINE + "\n" + MODSEC_LINE + "\n", encoding="utf-8")
    events = collect_events([log], {"site1": "ejemplo.test"})
    assert len(events) == 2

    store = StateStore(tmp_path / "state.db")
    try:
        first = ingest_events(store, events)
        second = ingest_events(store, events)
        assert first["new"] == 1
        assert second["new"] == 0
        assert store.count_waf_events("site1") == 1
        assert store.list_waf_events("site1")[0]["rule_id"] == "900001"
    finally:
        store.close()


def test_ban_ip_only_public_and_calls_fail2ban() -> None:
    calls: list[list[str]] = []

    class Proc:
        returncode = 0

    def runner(command, **kwargs):
        calls.append(list(command))
        return Proc()

    assert not ban_ip("127.0.0.1", runner=runner)
    assert not ban_ip("10.0.0.5", runner=runner)
    assert calls == []

    assert ban_ip("8.8.8.8", runner=runner)
    assert calls == [["fail2ban-client", "set", "antivirus360-modsec", "banip", "8.8.8.8"]]


def test_parse_modsecurity_new_rules_are_high_severity() -> None:
    for rule_id in ("900012", "900013"):
        line = MODSEC_LINE.replace('900001', rule_id)
        event = parse_modsecurity(line, {"site1": "ejemplo.test"})
        assert event is not None
        assert event.rule_id == rule_id
        assert event.severity.value == "high"

