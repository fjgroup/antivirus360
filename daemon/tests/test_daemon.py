from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from antivirus360.config import ScannerConfig
from antivirus360.daemon import Daemon, DaemonConfig
from antivirus360.db import DbCredential
from antivirus360.scanner import Scanner
from antivirus360.security import EnvelopeError, sign_envelope


@pytest.fixture(autouse=True)
def _no_real_clamav(monkeypatch):
    """Los tests no deben invocar clamdscan del sistema."""
    monkeypatch.setattr(
        "antivirus360.daemon.server.clamav_scan_many", lambda *args, **kwargs: {}
    )


def _daemon(tmp_path: Path) -> Daemon:
    scanner = Scanner(
        ScannerConfig(enable_yara=False, enable_php_ast=False, virtual_root=tmp_path / "virtual")
    )
    config = DaemonConfig(
        socket_path=tmp_path / "daemon.sock",
        state_db=tmp_path / "state.db",
        vault_dir=tmp_path / "vault",
        secret_file=tmp_path / "panel.secret",
    )
    return Daemon(config, scanner)


def test_ping_and_status(tmp_path: Path) -> None:
    daemon = _daemon(tmp_path)
    try:
        assert daemon.dispatch({"cmd": "ping"}, peer_uid=1000)["data"]["pong"] is True
        status = daemon.dispatch({"cmd": "status"}, peer_uid=1000)
        assert status["ok"]
        assert "capabilities" in status["data"]
        assert "watchdog" in status["data"]
        assert "memory_rss_kb" in status["data"]
        assert status["data"]["version"]
    finally:
        daemon.state.close()


def test_scan_rejects_path_outside_site_for_non_root(tmp_path: Path) -> None:
    daemon = _daemon(tmp_path)
    try:
        response = daemon.dispatch({"cmd": "scan", "path": str(tmp_path)}, peer_uid=1000)
        assert not response["ok"]
        assert "no autorizado" in response["error"]
    finally:
        daemon.state.close()


def test_scan_allows_site_owner_and_denies_stranger(tmp_path: Path, monkeypatch) -> None:
    site_root = tmp_path / "virtual" / "site1"
    (site_root / "shadow" / "var" / "www" / "html").mkdir(parents=True)
    target = site_root / "shadow" / "var" / "www" / "html" / "index.php"
    target.write_text("<?php echo 1;", encoding="utf-8")
    monkeypatch.setattr("antivirus360.daemon.server._path_uid", lambda path: 1234)
    daemon = _daemon(tmp_path)
    try:
        denied = daemon.dispatch({"cmd": "scan", "path": str(target)}, peer_uid=1000)
        assert not denied["ok"]
        allowed = daemon.dispatch({"cmd": "scan", "path": str(target)}, peer_uid=1234)
        assert allowed["ok"]
    finally:
        daemon.state.close()


def test_scan_lock_is_per_site(tmp_path: Path) -> None:
    daemon = _daemon(tmp_path)
    try:
        assert daemon._acquire_scan("site1")
        assert not daemon._acquire_scan("site1")
        assert daemon._acquire_scan("site2")
        daemon._release_scan("site1")
        assert daemon._acquire_scan("site1")
    finally:
        daemon.state.close()


def test_panel_service_user_is_trusted(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr("antivirus360.daemon.server._uid_for_user", lambda name: 999)
    daemon = _daemon(tmp_path)
    try:
        assert daemon.dispatch({"cmd": "incidents", "site": "site1"}, peer_uid=999)["ok"]
        assert daemon.dispatch({"cmd": "incidents"}, peer_uid=999)["ok"]
        assert daemon.dispatch({"cmd": "scan", "path": str(tmp_path)}, peer_uid=999)["ok"] is False
    finally:
        daemon.state.close()


def test_incidents_requires_owned_site(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "virtual" / "site1" / "shadow").mkdir(parents=True)
    monkeypatch.setattr("antivirus360.daemon.server._path_uid", lambda path: 1234)
    daemon = _daemon(tmp_path)
    try:
        assert not daemon.dispatch({"cmd": "incidents", "site": "site1"}, peer_uid=1000)["ok"]
        assert daemon.dispatch({"cmd": "incidents", "site": "site1"}, peer_uid=1234)["ok"]
        assert not daemon.dispatch({"cmd": "incidents"}, peer_uid=1234)["ok"]
        assert daemon.dispatch({"cmd": "incidents"}, peer_uid=0)["ok"]
    finally:
        daemon.state.close()


def test_scan_as_root(tmp_path: Path) -> None:
    target = tmp_path / "a.php"
    target.write_text("<?php system($_POST['cmd']);", encoding="utf-8")
    daemon = _daemon(tmp_path)
    try:
        response = daemon.dispatch({"cmd": "scan", "path": str(target)}, peer_uid=0)
        assert response["ok"]
        assert response["data"]["findings_count"] >= 1
    finally:
        daemon.state.close()


def test_status_incident_count_is_site_scoped(tmp_path: Path) -> None:
    daemon = _daemon(tmp_path)
    try:
        daemon.state.record_incident(
            path="/a.php", action="review", severity="high", rule_ids=["R"], site="site1"
        )
        daemon.state.record_incident(
            path="/b.php", action="review", severity="high", rule_ids=["R"], site="site2"
        )
        assert daemon.dispatch({"cmd": "status"}, peer_uid=0)["data"]["incidents"] == 2
        assert daemon.dispatch({"cmd": "status", "site": "site1"}, peer_uid=0)["data"]["incidents"] == 1
    finally:
        daemon.state.close()


def test_incidents_and_unknown_command(tmp_path: Path) -> None:
    daemon = _daemon(tmp_path)
    try:
        daemon.state.record_incident(
            path="/x.php", action="review", severity="high", rule_ids=["R"], site="site1"
        )
        incidents = daemon.dispatch({"cmd": "incidents", "site": "site1"}, peer_uid=0)
        assert incidents["data"][0]["path"] == "/x.php"
        assert daemon.dispatch({"cmd": "nope"}, peer_uid=0)["ok"] is False
    finally:
        daemon.state.close()


def _malicious_site_file(tmp_path: Path) -> Path:
    target = tmp_path / "virtual" / "site1" / "shadow" / "var" / "www" / "html" / "evil.php"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("<?php system($_POST['cmd']);", encoding="utf-8")
    return target


def test_whitelist_filters_scan_findings(tmp_path: Path) -> None:
    target = _malicious_site_file(tmp_path)
    daemon = _daemon(tmp_path)
    try:
        first = daemon.dispatch({"cmd": "scan", "path": str(target)}, peer_uid=0)
        assert first["ok"] and first["data"]["findings_count"] >= 1
        rule_ids = [
            finding["rule_id"]
            for result in first["data"]["results"]
            for finding in result["findings"]
        ]
        added = daemon.dispatch(
            {
                "cmd": "whitelist_add",
                "path": str(target),
                "site": "site1",
                "rule_ids": rule_ids,
                "note": "falso positivo",
            },
            peer_uid=0,
        )
        assert added["ok"], added
        second = daemon.dispatch({"cmd": "scan", "path": str(target)}, peer_uid=0)
        assert second["ok"] and second["data"]["findings_count"] == 0
        listed = daemon.dispatch({"cmd": "whitelist_list", "site": "site1"}, peer_uid=0)
        assert listed["data"][0]["path"] == daemon._canonical_path(target)
        row_id = listed["data"][0]["id"]
        assert daemon.dispatch(
            {"cmd": "whitelist_remove", "id": row_id, "site": "site1"}, peer_uid=0
        )["ok"]
        third = daemon.dispatch({"cmd": "scan", "path": str(target)}, peer_uid=0)
        assert third["data"]["findings_count"] >= 1
    finally:
        daemon.state.close()


def test_scan_records_and_dedupes_incidents(tmp_path: Path) -> None:
    target = _malicious_site_file(tmp_path)
    daemon = _daemon(tmp_path)
    try:
        assert daemon.dispatch({"cmd": "scan", "path": str(target)}, peer_uid=0)["ok"]
        first = daemon.dispatch({"cmd": "incidents", "site": "site1"}, peer_uid=0)["data"]
        assert first and first[0]["path"].endswith("evil.php")
        assert first[0]["engine"] == "a360"
        assert daemon.dispatch({"cmd": "scan", "path": str(target)}, peer_uid=0)["ok"]
        second = daemon.dispatch({"cmd": "incidents", "site": "site1"}, peer_uid=0)["data"]
        assert len(second) == len(first)
    finally:
        daemon.state.close()


def test_uninstall_schedules_systemd_run(tmp_path: Path, monkeypatch) -> None:
    calls = []

    class Proc:
        returncode = 0
        stdout = ""
        stderr = ""

    def fake_run(command, **kwargs):
        calls.append(command)
        return Proc()

    monkeypatch.setattr("antivirus360.daemon.server.subprocess.run", fake_run)
    daemon = _daemon(tmp_path)
    try:
        response = daemon.dispatch({"cmd": "uninstall"}, peer_uid=0)
        assert response["ok"], response
        assert calls and calls[0][0] == "systemd-run"
        assert "/usr/local/bin/a360" in calls[0]
    finally:
        daemon.state.close()


def test_uninstall_denied_even_for_panel_user(tmp_path: Path, monkeypatch) -> None:
    daemon = _daemon(tmp_path)
    monkeypatch.setattr(daemon, "_is_panel", lambda uid: True)
    try:
        response = daemon.dispatch({"cmd": "uninstall"}, peer_uid=12345)
        assert response == {"ok": False, "error": "no autorizado"}
    finally:
        daemon.state.close()


def test_clean_applies_ast_removal_and_clears_incident(tmp_path: Path, monkeypatch) -> None:
    target = _malicious_site_file(tmp_path)
    daemon = _daemon(tmp_path)
    try:
        daemon.state.record_incident(
            path=daemon._canonical_path(target),
            action="surgical",
            severity="critical",
            rule_ids=["R"],
            site="site1",
        )

        class Result:
            path = target
            logical_path = str(target)
            sha256 = "abc"
            findings: list = []
            ast = {
                "removal": {
                    "ranges": [{"rule_ids": ["R"], "start": 0, "end": 1}],
                    "confidence": "high",
                    "lint_ok": True,
                }
            }

        class Report:
            results = [Result()]

        class Entry:
            incident_id = "20260101T000000Z-deadbeef"

        monkeypatch.setattr(daemon.scanner, "scan", lambda path: Report())
        monkeypatch.setattr(
            "antivirus360.daemon.server.apply_removal", lambda *args, **kwargs: Entry()
        )
        response = daemon.dispatch({"cmd": "clean", "path": str(target)}, peer_uid=0)
        assert response["ok"], response
        assert response["data"]["applied"][0]["incident_id"] == Entry.incident_id
        assert daemon.dispatch({"cmd": "incidents", "site": "site1"}, peer_uid=0)["data"] == []
    finally:
        daemon.state.close()


def test_clean_rejects_path_outside_site_for_non_root(tmp_path: Path) -> None:
    daemon = _daemon(tmp_path)
    try:
        response = daemon.dispatch({"cmd": "clean", "path": str(tmp_path)}, peer_uid=1000)
        assert not response["ok"]
        assert "no autorizado" in response["error"]
    finally:
        daemon.state.close()


def test_learn_hash_and_unlearn(tmp_path: Path, monkeypatch) -> None:
    corpus = tmp_path / "corpus"
    (corpus / "infected").mkdir(parents=True)
    sample = corpus / "infected" / "sample.php"
    sample.write_text("<?php echo 1;", encoding="utf-8")
    monkeypatch.setattr("antivirus360.daemon.server.COMPARE_CORPUS", corpus)
    daemon = _daemon(tmp_path)
    try:
        learned = daemon.dispatch(
            {"cmd": "learn_hash", "path": "infected/sample.php"}, peer_uid=0
        )
        assert learned["ok"], learned
        digest = learned["data"]["sha256"]
        assert digest in daemon.scanner.config.hash_blacklist
        scanned = daemon.dispatch({"cmd": "scan", "path": str(sample)}, peer_uid=0)
        assert any(
            finding["rule_id"] == "A360-HASH-BLACKLIST"
            for result in scanned["data"]["results"]
            for finding in result["findings"]
        )
        listed = daemon.dispatch({"cmd": "hash_blacklist"}, peer_uid=0)["data"]
        assert listed[0]["sha256"] == digest
        assert daemon.dispatch({"cmd": "learn_hash", "path": "../x"}, peer_uid=0)["ok"] is False
        removed = daemon.dispatch({"cmd": "unlearn_hash", "id": listed[0]["id"]}, peer_uid=0)
        assert removed["data"]["removed"] is True
        assert digest not in daemon.scanner.config.hash_blacklist
        site_file = tmp_path / "virtual" / "site1" / "fst" / "var" / "www" / "html" / "x.php"
        site_file.parent.mkdir(parents=True)
        site_file.write_text("<?php echo 2;", encoding="utf-8")
        learned_site = daemon.dispatch(
            {"cmd": "learn_hash", "path": str(site_file)}, peer_uid=0
        )
        assert learned_site["ok"], learned_site
    finally:
        daemon.state.close()


def test_compare_sites_records_run(tmp_path: Path, monkeypatch) -> None:
    webroot = tmp_path / "virtual" / "site1" / "fst" / "var" / "www" / "html"
    webroot.mkdir(parents=True)
    (webroot / "evil.php").write_text("<?php system($_POST['cmd']);", encoding="utf-8")
    (webroot / "clean.php").write_text("<?php echo 1;", encoding="utf-8")
    monkeypatch.setattr(
        "antivirus360.daemon.server.clamav_scan_many",
        lambda paths, *args, **kwargs: {str(path): (True, "Test FOUND") for path in paths},
    )
    daemon = _daemon(tmp_path)
    try:
        response = daemon.dispatch({"cmd": "compare_sites"}, peer_uid=0)
        assert response["ok"], response
        data = response["data"]
        assert data["files"] == 2
        # ClamAV está simulado como positivo en todos los archivos.
        assert data["both"] + data["only_clamav"] == data["files"]
        runs = daemon.dispatch({"cmd": "comparison_runs"}, peer_uid=0)["data"]
        assert runs[0]["run_id"] == data["run_id"]
        rows = daemon.dispatch(
            {"cmd": "comparison_rows", "run_id": data["run_id"]}, peer_uid=0
        )["data"]
        assert {row["site"] for row in rows} == {"site1"}
        assert all(row["clamav"] for row in rows)
        incidents = daemon.state.list_incidents(site="site1")
        assert any(row["engine"] == "clamav" for row in incidents)
    finally:
        daemon.state.close()


def test_whitelist_rejects_foreign_site(tmp_path: Path) -> None:
    target = _malicious_site_file(tmp_path)
    daemon = _daemon(tmp_path)
    try:
        response = daemon.dispatch(
            {"cmd": "whitelist_add", "path": str(target), "site": "site2"}, peer_uid=0
        )
        assert not response["ok"]
        assert "no autorizado" in response["error"]
    finally:
        daemon.state.close()


def test_whitelist_add_requires_site_owner(tmp_path: Path, monkeypatch) -> None:
    target = _malicious_site_file(tmp_path)
    monkeypatch.setattr("antivirus360.daemon.server._path_uid", lambda path: 1234)
    daemon = _daemon(tmp_path)
    try:
        denied = daemon.dispatch(
            {"cmd": "whitelist_add", "path": str(target), "site": "site1"}, peer_uid=1000
        )
        assert not denied["ok"]
        assert "no autorizado" in denied["error"]
        allowed = daemon.dispatch(
            {"cmd": "whitelist_add", "path": str(target), "site": "site1"}, peer_uid=1234
        )
        assert allowed["ok"], allowed
    finally:
        daemon.state.close()


def test_whitelist_add_rejects_invalid_sha256(tmp_path: Path) -> None:
    target = _malicious_site_file(tmp_path)
    daemon = _daemon(tmp_path)
    try:
        response = daemon.dispatch(
            {"cmd": "whitelist_add", "path": str(target), "site": "site1", "sha256": "no-es-un-hash"},
            peer_uid=0,
        )
        assert not response["ok"]
        assert "hash" in response["error"]
    finally:
        daemon.state.close()


def test_whitelist_add_binds_the_provided_hash(tmp_path: Path) -> None:
    target = _malicious_site_file(tmp_path)
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    daemon = _daemon(tmp_path)
    try:
        response = daemon.dispatch(
            {"cmd": "whitelist_add", "path": str(target), "site": "site1", "sha256": digest},
            peer_uid=0,
        )
        assert response["ok"], response
        listed = daemon.dispatch({"cmd": "whitelist_list", "site": "site1"}, peer_uid=0)
        assert listed["data"][0]["sha256"] == digest
    finally:
        daemon.state.close()


def test_authenticate_is_fail_closed_without_secret(tmp_path: Path) -> None:
    daemon = _daemon(tmp_path)
    try:
        with pytest.raises(EnvelopeError):
            daemon.authenticate({"cmd": "ping"})
    finally:
        daemon.state.close()


def test_authenticate_accepts_signed_envelope(tmp_path: Path) -> None:
    secret = "a" * 64
    secret_file = tmp_path / "panel.secret"
    secret_file.write_text(secret, encoding="utf-8")
    scanner = Scanner(
        ScannerConfig(enable_yara=False, enable_php_ast=False, virtual_root=tmp_path / "virtual")
    )
    config = DaemonConfig(
        socket_path=tmp_path / "daemon.sock",
        state_db=tmp_path / "state.db",
        vault_dir=tmp_path / "vault",
        secret_file=secret_file,
    )
    daemon = Daemon(config, scanner)
    try:
        envelope = sign_envelope({"cmd": "ping"}, secret)
        assert daemon.authenticate(envelope) == {"cmd": "ping"}
        with pytest.raises(EnvelopeError):
            daemon.authenticate({"cmd": "ping"})
    finally:
        daemon.state.close()


def test_vault_diff_returns_patch_and_checks_site(tmp_path: Path) -> None:
    target = _malicious_site_file(tmp_path)
    daemon = _daemon(tmp_path)
    try:
        entry = daemon.vault.store(
            path=target,
            original=target.read_bytes(),
            proposed=b"<?php echo 1;",
            stat=target.stat(),
            site="site1",
            diff="--- a/evil.php\n+++ b/evil.php\n@@ -1 +1 @@\n-<?php system($_POST['cmd']);\n+<?php echo 1;\n",
        )
        response = daemon.dispatch(
            {"cmd": "vault_diff", "incident_id": entry.incident_id, "site": "site1"}, peer_uid=0
        )
        assert response["ok"], response
        assert "+<?php echo 1;" in response["data"]["diff"]
        denied = daemon.dispatch(
            {"cmd": "vault_diff", "incident_id": entry.incident_id, "site": "site2"}, peer_uid=0
        )
        assert not denied["ok"]
        as_root = daemon.dispatch(
            {"cmd": "vault_diff", "incident_id": entry.incident_id}, peer_uid=0
        )
        assert as_root["ok"], as_root
    finally:
        daemon.state.close()


def test_restore_from_vault(tmp_path: Path) -> None:
    target = _malicious_site_file(tmp_path)
    original = b"<?php echo 'legit';"
    target.write_bytes(original)
    daemon = _daemon(tmp_path)
    try:
        entry = daemon.vault.store(
            path=target,
            original=original,
            proposed=b"<?php echo 'cleaned';",
            stat=target.stat(),
            site="site1",
        )
        target.write_bytes(b"<?php echo 'cleaned';")
        listed = daemon.dispatch({"cmd": "vault_list", "site": "site1"}, peer_uid=0)
        assert [item["incident_id"] for item in listed["data"]] == [entry.incident_id]
        denied = daemon.dispatch(
            {"cmd": "restore", "incident_id": entry.incident_id, "site": "site2"}, peer_uid=0
        )
        assert not denied["ok"]
        restored = daemon.dispatch(
            {"cmd": "restore", "incident_id": entry.incident_id, "site": "site1"}, peer_uid=0
        )
        assert restored["ok"], restored
        assert target.read_bytes() == original
        # El administrador ve todas las copias y puede restaurar sin sitio.
        all_entries = daemon.dispatch({"cmd": "vault_list"}, peer_uid=0)
        assert all_entries["ok"]
        assert {item["site"] for item in all_entries["data"]} == {"site1"}
        target.write_bytes(b"<?php echo 'cleaned2';")
        restored_admin = daemon.dispatch(
            {"cmd": "restore", "incident_id": entry.incident_id}, peer_uid=0
        )
        assert restored_admin["ok"], restored_admin
        assert target.read_bytes() == original
    finally:
        daemon.state.close()


def test_incident_paths_are_normalized_to_fst_view(tmp_path: Path) -> None:
    target = _malicious_site_file(tmp_path)
    daemon = _daemon(tmp_path)
    try:
        incident = daemon._record_incident(
            path=str(target), action="surgical", severity="high", rule_ids=["R"], site="site1"
        )
        assert incident is not None
        expected_tail = str(
            Path("site1") / "fst" / "var" / "www" / "html" / "evil.php"
        )
        assert incident["path"].endswith(expected_tail)
        listed = daemon.dispatch({"cmd": "incidents", "site": "site1"}, peer_uid=0)["data"]
        assert listed[0]["path"] == incident["path"]
    finally:
        daemon.state.close()


def test_whitelist_paths_are_normalized(tmp_path: Path) -> None:
    target = _malicious_site_file(tmp_path)
    daemon = _daemon(tmp_path)
    try:
        response = daemon.dispatch(
            {"cmd": "whitelist_add", "path": str(target), "site": "site1"}, peer_uid=0
        )
        assert response["ok"], response
        canonical = response["data"]["path"]
        assert canonical.endswith(str(Path("fst") / "var" / "www" / "html" / "evil.php"))
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        assert daemon.state.is_whitelisted(canonical, digest, "R")
    finally:
        daemon.state.close()


def test_watchdog_remediation_runs_when_enabled(tmp_path: Path, monkeypatch) -> None:
    target = _malicious_site_file(tmp_path)
    scanner = Scanner(
        ScannerConfig(enable_yara=False, enable_php_ast=False, virtual_root=tmp_path / "virtual")
    )
    config = DaemonConfig(
        socket_path=tmp_path / "daemon.sock",
        state_db=tmp_path / "state.db",
        vault_dir=tmp_path / "vault",
        secret_file=tmp_path / "panel.secret",
        watch_paths=(tmp_path / "virtual",),
        watch_remediate=True,
    )
    daemon = Daemon(config, scanner)
    calls: list[tuple[Path, str]] = []
    monkeypatch.setattr(
        daemon,
        "_clean_path",
        lambda path, site: calls.append((path, site)) or {"ok": True, "data": {}},
    )
    try:
        daemon._on_watch_event(target)
        assert calls == [(target, "site1")]
    finally:
        daemon.state.close()


def test_scan_with_clamav_batches_all_files(tmp_path: Path, monkeypatch) -> None:
    daemon = _daemon(tmp_path)
    calls: list[list[Path]] = []

    def fake_many(paths, clamscan, timeout):
        calls.append(list(paths))
        return {str(paths[0]): (True, f"{paths[0]}: Test.Sig FOUND")}

    monkeypatch.setattr("antivirus360.daemon.server.clamav_scan_many", fake_many)

    class Result:
        def __init__(self, path: Path) -> None:
            self.path = path
            self.error = None
            self.sha256 = "a" * 64

    class Report:
        results = [
            Result(tmp_path / "a.php"),
            Result(tmp_path / "b.php"),
            Result(tmp_path / "c.php"),
        ]

    try:
        outcome = daemon._scan_with_clamav(Report(), "site1")
        assert len(calls) == 1
        assert len(calls[0]) == 3
        assert outcome["hits"] == 1
    finally:
        daemon.state.close()


def test_waf_rules_toggle_writes_secrule_remove(tmp_path: Path) -> None:
    (tmp_path / "httpd" / "site1").mkdir(parents=True)
    daemon = _daemon(tmp_path)
    daemon.config.httpd_conf_dir = tmp_path / "httpd"
    daemon.config.httpd_reload = False
    try:
        listed = daemon.dispatch({"cmd": "waf_rules", "site": "site1"}, peer_uid=0)
        assert listed["ok"], listed
        assert listed["data"]["disabled"] == []

        disabled = daemon.dispatch(
            {"cmd": "waf_rules", "site": "site1", "action": "disable", "rule_id": "900008"},
            peer_uid=0,
        )
        assert disabled["ok"], disabled
        rule_file = tmp_path / "httpd" / "site1" / "antivirus360-waf.conf"
        assert "SecRuleRemoveById 900008" in rule_file.read_text(encoding="utf-8")

        again = daemon.dispatch({"cmd": "waf_rules", "site": "site1"}, peer_uid=0)
        assert again["data"]["disabled"] == ["900008"]

        enabled = daemon.dispatch(
            {"cmd": "waf_rules", "site": "site1", "action": "enable", "rule_id": "900008"},
            peer_uid=0,
        )
        assert enabled["ok"], enabled
        assert not rule_file.exists()

        assert not daemon.dispatch(
            {"cmd": "waf_rules", "site": "site1", "action": "disable", "rule_id": "123456"},
            peer_uid=0,
        )["ok"]
        assert not daemon.dispatch({"cmd": "waf_rules", "site": "site1"}, peer_uid=1000)["ok"]
    finally:
        daemon.state.close()


def test_waf_rules_rolls_back_when_httpd_test_fails(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "httpd" / "site1").mkdir(parents=True)

    class Proc:
        returncode = 1
        stdout = ""
        stderr = "Syntax error"

    monkeypatch.setattr(
        "antivirus360.daemon.server.subprocess.run", lambda *args, **kwargs: Proc()
    )
    daemon = _daemon(tmp_path)
    daemon.config.httpd_conf_dir = tmp_path / "httpd"
    daemon.config.httpd_reload = True
    try:
        response = daemon.dispatch(
            {"cmd": "waf_rules", "site": "site1", "action": "disable", "rule_id": "900008"},
            peer_uid=0,
        )
        assert not response["ok"]
        assert daemon.state.list_waf_rules("site1") == []
        assert not (tmp_path / "httpd" / "site1" / "antivirus360-waf.conf").exists()
    finally:
        daemon.state.close()


def test_waf_events_ingests_modsec_log(tmp_path: Path) -> None:
    line = (
        "[Thu Dec 17 12:00:00.123456 2026] [security2:error] [pid 1:tid 2] "
        "[client 203.0.113.5:54321] ModSecurity: Access denied with code 403 (phase 2). "
        '[id "900001"] [msg "A360-900001"] [hostname "www.ejemplo.test"] '
        '[uri "/wp-content/uploads/evil.php"]'
    )
    log = tmp_path / "error_log"
    log.write_text(line + "\n", encoding="utf-8")
    daemon = _daemon(tmp_path)
    daemon.config.waf_logs = (log,)
    try:
        assert not daemon.dispatch({"cmd": "waf_events"}, peer_uid=1000)["ok"]
        response = daemon.dispatch({"cmd": "waf_events"}, peer_uid=0)
        assert response["ok"], response
        assert response["data"]["count"] == 1
        assert response["data"]["events"][0]["rule_id"] == "900001"
        second = daemon.dispatch({"cmd": "waf_events"}, peer_uid=0)
        assert second["data"]["ingest"]["new"] == 0
    finally:
        daemon.state.close()


def test_host_audit_requires_privilege(tmp_path: Path) -> None:
    daemon = _daemon(tmp_path)
    try:
        assert not daemon.dispatch({"cmd": "host_audit"}, peer_uid=1000)["ok"]
        response = daemon.dispatch({"cmd": "host_audit"}, peer_uid=0)
        assert response["ok"], response
        assert "inventory" in response["data"]
    finally:
        daemon.state.close()


def test_cms_verify_requires_site_and_reports_no_cms(tmp_path: Path) -> None:
    (tmp_path / "virtual" / "site1" / "fst" / "var" / "www" / "html").mkdir(parents=True)
    daemon = _daemon(tmp_path)
    try:
        assert not daemon.dispatch({"cmd": "cms_verify"}, peer_uid=0)["ok"]
        assert not daemon.dispatch({"cmd": "cms_verify", "site": "site1"}, peer_uid=1000)["ok"]
        response = daemon.dispatch({"cmd": "cms_verify", "site": "site1"}, peer_uid=0)
        assert not response["ok"]
        assert "CMS" in response["error"]
    finally:
        daemon.state.close()


def test_db_scan_and_apply_from_daemon(tmp_path: Path, monkeypatch) -> None:
    webroot = tmp_path / "virtual" / "site1" / "fst" / "var" / "www" / "html"
    webroot.mkdir(parents=True)
    (webroot / "wp-config.php").write_text("<?php // config\n", encoding="utf-8")

    class FakeDatabase:
        def __init__(self) -> None:
            self.rows = [{"id": 1, "option_value": "<script>eval(atob('x'))</script>"}]
            self.updated: list[tuple[str, dict, str, str]] = []

        def tables(self) -> list[str]:
            return ["wp_options"]

        def columns(self, table: str) -> list[tuple[str, str, bool]]:
            return [("id", "int", True), ("option_value", "longtext", False)]

        def iter_rows(self, table, columns, key_columns, batch=500):
            yield from list(self.rows)

        def fetch_row(self, table, keys, columns):
            return dict(self.rows[0])

        def update(self, table, keys, column, value) -> None:
            self.rows[0][column] = value
            self.updated.append((table, keys, column, value))

        def close(self) -> None:
            pass

    database = FakeDatabase()
    credential = DbCredential(
        cms="wordpress",
        source=webroot / "wp-config.php",
        database="wp",
        user="wp",
        password="secret",
    )
    daemon = _daemon(tmp_path)
    monkeypatch.setattr(
        "antivirus360.daemon.server.discover_databases", lambda root: [credential]
    )
    monkeypatch.setattr(
        "antivirus360.daemon.server.PymysqlDatabase", lambda credential: database
    )
    try:
        scanned = daemon.dispatch({"cmd": "db_scan", "site": "site1"}, peer_uid=0)
        assert scanned["ok"], scanned
        findings = scanned["data"][0]["findings"]
        assert findings and findings[0]["cleanable"]
        digest = findings[0]["original_sha256"]

        applied = daemon.dispatch(
            {"cmd": "db_apply", "site": "site1", "sha256": digest}, peer_uid=0
        )
        assert applied["ok"], applied
        record = applied["data"][0]["result"]["applied"][0]
        assert record["written"] is True
        assert database.updated
        assert daemon.vault.list()
    finally:
        daemon.state.close()
