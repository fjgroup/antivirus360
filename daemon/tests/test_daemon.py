from __future__ import annotations

from pathlib import Path

import pytest

from antivirus360.config import ScannerConfig
from antivirus360.daemon import Daemon, DaemonConfig
from antivirus360.scanner import Scanner


@pytest.fixture(autouse=True)
def _no_real_clamav(monkeypatch):
    """Los tests no deben invocar clamdscan del sistema."""
    monkeypatch.setattr(
        "antivirus360.daemon.server.clamav_scan", lambda *args, **kwargs: (False, "")
    )


def _daemon(tmp_path: Path) -> Daemon:
    scanner = Scanner(
        ScannerConfig(enable_yara=False, enable_php_ast=False, virtual_root=tmp_path / "virtual")
    )
    config = DaemonConfig(
        socket_path=tmp_path / "daemon.sock",
        state_db=tmp_path / "state.db",
        vault_dir=tmp_path / "vault",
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
        assert listed["data"][0]["path"] == str(target.resolve())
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


def test_clean_applies_ast_removal_and_clears_incident(tmp_path: Path, monkeypatch) -> None:
    target = _malicious_site_file(tmp_path)
    daemon = _daemon(tmp_path)
    try:
        daemon.state.record_incident(
            path=str(target), action="surgical", severity="critical", rule_ids=["R"], site="site1"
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
        "antivirus360.daemon.server.clamav_scan", lambda *args, **kwargs: (True, "Test FOUND")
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
