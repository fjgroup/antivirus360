from __future__ import annotations

from pathlib import Path

from antivirus360.config import ScannerConfig
from antivirus360.daemon import Daemon, DaemonConfig
from antivirus360.scanner import Scanner


def _daemon(tmp_path: Path) -> Daemon:
    scanner = Scanner(
        ScannerConfig(enable_yara=False, enable_php_ast=False, virtual_root=tmp_path / "virtual")
    )
    config = DaemonConfig(socket_path=tmp_path / "daemon.sock", state_db=tmp_path / "state.db")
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
