from __future__ import annotations

from pathlib import Path

from antivirus360.config import ScannerConfig
from antivirus360.daemon import Daemon, DaemonConfig
from antivirus360.scanner import Scanner


def _daemon(tmp_path: Path) -> Daemon:
    scanner = Scanner(ScannerConfig(enable_yara=False, enable_php_ast=False))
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


def test_scan_requires_root(tmp_path: Path) -> None:
    daemon = _daemon(tmp_path)
    try:
        response = daemon.dispatch({"cmd": "scan", "path": str(tmp_path)}, peer_uid=1000)
        assert not response["ok"]
        assert "no autorizado" in response["error"]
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
        incidents = daemon.dispatch({"cmd": "incidents", "site": "site1"}, peer_uid=1000)
        assert incidents["data"][0]["path"] == "/x.php"
        assert daemon.dispatch({"cmd": "nope"}, peer_uid=0)["ok"] is False
    finally:
        daemon.state.close()
