from __future__ import annotations

from pathlib import Path

from antivirus360.config import ScannerConfig
from antivirus360.daemon import Daemon, DaemonConfig
from antivirus360.notifications import (
    NotifyConfig,
    compose_message,
    is_valid_email,
    load_notify_config,
    notify_incidents,
    save_notify_config,
)
from antivirus360.scanner import Scanner


def test_email_validation() -> None:
    assert is_valid_email("admin@example.com")
    assert not is_valid_email("sin-arroba")
    assert not is_valid_email("a@b")
    assert not is_valid_email("a b@example.com")


def test_load_and_save_notify_config_roundtrip(tmp_path: Path) -> None:
    path = tmp_path / "notify.json"
    assert load_notify_config(path) == NotifyConfig()
    saved = save_notify_config(NotifyConfig(admin_email="ops@example.com", enabled=False), path)
    assert saved == path
    loaded = load_notify_config(path)
    assert loaded.admin_email == "ops@example.com"
    assert loaded.enabled is False
    path.write_text("{roto", encoding="utf-8")
    assert load_notify_config(path) == NotifyConfig()


def test_invalid_email_in_file_is_ignored(tmp_path: Path) -> None:
    path = tmp_path / "notify.json"
    path.write_text('{"admin_email": "no-es-correo", "enabled": true}', encoding="utf-8")
    assert load_notify_config(path).admin_email == ""


def test_compose_message_lists_incidents() -> None:
    config = NotifyConfig(admin_email="admin@example.com")
    message = compose_message(
        config,
        [
            {
                "site": "site1",
                "engine": "a360",
                "path": "/home/virtual/site1/shadow/var/www/html/x.php",
                "rule_ids": ["A360_PHP_Shell_Request"],
                "severity": "high",
                "action": "surgical",
            }
        ],
        hostname="srv1",
    )
    assert message["To"] == "admin@example.com"
    assert "1 detección(es)" in message["Subject"]
    body = message.get_content()
    assert "site1" in body
    assert "A360_PHP_Shell_Request" in body
    assert "srv1" in body


def test_notify_incidents_skips_when_disabled_or_empty(monkeypatch) -> None:
    calls = []
    monkeypatch.setattr(
        "antivirus360.notifications.send_message", lambda message: calls.append(message) or {"sent": True}
    )
    assert notify_incidents(NotifyConfig(admin_email=""), [{"path": "/x"}])["skipped"] is True
    assert (
        notify_incidents(NotifyConfig(admin_email="a@b.c", enabled=False), [{"path": "/x"}])["skipped"]
        is True
    )
    assert notify_incidents(NotifyConfig(admin_email="a@b.c"), [])["skipped"] is True
    assert calls == []

    result = notify_incidents(NotifyConfig(admin_email="a@b.c"), [{"path": "/x", "site": "s"}])
    assert result == {"sent": True}
    assert len(calls) == 1


def _daemon(tmp_path: Path) -> Daemon:
    scanner = Scanner(
        ScannerConfig(enable_yara=False, enable_php_ast=False, virtual_root=tmp_path / "virtual")
    )
    config = DaemonConfig(
        socket_path=tmp_path / "daemon.sock",
        state_db=tmp_path / "state.db",
        vault_dir=tmp_path / "vault",
        notify_file=tmp_path / "notify.json",
    )
    return Daemon(config, scanner)


def test_daemon_notify_settings_and_auth(tmp_path: Path) -> None:
    daemon = _daemon(tmp_path)
    try:
        denied = daemon.dispatch({"cmd": "notify_set", "admin_email": "a@b.c"}, peer_uid=1000)
        assert not denied["ok"]

        invalid = daemon.dispatch({"cmd": "notify_set", "admin_email": "malo"}, peer_uid=0)
        assert not invalid["ok"]
        assert "inválido" in invalid["error"]

        saved = daemon.dispatch(
            {"cmd": "notify_set", "admin_email": "admin@example.com", "enabled": True},
            peer_uid=0,
        )
        assert saved["ok"], saved
        assert saved["data"]["admin_email"] == "admin@example.com"
        loaded = daemon.dispatch({"cmd": "notify_get"}, peer_uid=0)
        assert loaded["data"]["admin_email"] == "admin@example.com"

        # El archivo persiste y el daemon lo usa para avisar.
        file_config = load_notify_config(tmp_path / "notify.json")
        assert file_config.admin_email == "admin@example.com"
    finally:
        daemon.state.close()


def test_daemon_notifies_once_for_new_incident(tmp_path: Path, monkeypatch) -> None:
    sent: list[list[dict]] = []
    monkeypatch.setattr(
        "antivirus360.daemon.server.notify_incidents",
        lambda config, incidents, **kwargs: sent.append(list(incidents)) or {"sent": True},
    )
    daemon = _daemon(tmp_path)
    try:
        daemon.dispatch(
            {"cmd": "notify_set", "admin_email": "admin@example.com", "enabled": True},
            peer_uid=0,
        )
        first = daemon._record_incident(
            path="/home/virtual/site1/shadow/var/www/html/x.php",
            action="surgical",
            severity="high",
            rule_ids=["R1"],
            site="site1",
        )
        assert first is not None
        daemon._notify_incidents([first])
        again = daemon._record_incident(
            path="/home/virtual/site1/shadow/var/www/html/x.php",
            action="surgical",
            severity="high",
            rule_ids=["R1"],
            site="site1",
        )
        assert again is None  # ya existía: no se vuelve a avisar
        assert len(sent) == 1
        assert sent[0][0]["rule_ids"] == ["R1"]
    finally:
        daemon.state.close()
