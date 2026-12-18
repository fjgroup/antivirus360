from __future__ import annotations

import time
from pathlib import Path

import pytest

from antivirus360.config import ScannerConfig
from antivirus360.daemon import Daemon, DaemonConfig
from antivirus360.scanner import Scanner
from antivirus360.security import (
    EnvelopeError,
    ReplayCache,
    open_envelope,
    sign_envelope,
)

SECRET = "a" * 64


def test_signed_envelope_roundtrip() -> None:
    envelope = sign_envelope({"cmd": "status", "site": "site1"}, SECRET)

    assert envelope["q"] == '{"cmd":"status","site":"site1"}'
    assert open_envelope(envelope, SECRET) == {"cmd": "status", "site": "site1"}


def test_tampered_payload_is_rejected() -> None:
    envelope = sign_envelope({"cmd": "status"}, SECRET)
    envelope["q"] = envelope["q"].replace("status", "shutdown")

    with pytest.raises(EnvelopeError, match="firma inválida"):
        open_envelope(envelope, SECRET)


def test_wrong_secret_is_rejected() -> None:
    envelope = sign_envelope({"cmd": "ping"}, SECRET)

    with pytest.raises(EnvelopeError, match="firma inválida"):
        open_envelope(envelope, "b" * 64)


def test_expired_envelope_is_rejected() -> None:
    now = time.time()
    envelope = sign_envelope({"cmd": "ping"}, SECRET, now=now - 400)

    with pytest.raises(EnvelopeError, match="expirada"):
        open_envelope(envelope, SECRET, now=now)


def test_replayed_nonce_is_rejected() -> None:
    now = time.time()
    replay = ReplayCache()
    envelope = sign_envelope({"cmd": "ping"}, SECRET, now=now)

    assert open_envelope(envelope, SECRET, replay, now=now) == {"cmd": "ping"}
    with pytest.raises(EnvelopeError, match="nonce reutilizado"):
        open_envelope(envelope, SECRET, replay, now=now)


def test_replay_cache_purges_expired_nonces() -> None:
    cache = ReplayCache()

    assert cache.remember("nonce-1", now=1000)
    assert not cache.remember("nonce-1", now=1001)
    # Pasada la ventana, el nonce caducado se purga sin reconstruir el dict.
    assert cache.remember("nonce-1", now=1000 + 601)
    assert list(cache._seen) == ["nonce-1"]


def test_legacy_request_without_envelope_is_rejected_when_signed() -> None:
    with pytest.raises(EnvelopeError, match="sobre de petición inválido"):
        open_envelope({"cmd": "ping"}, SECRET)


def _daemon(tmp_path: Path, secret_file: Path) -> Daemon:
    scanner = Scanner(
        ScannerConfig(enable_yara=False, enable_php_ast=False, virtual_root=tmp_path / "virtual")
    )
    config = DaemonConfig(
        socket_path=tmp_path / "daemon.sock",
        state_db=tmp_path / "state.db",
        vault_dir=tmp_path / "vault",
        secret_file=secret_file,
    )
    return Daemon(config, scanner)


def test_daemon_loads_secret_and_requires_signature(tmp_path: Path) -> None:
    secret_file = tmp_path / "panel.secret"
    secret_file.write_text(SECRET + "\n", encoding="utf-8")
    daemon = _daemon(tmp_path, secret_file)
    try:
        assert daemon._secret == SECRET
        envelope = sign_envelope({"cmd": "ping"}, SECRET)
        assert open_envelope(envelope, daemon._secret) == {"cmd": "ping"}
    finally:
        daemon.state.close()


def test_daemon_without_secret_file_allows_unsigned(tmp_path: Path) -> None:
    daemon = _daemon(tmp_path, tmp_path / "missing.secret")
    try:
        assert daemon._secret is None
        assert daemon.dispatch({"cmd": "ping"}, peer_uid=1000)["ok"]
    finally:
        daemon.state.close()


def test_kid_bound_to_hmac_and_rejects_strip_or_swap() -> None:
    from antivirus360.security import open_envelope_keyring

    keyring = {"root": SECRET, "panel": "b" * 64, "site1": "c" * 64}
    env = sign_envelope({"cmd": "host_audit"}, keyring["panel"], key_id="panel")
    assert env["kid"] == "panel"
    req, kid = open_envelope_keyring(env, keyring)
    assert req == {"cmd": "host_audit"}
    assert kid == "panel"

    swapped = dict(env, kid="root")
    with pytest.raises(EnvelopeError, match="firma inválida"):
        open_envelope_keyring(swapped, keyring)

    stripped = dict(env)
    stripped.pop("kid")
    with pytest.raises(EnvelopeError, match="firma inválida"):
        open_envelope_keyring(stripped, keyring)


def test_token_keyring_auto_reloads_and_daemon_enforces_scopes(tmp_path: Path, monkeypatch) -> None:
    from antivirus360.security import issue_site_token, list_site_tokens, revoke_site_token

    secret_file = tmp_path / "panel.secret"
    panel_token_file = tmp_path / "panel.token"
    tokens_dir = tmp_path / "tokens"
    secret_file.write_text(SECRET + "\n", encoding="utf-8")
    panel_secret = "d" * 64
    panel_token_file.write_text(panel_secret + "\n", encoding="utf-8")

    web1 = tmp_path / "virtual" / "site1" / "fst" / "var" / "www" / "html"
    web1.mkdir(parents=True)
    (web1 / "ok.php").write_text("<?php echo 1;", encoding="utf-8")
    web2 = tmp_path / "virtual" / "site2" / "fst" / "var" / "www" / "html"
    web2.mkdir(parents=True)
    (web2 / "ok.php").write_text("<?php echo 2;", encoding="utf-8")

    scanner = Scanner(
        ScannerConfig(enable_yara=False, enable_php_ast=False, virtual_root=tmp_path / "virtual")
    )
    daemon = Daemon(
        DaemonConfig(
            socket_path=tmp_path / "daemon.sock",
            state_db=tmp_path / "state.db",
            vault_dir=tmp_path / "vault",
            secret_file=secret_file,
            panel_token_file=panel_token_file,
            tokens_dir=tokens_dir,
        ),
        scanner,
    )
    monkeypatch.setattr("antivirus360.daemon.server._uid_for_user", lambda _u: 999)
    try:
        site1_secret, token_path = issue_site_token("site1", tokens_dir)
        assert token_path.is_file()
        assert [row["site"] for row in list_site_tokens(tokens_dir)] == ["site1"]

        # El token de panel se autentica como 'panel' y nunca puede apagar ni desinstalar,
        # ni siquiera con peer_uid=0.
        panel_env = sign_envelope({"cmd": "shutdown"}, panel_secret, key_id="panel")
        req, scope = daemon.authenticate_with_scope(panel_env)
        assert scope == "panel"
        assert daemon.dispatch(req, peer_uid=0, auth_scope=scope) == {
            "ok": False,
            "error": "no autorizado",
        }
        uninstall_env = sign_envelope({"cmd": "uninstall"}, panel_secret, key_id="panel")
        u_req, u_scope = daemon.authenticate_with_scope(uninstall_env)
        assert daemon.dispatch(u_req, peer_uid=0, auth_scope=u_scope) == {
            "ok": False,
            "error": "no autorizado",
        }

        # El token aislado de site1 solo puede operar dentro de site1.
        site1_env = sign_envelope({"cmd": "scan", "path": str(web1)}, site1_secret, key_id="site1")
        s_req, s_scope = daemon.authenticate_with_scope(site1_env)
        assert s_scope == "site:site1"
        assert daemon.dispatch(s_req, peer_uid=999, auth_scope=s_scope)["ok"] is True

        cross_env = sign_envelope({"cmd": "scan", "path": str(web2)}, site1_secret, key_id="site1")
        c_req, c_scope = daemon.authenticate_with_scope(cross_env)
        assert daemon.dispatch(c_req, peer_uid=999, auth_scope=c_scope) == {
            "ok": False,
            "error": "no autorizado",
        }
        admin_env = sign_envelope({"cmd": "host_audit"}, site1_secret, key_id="site1")
        a_req, a_scope = daemon.authenticate_with_scope(admin_env)
        assert daemon.dispatch(a_req, peer_uid=0, auth_scope=a_scope) == {
            "ok": False,
            "error": "no autorizado",
        }

        # Tras revocar el token, el llavero lo rechaza de inmediato sin reiniciar el daemon.
        assert revoke_site_token("site1", tokens_dir) is True
        reused = sign_envelope({"cmd": "ping"}, site1_secret, key_id="site1")
        with pytest.raises(EnvelopeError, match="firma inválida"):
            daemon.authenticate_with_scope(reused)
    finally:
        daemon.state.close()

