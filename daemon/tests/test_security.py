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
