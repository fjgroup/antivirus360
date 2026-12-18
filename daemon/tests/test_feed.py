from __future__ import annotations

import hashlib
import io
import json
import zipfile
from pathlib import Path

import pytest

from antivirus360.config import ScannerConfig
from antivirus360.feed import (
    FeedError,
    apply_feed,
    current_version,
    load_manifest,
    sync_clamav_signatures,
)
from antivirus360.scanner import Scanner
from antivirus360.scanner.yara_engine import YARA_AVAILABLE


def _zip(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def _manifest(rules: bytes, version: str = "1", clamav: bytes | None = None) -> bytes:
    payload = {"version": version, "rules_sha256": hashlib.sha256(rules).hexdigest()}
    if clamav is not None:
        payload["clamav_sha256"] = hashlib.sha256(clamav).hexdigest()
    return json.dumps(payload).encode()


def _verifier(manifest: Path, signature: Path, key: str) -> None:
    assert manifest.read_bytes()
    assert signature.read_bytes() == b"sig"


def test_apply_feed_installs_and_backs_up(tmp_path: Path) -> None:
    root = tmp_path / "rules"
    rules1 = _zip({"yara/a.yar": b"rule a { condition: true }"})
    first = apply_feed(_manifest(rules1, "1"), b"sig", rules1, root, verifier=_verifier)

    assert first["version"] == "1"
    assert (root / "yara" / "a.yar").is_file()
    assert current_version(root) == "1"

    rules2 = _zip({"yara/b.yar": b"rule b { condition: true }"})
    second = apply_feed(_manifest(rules2, "2"), b"sig", rules2, root, verifier=_verifier)

    assert second["previous"] == "1"
    assert (root / "backup-1" / "a.yar").is_file()
    assert not (root / "yara" / "a.yar").exists()
    assert (root / "yara" / "b.yar").is_file()


def test_apply_feed_rejects_hash_mismatch(tmp_path: Path) -> None:
    rules = _zip({"yara/a.yar": b"x"})
    other = _zip({"yara/other.yar": b"y"})

    with pytest.raises(FeedError, match="no coincide"):
        apply_feed(_manifest(other), b"sig", rules, tmp_path, verifier=_verifier)


def test_apply_feed_rejects_invalid_signature(tmp_path: Path) -> None:
    rules = _zip({"yara/a.yar": b"x"})

    def reject(manifest: Path, signature: Path, key: str) -> None:
        raise FeedError("firma GPG inválida")

    with pytest.raises(FeedError, match="firma"):
        apply_feed(_manifest(rules), b"sig", rules, tmp_path, verifier=reject)
    assert not (tmp_path / "yara").exists()


def test_apply_feed_rejects_zip_traversal(tmp_path: Path) -> None:
    rules = _zip({"../evil.yar": b"x"})

    with pytest.raises(FeedError, match="insegura"):
        apply_feed(_manifest(rules), b"sig", rules, tmp_path, verifier=_verifier)


def test_apply_feed_installs_clamav(tmp_path: Path) -> None:
    rules = _zip({"yara/a.yar": b"x"})
    clamav = _zip({"clamav/test.ldb": b"x"})

    result = apply_feed(
        _manifest(rules, clamav=clamav),
        b"sig",
        rules,
        tmp_path,
        clamav_zip=clamav,
        verifier=_verifier,
    )

    assert result["clamav_files"] == 1
    assert (tmp_path / "clamav" / "test.ldb").is_file()


def test_manifest_validation() -> None:
    with pytest.raises(FeedError):
        load_manifest(b"{}")
    with pytest.raises(FeedError):
        load_manifest(b"no-json")


@pytest.mark.skipif(not YARA_AVAILABLE, reason="yara-python no instalado")
def test_reload_rules_refreshes_version(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "a.yar").write_text("rule a { condition: true }", encoding="utf-8")
    scanner = Scanner(
        ScannerConfig(enable_php_ast=False, rules_dir=rules)
    )
    try:
        before = scanner.rules_version
        (rules / "b.yar").write_text("rule b { condition: true }", encoding="utf-8")
        scanner.reload_rules()
        assert scanner.rules_version != before
    finally:
        scanner.close()


def test_sync_clamav_signatures_copies_removes_stale_and_reloads(tmp_path: Path, monkeypatch) -> None:
    import types

    src = tmp_path / "feed" / "clamav"
    src.mkdir(parents=True)
    db = tmp_path / "clamav_db"
    db.mkdir()

    (src / "rules.ldb").write_text("Sig1:0:*:4141\n", encoding="utf-8")
    (db / "a360-stale.ndb").write_text("old\n", encoding="utf-8")
    (db / "main.cvd").write_text("system-db\n", encoding="utf-8")

    reloads: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        reloads.append(list(cmd))
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("antivirus360.feed.subprocess.run", fake_run)

    first = sync_clamav_signatures(src, db)
    assert first["synced"] == 1
    assert first["removed"] == 1
    assert first["reloaded"] is True
    assert (db / "a360-rules.ldb").is_file()
    assert not (db / "a360-stale.ndb").exists()
    assert (db / "main.cvd").is_file()
    assert len(reloads) == 1

    # Segunda sincronización sin cambios no debe recargar clamd.
    second = sync_clamav_signatures(src, db)
    assert second["synced"] == 0
    assert second["unchanged"] == 1
    assert second["reloaded"] is False
    assert len(reloads) == 1

    # Directorio destino inexistente omite sin fallo.
    missing = sync_clamav_signatures(src, tmp_path / "nonexistent")
    assert missing["synced"] == 0
    assert "skipped" in missing

