from __future__ import annotations

import hashlib
import os
import time
from pathlib import Path

import pytest

from antivirus360.vault import Vault, VaultError, apply_ranges, apply_removal, atomic_write


def test_apply_ranges_removes_bytes() -> None:
    data = b"<?php\neval(1);\nkeep();\n"

    assert apply_ranges(data, [{"start": 6, "end": 13}]) == b"<?php\n\nkeep();\n"


def test_apply_ranges_rejects_invalid_range() -> None:
    with pytest.raises(VaultError):
        apply_ranges(b"abc", [{"start": 1, "end": 99}])


def test_store_and_restore_roundtrip(tmp_path: Path) -> None:
    target = tmp_path / "wp-config.php"
    original = b"<?php echo 1;\n"
    target.write_bytes(original)
    vault = Vault(tmp_path / "vault")

    entry = vault.store(
        path=target,
        original=original,
        proposed=b"<?php\n",
        stat=target.stat(),
        site="site1",
        rule_ids=["A360-AST-EVAL"],
        diff="--- a\n+++ b\n",
    )

    assert (entry.directory / "original.bak.gz").is_file()
    assert (entry.directory / "patch.diff").is_file()
    assert vault.load(entry.incident_id).metadata["sha256_before"] == hashlib.sha256(original).hexdigest()

    target.write_bytes(b"<?php\n")
    assert vault.restore(entry.incident_id) == target
    assert target.read_bytes() == original
    assert vault.load(entry.incident_id).metadata["restored_at"]


def test_restore_rejects_target_outside_safe_root(tmp_path: Path) -> None:
    virtual = tmp_path / "virtual"
    (virtual / "site1" / "fst").mkdir(parents=True)
    outside = tmp_path / "outside.php"
    outside.write_bytes(b"<?php echo 'fuera';\n")
    vault = Vault(tmp_path / "vault", safe_root=virtual)
    entry = vault.store(
        path=outside,
        original=outside.read_bytes(),
        proposed=None,
        stat=outside.stat(),
    )

    with pytest.raises(ValueError, match="fuera de"):
        vault.restore(entry.incident_id)


@pytest.mark.skipif(os.name != "posix", reason="symlinks POSIX")
def test_restore_rejects_symlink_parent(tmp_path: Path) -> None:
    virtual = tmp_path / "virtual"
    site_root = virtual / "site1" / "fst"
    site_root.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    (site_root / "link").symlink_to(outside)
    target = site_root / "link" / "evil.php"
    target.write_bytes(b"<?php echo 1;\n")
    vault = Vault(tmp_path / "vault", safe_root=virtual)
    entry = vault.store(
        path=target,
        original=target.read_bytes(),
        proposed=None,
        stat=target.stat(),
    )

    with pytest.raises(ValueError, match="fuera de|symlink"):
        vault.restore(entry.incident_id)


def test_apply_removal_writes_and_can_rollback(tmp_path: Path) -> None:
    content = b"<?php\nfunction ok() {}\neval(base64_decode('x'));\n"
    target = tmp_path / "functions.php"
    target.write_bytes(content)
    vault = Vault(tmp_path / "vault")
    start = content.index(b"eval")
    end = content.index(b"\n", start) - 1

    entry = apply_removal(
        target,
        [{"start": start, "end": end}],
        vault,
        site="site1",
        expected_sha256=hashlib.sha256(content).hexdigest(),
    )

    cleaned = target.read_bytes()
    assert b"eval" not in cleaned
    assert b"function ok" in cleaned
    assert vault.load(entry.incident_id).metadata["applied_at"]

    vault.restore(entry.incident_id)
    assert target.read_bytes() == content


def test_apply_removal_aborts_on_changed_file(tmp_path: Path) -> None:
    target = tmp_path / "a.php"
    target.write_bytes(b"<?php eval(1);")
    vault = Vault(tmp_path / "vault")

    with pytest.raises(VaultError):
        apply_removal(target, [{"start": 6, "end": 12}], vault, expected_sha256="0" * 64)

    assert target.read_bytes() == b"<?php eval(1);"
    assert vault.list() == []


def test_restore_rejects_other_path(tmp_path: Path) -> None:
    target = tmp_path / "a.php"
    target.write_bytes(b"<?php echo 1;")
    vault = Vault(tmp_path / "vault")
    entry = vault.store(path=target, original=target.read_bytes(), proposed=None, stat=target.stat())

    with pytest.raises(VaultError):
        vault.restore(entry.incident_id, expected_path=tmp_path / "other.php")


def test_store_blob_is_not_restorable_as_file(tmp_path: Path) -> None:
    vault = Vault(tmp_path / "vault")
    entry = vault.store_blob(
        site="site1",
        action="db_surgical",
        identifier="wp_options.option_value",
        original=b"original",
        proposed=b"cleaned",
    )

    assert vault.load(entry.incident_id).metadata["kind"] == "blob"
    with pytest.raises(VaultError):
        vault.restore(entry.incident_id)


def test_prune_removes_old_incidents(tmp_path: Path) -> None:
    target = tmp_path / "a.php"
    target.write_bytes(b"<?php echo 1;")
    vault = Vault(tmp_path / "vault")
    entry = vault.store(path=target, original=target.read_bytes(), proposed=None, stat=target.stat())
    old = time.time() - 40 * 86400
    os.utime(entry.directory, (old, old))

    assert vault.prune(days=30) == 1
    assert vault.list() == []


@pytest.mark.skipif(os.name != "posix", reason="permisos POSIX")
def test_vault_permissions(tmp_path: Path) -> None:
    target = tmp_path / "a.php"
    target.write_bytes(b"<?php echo 1;")
    vault = Vault(tmp_path / "vault")
    entry = vault.store(path=target, original=target.read_bytes(), proposed=None, stat=target.stat())

    assert entry.directory.stat().st_mode & 0o777 == 0o700
    assert (entry.directory / "metadata.json").stat().st_mode & 0o777 == 0o600


def test_quarantine_removes_file_and_restores_it(tmp_path: Path) -> None:
    target = tmp_path / "shell.php"
    original = b"<?php eval($_POST['x']);"
    target.write_bytes(original)
    vault = Vault(tmp_path / "vault")

    entry = vault.quarantine(
        path=target,
        site="site1",
        rule_ids=["A360-AST-EVAL"],
        expected_sha256=hashlib.sha256(original).hexdigest(),
    )

    assert not target.exists()
    assert entry.metadata["action"] == "quarantine"
    assert entry.metadata["quarantined"] is True
    assert entry.metadata["applied_at"]

    vault.restore(entry.incident_id)
    assert target.read_bytes() == original


def test_quarantine_aborts_when_file_changed(tmp_path: Path) -> None:
    target = tmp_path / "shell.php"
    target.write_bytes(b"<?php eval(1);")
    vault = Vault(tmp_path / "vault")

    with pytest.raises(VaultError):
        vault.quarantine(path=target, expected_sha256="0" * 64)

    assert target.exists()
    assert vault.list() == []


def test_atomic_write_chown_before_chmod(tmp_path: Path, monkeypatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr(os, "chown", lambda *args: calls.append("chown"), raising=False)
    monkeypatch.setattr(os, "chmod", lambda *args: calls.append("chmod"))
    target = tmp_path / "a.php"

    atomic_write(target, b"x", mode=0o644, uid=1, gid=1)

    assert calls == ["chown", "chmod"]


def test_atomic_write_aborts_if_chown_fails(tmp_path: Path, monkeypatch) -> None:
    def deny(*args: object) -> None:
        raise PermissionError("no permitido")

    monkeypatch.setattr(os, "chown", deny, raising=False)
    target = tmp_path / "a.php"
    target.write_bytes(b"original")

    with pytest.raises(OSError):
        atomic_write(target, b"nuevo", mode=0o600, uid=12345, gid=12345)

    assert target.read_bytes() == b"original"


def test_vault_rejects_invalid_incident_id_and_site(tmp_path: Path) -> None:
    vault = Vault(tmp_path / "vault")
    target = tmp_path / "a.php"
    target.write_bytes(b"<?php echo 1;")
    entry = vault.store(
        path=target,
        original=b"<?php echo 1;",
        proposed=None,
        stat=target.stat(),
        site="site1",
    )

    for bad_id in ("*", "../escape", f"../site1/{entry.incident_id}", "bad"):
        with pytest.raises(VaultError):
            vault.load(bad_id)

    for bad_site in ("*", "../other", "site/sub", "site with spaces"):
        assert vault.list(site=bad_site) == []
        with pytest.raises(VaultError):
            vault.store(
                path=target,
                original=b"<?php echo 1;",
                proposed=None,
                stat=target.stat(),
                site=bad_site,
            )


def test_vault_list_skips_corrupt_metadata_and_respects_limit(tmp_path: Path) -> None:
    target = tmp_path / "a.php"
    target.write_bytes(b"<?php echo 1;")
    vault = Vault(tmp_path / "vault")

    first = vault.store(path=target, original=b"1", proposed=None, stat=target.stat(), site="site1")
    second = vault.store(path=target, original=b"2", proposed=None, stat=target.stat(), site="site1")
    corrupt_dir = vault.root / "site1" / "20260101T000000Z-00000000"
    corrupt_dir.mkdir(parents=True)
    (corrupt_dir / "metadata.json").write_text("{corrupto", encoding="utf-8")

    entries = vault.list("site1")
    assert {item.incident_id for item in entries} == {first.incident_id, second.incident_id}

    limited = vault.list("site1", limit=1)
    assert len(limited) == 1
    assert limited[0].incident_id in {first.incident_id, second.incident_id}
    assert vault.prune(days=0, require_resolved=True) == 0


