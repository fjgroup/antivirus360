from __future__ import annotations

import hashlib
import os
import time
from pathlib import Path

import pytest

from antivirus360.vault import Vault, VaultError, apply_ranges, apply_removal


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
