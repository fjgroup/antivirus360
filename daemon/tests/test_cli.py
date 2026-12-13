from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from antivirus360.cli import main
from antivirus360.vault import Vault

REPO_ROOT = Path(__file__).resolve().parents[2]
PHP_WORKER = REPO_ROOT / "php-ast-worker" / "bin" / "worker.php"
PHP_READY = shutil.which("php") is not None and (REPO_ROOT / "php-ast-worker" / "vendor" / "autoload.php").is_file()


def test_cli_clean_tree_exits_zero(fixtures_dir: Path, capsys) -> None:
    code = main(["scan", str(fixtures_dir / "clean"), "--no-yara", "--no-php-ast", "--json"])
    output = capsys.readouterr().out

    assert code == 0
    assert '"findings_count": 0' in output


def test_cli_infected_file_exits_one(fixtures_dir: Path, capsys) -> None:
    code = main(
        ["scan", str(fixtures_dir / "php" / "webshell.php"), "--no-yara", "--no-php-ast", "--json"]
    )
    output = capsys.readouterr().out

    assert code == 1
    assert "A360-PHP-SHELL-SUPERGLOBAL" in output


def test_cli_all_sites(tmp_path: Path, capsys) -> None:
    webroot = tmp_path / "site1" / "shadow" / "var" / "www" / "html"
    webroot.mkdir(parents=True)
    (webroot / "index.php").write_text("<?php echo 1;", encoding="utf-8")

    code = main(
        ["scan", "--all-sites", "--virtual-root", str(tmp_path), "--no-yara", "--no-php-ast", "--json"]
    )
    output = json.loads(capsys.readouterr().out)

    assert code == 0
    assert output["files_scanned"] == 1


def test_cli_missing_path_exits_two(tmp_path: Path) -> None:
    assert main(["scan", str(tmp_path / "does-not-exist")]) == 2


def test_cli_capabilities(capsys) -> None:
    assert main(["capabilities"]) == 0
    output = capsys.readouterr().out
    assert "php_ast" in output
    assert "read_only" in output


@pytest.mark.skipif(not PHP_READY, reason="PHP o nikic/php-parser no disponible")
def test_cli_clean_and_restore_roundtrip(fixtures_dir: Path, tmp_path: Path) -> None:
    target = tmp_path / "functions.php"
    shutil.copy(fixtures_dir / "php" / "infected_functions.php", target)
    original = target.read_bytes()
    vault_dir = tmp_path / "vault"
    base = [
        "clean",
        str(target),
        "--no-yara",
        "--php-worker",
        str(PHP_WORKER),
        "--vault",
        str(vault_dir),
        "--json",
    ]

    assert main(base) == 1
    assert target.read_bytes() == original

    assert main(base + ["--apply"]) == 1
    cleaned = target.read_bytes()
    assert cleaned != original
    assert b"eval" not in cleaned

    entries = Vault(vault_dir).list()
    assert len(entries) == 1
    assert main(["restore", entries[0].incident_id, "--vault", str(vault_dir)]) == 0
    assert target.read_bytes() == original


def test_cli_resolve_boxfs(tmp_path: Path, capsys) -> None:
    path = tmp_path / "site2" / "shadow" / "var" / "www" / "html" / "index.php"

    code = main(["resolve", str(path), "--virtual-root", str(tmp_path)])
    data = json.loads(capsys.readouterr().out)

    assert code == 0
    assert data["site"] == "site2"
    assert data["layer"] == "shadow"
    assert data["logical"] == "/var/www/html/index.php"
    assert data["view"].endswith("site2/fst/var/www/html/index.php") or data["view"].endswith(
        "site2\\fst\\var\\www\\html\\index.php"
    )
