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

def test_daemon_scan_all_and_analyze(tmp_path: Path, monkeypatch) -> None:
    from antivirus360 import cli

    (tmp_path / "site1" / "fst" / "var" / "www").mkdir(parents=True)
    calls = []

    def fake_request(socket_path, request, timeout=5.0):
        calls.append(request)
        if request["cmd"] == "compare_sites":
            return {
                "ok": True,
                "data": {
                    "files": 2,
                    "a360_hits": 1,
                    "clamav_hits": 0,
                    "both": 0,
                    "only_a360": 1,
                    "only_clamav": 0,
                },
            }
        return {"ok": True, "data": {"files_scanned": 1, "findings_count": 1}}

    monkeypatch.setattr(cli, "_daemon_request", fake_request)
    assert cli._daemon_scan_all(tmp_path / "sock", tmp_path) == 1
    assert calls[0]["cmd"] == "scan"
    assert cli._daemon_analyze(tmp_path / "sock") == 1
    assert calls[-1]["cmd"] == "compare_sites"


def test_cli_tokens_issue_list_revoke(tmp_path: Path, capsys) -> None:
    tokens_dir = tmp_path / "tokens"
    assert main(["tokens", "issue", "--site", "site3", "--tokens-dir", str(tokens_dir), "--json"]) == 0
    issued = json.loads(capsys.readouterr().out)
    assert issued["site"] == "site3"
    assert len(issued["token"]) == 64

    assert main(["tokens", "list", "--tokens-dir", str(tokens_dir), "--json"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert [row["site"] for row in listed] == ["site3"]

    assert main(["tokens", "revoke", "--site", "site3", "--tokens-dir", str(tokens_dir), "--json"]) == 0
    revoked = json.loads(capsys.readouterr().out)
    assert revoked == {"site": "site3", "revoked": True}
    assert main(["tokens", "revoke", "--site", "site3", "--tokens-dir", str(tokens_dir)]) == 1

