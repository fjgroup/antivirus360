from __future__ import annotations

from pathlib import Path

from antivirus360.cli import main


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


def test_cli_missing_path_exits_two(tmp_path: Path) -> None:
    assert main(["scan", str(tmp_path / "does-not-exist")]) == 2


def test_cli_capabilities(capsys) -> None:
    assert main(["capabilities"]) == 0
    output = capsys.readouterr().out
    assert "php_ast" in output
    assert "read_only" in output
