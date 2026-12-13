from __future__ import annotations

from pathlib import Path

from antivirus360.scanner.filters import FileFilter


def test_php_file_is_scanned(tmp_path: Path) -> None:
    path = tmp_path / "index.php"
    path.write_text("<?php echo 1;", encoding="utf-8")

    decision = FileFilter().decide(path)

    assert decision.scan
    assert decision.kind == "php"


def test_htaccess_is_scanned(tmp_path: Path) -> None:
    path = tmp_path / ".htaccess"
    path.write_text("RewriteEngine On\n", encoding="utf-8")

    decision = FileFilter().decide(path)

    assert decision.scan
    assert decision.kind == "htaccess"


def test_binary_file_is_skipped(tmp_path: Path) -> None:
    path = tmp_path / "photo.jpg"
    path.write_bytes(b"\xff\xd8\xff\x00\x00binary")

    assert not FileFilter().decide(path).scan


def test_php_hidden_in_image_is_scanned(tmp_path: Path) -> None:
    path = tmp_path / "logo.jpg"
    # Contenido inofensivo: Windows Defender puede bloquear la lectura de un
    # archivo de imagen que contiene un webshell real.
    path.write_bytes(b"GIF89a<?php echo 'antivirus360'; ?>")

    decision = FileFilter().decide(path)

    assert decision.scan
    assert decision.kind == "php_disguised"


def test_readme_with_php_snippet_is_not_scanned(tmp_path: Path) -> None:
    path = tmp_path / "README.md"
    path.write_text("# Demo\n\n```php\n<?php echo 1;\n```\n", encoding="utf-8")

    assert not FileFilter().decide(path).scan


def test_txt_starting_with_php_is_scanned(tmp_path: Path) -> None:
    path = tmp_path / "shell.txt"
    path.write_text("<?php system($_GET['c']);", encoding="utf-8")

    decision = FileFilter().decide(path)

    assert decision.scan
    assert decision.kind == "php"


def test_php_backup_is_scanned_as_php_not_disguised(tmp_path: Path) -> None:
    path = tmp_path / "index.php.old"
    path.write_text("<!DOCTYPE html>\n<?php echo 1; ?>", encoding="utf-8")

    decision = FileFilter().decide(path)

    assert decision.scan
    assert decision.kind == "php"


def test_php_cli_script_without_extension_is_scanned_as_php(tmp_path: Path) -> None:
    path = tmp_path / "artisan"
    path.write_text("#!/usr/bin/env php\n<?php echo 1;", encoding="utf-8")

    decision = FileFilter().decide(path)

    assert decision.scan
    assert decision.kind == "php"


def test_oversized_file_is_skipped(tmp_path: Path) -> None:
    path = tmp_path / "big.php"
    path.write_text("<?php " + "a" * 2048, encoding="utf-8")

    assert not FileFilter(max_file_size=1024).decide(path).scan


def test_empty_file_is_skipped(tmp_path: Path) -> None:
    path = tmp_path / "empty.php"
    path.write_text("", encoding="utf-8")

    assert not FileFilter().decide(path).scan
