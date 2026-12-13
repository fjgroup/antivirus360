from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

import pytest

from antivirus360.scanner.php_ast import PhpAstWorker

REPO_ROOT = Path(__file__).resolve().parents[2]
PHP_WORKER = REPO_ROOT / "php-ast-worker" / "bin" / "worker.php"
PHP_READY = shutil.which("php") is not None and (REPO_ROOT / "php-ast-worker" / "vendor" / "autoload.php").is_file()

pytestmark = pytest.mark.skipif(not PHP_READY, reason="PHP o nikic/php-parser no disponible")


def test_ping() -> None:
    with PhpAstWorker(PHP_WORKER) as worker:
        assert worker.ping()["pong"] is True


def test_analyze_infected_functions(fixtures_dir: Path) -> None:
    content = (fixtures_dir / "php" / "infected_functions.php").read_bytes()
    with PhpAstWorker(PHP_WORKER) as worker:
        result = worker.analyze(content, "infected_functions.php")

    rule_ids = {finding["rule_id"] for finding in result["findings"]}
    assert "A360-AST-EVAL" in rule_ids
    removal = result["removal"]
    assert removal["lint_ok"] is True
    assert removal["ranges"][0]["start_line"] == 9
    assert "eval(base64_decode" in removal["ranges"][0]["preview"]


def test_analyze_decodes_hex_include_without_touching_the_file(fixtures_dir: Path) -> None:
    path = fixtures_dir / "php" / "infected_wp_config.php"
    digest_before = hashlib.sha256(path.read_bytes()).hexdigest()

    with PhpAstWorker(PHP_WORKER) as worker:
        result = worker.analyze(path.read_bytes(), str(path))

    assert hashlib.sha256(path.read_bytes()).hexdigest() == digest_before
    include = next(f for f in result["findings"] if f["rule_id"] == "A360-AST-INCLUDE")
    assert "/home/virtual/site1/shadow/var/www/html" in include["detail"]
    assert result["removal"]["lint_ok"] is True


def test_analyze_folds_constant_base64(fixtures_dir: Path) -> None:
    content = (fixtures_dir / "php" / "obfuscated_constant.php").read_bytes()
    with PhpAstWorker(PHP_WORKER) as worker:
        result = worker.analyze(content, "obfuscated_constant.php")

    assert result["folded"], "debería haber plegado base64_decode"
    assert result["folded"][0]["to"] == 'echo "hello";'
    assert result["removal"]["would_empty"] is True


def test_analyze_clean_file(fixtures_dir: Path) -> None:
    content = (fixtures_dir / "clean" / "clean_theme.php").read_bytes()
    with PhpAstWorker(PHP_WORKER) as worker:
        result = worker.analyze(content, "clean_theme.php")

    assert result["findings"] == []
    assert result["removal"] is None
    assert result["parse_error"] is None


def test_parse_error_is_reported_not_raised() -> None:
    with PhpAstWorker(PHP_WORKER) as worker:
        result = worker.analyze(b"<?php function (", "broken.php")

    assert result["parse_error"]
    assert result["findings"] == []
