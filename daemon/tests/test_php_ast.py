from __future__ import annotations

import base64
import hashlib
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from antivirus360.scanner.php_ast import PhpAstPool, PhpAstWorker, _resolve_php_binary

REPO_ROOT = Path(__file__).resolve().parents[2]
PHP_WORKER = REPO_ROOT / "php-ast-worker" / "bin" / "worker.php"
PHP_READY = shutil.which("php") is not None and (REPO_ROOT / "php-ast-worker" / "vendor" / "autoload.php").is_file()

pytestmark = pytest.mark.skipif(not PHP_READY, reason="PHP o nikic/php-parser no disponible")


def test_ping() -> None:
    with PhpAstWorker(PHP_WORKER) as worker:
        assert worker.ping()["pong"] is True


def test_pool_ping_and_analyze() -> None:
    pool = PhpAstPool(PHP_WORKER, size=2)
    try:
        assert pool.ping()["pong"] is True
        result = pool.analyze(b"<?php echo 1;", "clean.php")
        assert result["findings"] == []
    finally:
        pool.close()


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


def test_review_findings_are_not_removal_candidates() -> None:
    code = (
        b"<?php\n"
        b"move_uploaded_file($_FILES['f']['tmp_name'], '/tmp/x');\n"
        b"eval(base64_decode($_POST['x']));\n"
    )
    with PhpAstWorker(PHP_WORKER) as worker:
        result = worker.analyze(code, "mixed.php")

    removal = result["removal"]
    assert removal is not None
    assert removal["confidence"] == "high"
    for rng in removal["ranges"]:
        assert "move_uploaded_file" not in rng["preview"]
        assert "A360-AST-UPLOAD" not in rng["rule_ids"]


def test_mixed_confidence_ranges_are_reported_conservatively() -> None:
    code = b"<?php\neval(base64_decode($_POST['a']));\nassert($_GET['b']);\n"
    with PhpAstWorker(PHP_WORKER) as worker:
        result = worker.analyze(code, "mixed_confidence.php")

    removal = result["removal"]
    assert removal is not None
    assert len(removal["ranges"]) == 1
    assert removal["confidence"] == "medium"


def test_huge_block_is_never_a_removal_candidate() -> None:
    padding = "$x = '" + "a" * 6000 + "';\n"
    code = (
        "<?php\nclass Big {\n    public function run() {\n        "
        + padding
        + "        eval($x);\n    }\n}\n"
    ).encode()
    with PhpAstWorker(PHP_WORKER) as worker:
        result = worker.analyze(code, "big.php")

    removal = result["removal"]
    assert removal is not None
    for rng in removal["ranges"]:
        assert "class Big" not in rng["preview"]
        assert "function run" not in rng["preview"]


def test_lint_falls_back_to_parser_when_exec_is_disabled() -> None:
    request = {
        "id": "1",
        "cmd": "analyze",
        "path": "disable_exec.php",
        "content_b64": base64.b64encode(b"<?php eval($_POST['x']);").decode(),
    }
    proc = subprocess.run(
        [_resolve_php_binary("php"), "-d", "disable_functions=exec", str(PHP_WORKER)],
        input=json.dumps(request) + "\n",
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )
    payload = json.loads(proc.stdout.strip().splitlines()[-1])

    assert payload["ok"], payload
    removal = payload["data"]["removal"]
    assert removal["lint_ok"] is True
    assert "parser" in removal["lint_output"]
