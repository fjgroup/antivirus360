from __future__ import annotations

import hashlib
import json
import os
import shutil
from pathlib import Path

import pytest

from antivirus360.config import ScannerConfig
from antivirus360.models import Remediation
from antivirus360.scanner import Scanner
from antivirus360.scanner.yara_engine import YARA_AVAILABLE

REPO_ROOT = Path(__file__).resolve().parents[2]
PHP_WORKER = REPO_ROOT / "php-ast-worker" / "bin" / "worker.php"
PHP_READY = shutil.which("php") is not None and (REPO_ROOT / "php-ast-worker" / "vendor" / "autoload.php").is_file()


def _tree_state(root: Path) -> dict[str, tuple[int, int, str]]:
    state: dict[str, tuple[int, int, str]] = {}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            stat = path.stat()
            state[str(path)] = (
                stat.st_size,
                stat.st_mtime_ns,
                hashlib.sha256(path.read_bytes()).hexdigest(),
            )
    return state


def test_scan_is_read_only_and_classifies_fixtures(fixtures_dir: Path) -> None:
    before = _tree_state(fixtures_dir)
    with Scanner(ScannerConfig(enable_yara=False, enable_php_ast=False)) as scanner:
        report = scanner.scan(fixtures_dir)
    after = _tree_state(fixtures_dir)

    assert before == after, "el escaneo modificó archivos del árbol"
    assert report.files_scanned >= 9
    assert report.findings_count > 0
    by_name = {Path(result.path).name: result for result in report.results}
    assert by_name["webshell.php"].findings
    assert by_name["webshell.php"].recommended_action in {Remediation.SURGICAL, Remediation.QUARANTINE}
    assert not by_name["clean_theme.php"].findings
    assert not by_name["clean.js"].findings
    json.dumps(report.to_dict())


def test_scan_reuses_clean_file_cache(tmp_path: Path, monkeypatch) -> None:
    from antivirus360.scanner import engine as engine_module

    target = tmp_path / "clean.php"
    target.write_text("<?php echo 'hola';\n", encoding="utf-8")

    class Cache:
        def __init__(self) -> None:
            self.entries: dict[tuple[str, str, str], dict[str, object]] = {}

        def get_cached(self, path: str, sha256: str, rules_version: str):
            return self.entries.get((path, sha256, rules_version))

        def put_cache(self, path, sha256, size, mtime_ns, rules_version, verdict, findings):
            self.entries[(path, sha256, rules_version)] = {
                "verdict": verdict,
                "findings": findings,
            }

    cache = Cache()
    with Scanner(ScannerConfig(enable_yara=False, enable_php_ast=False)) as scanner:
        scanner.cache = cache
        first = scanner.scan(target)
        assert first.findings_count == 0
        assert cache.entries

        def must_not_rescan(*args, **kwargs):
            raise AssertionError("un archivo limpio cacheado no debe reanalizarse")

        monkeypatch.setattr(engine_module, "scan_text", must_not_rescan)
        second = scanner.scan(target)
        assert second.findings_count == 0
        assert second.results[0].sha256 == first.results[0].sha256


def test_min_severity_filters_findings(fixtures_dir: Path) -> None:
    from antivirus360.models import Severity

    config = ScannerConfig(
        enable_yara=False,
        enable_php_ast=False,
        min_severity=Severity.CRITICAL,
    )
    with Scanner(config) as scanner:
        report = scanner.scan(fixtures_dir / "php" / "infected_functions.php")

    severities = {finding.severity for finding in report.results[0].findings}
    assert severities == {Severity.CRITICAL}


@pytest.mark.skipif(not YARA_AVAILABLE, reason="yara-python no instalado")
def test_scan_with_yara(fixtures_dir: Path) -> None:
    with Scanner(ScannerConfig(enable_php_ast=False)) as scanner:
        report = scanner.scan(fixtures_dir)
        assert scanner.yara is not None and scanner.yara.enabled

    rules = {finding.rule_id for result in report.results for finding in result.findings}
    assert any(rule.startswith("YARA:") for rule in rules)


@pytest.mark.skipif(not PHP_READY, reason="PHP o nikic/php-parser no disponible")
def test_scan_with_php_worker(fixtures_dir: Path) -> None:
    with Scanner(ScannerConfig(enable_yara=False, php_worker=PHP_WORKER)) as scanner:
        report = scanner.scan(fixtures_dir)

    by_name = {Path(result.path).name: result for result in report.results}
    functions = by_name["infected_functions.php"]
    assert any(finding.source == "ast" for finding in functions.findings)
    assert functions.recommended_action in {Remediation.SURGICAL, Remediation.QUARANTINE}
    removal = (functions.ast or {}).get("removal")
    assert isinstance(removal, dict)
    assert removal["ranges"]
    assert removal["lint_ok"] is True

def test_hash_blacklist_marks_file(tmp_path: Path) -> None:
    target = tmp_path / "sample.php"
    target.write_text("<?php echo 1;", encoding="utf-8")
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    config = ScannerConfig(
        enable_yara=False,
        enable_php_ast=False,
        hash_blacklist=frozenset({digest}),
    )
    with Scanner(config) as scanner:
        result = scanner.scan_file(target)
    assert any(finding.rule_id == "A360-HASH-BLACKLIST" for finding in result.findings)

def test_hash_blacklist_checks_skipped_extension(tmp_path: Path) -> None:
    target = tmp_path / "sample.txt"
    target.write_text("contenido de prueba", encoding="utf-8")
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    config = ScannerConfig(
        enable_yara=False,
        enable_php_ast=False,
        hash_blacklist=frozenset({digest}),
        hash_blacklist_sizes=frozenset({target.stat().st_size}),
    )
    with Scanner(config) as scanner:
        result = scanner.scan_file(target)
    assert any(finding.rule_id == "A360-HASH-BLACKLIST" for finding in result.findings)


@pytest.mark.skipif(not hasattr(Path, "symlink_to"), reason="symlinks no soportados")
def test_scan_file_rejects_symlink_by_default(tmp_path: Path) -> None:
    outside = tmp_path / "secret.php"
    outside.write_text("<?php eval($_POST['x']);", encoding="utf-8")
    link = tmp_path / "link.php"
    try:
        link.symlink_to(outside)
    except OSError:
        pytest.skip("symlinks no permitidos en este sistema")

    with Scanner(ScannerConfig(enable_yara=False, enable_php_ast=False)) as scanner:
        result = scanner.scan_file(link)

    assert result.error is not None
    assert "enlace" in result.error
    assert result.findings == []


def test_scanner_merges_multiple_rules_dirs_without_shadowing(tmp_path: Path, monkeypatch) -> None:
    from antivirus360.scanner.engine import default_rules_dirs

    builtin = tmp_path / "builtin" / "yara"
    feed = tmp_path / "feed" / "yara"
    builtin.mkdir(parents=True)
    feed.mkdir(parents=True)
    (builtin / "base.yar").write_text("rule base { condition: true }\n", encoding="utf-8")
    (feed / "feed.yar").write_text("rule feed { condition: true }\n", encoding="utf-8")

    monkeypatch.setenv("A360_RULES_DIR", f"{builtin}{os.pathsep}{feed}")
    dirs = default_rules_dirs()
    assert builtin in dirs and feed in dirs

    with Scanner(ScannerConfig(enable_yara=False, enable_php_ast=False, extra_rules_dirs=(feed,))) as scanner:
        effective = scanner._effective_rules_dirs()
        assert builtin in effective and feed in effective
        before = scanner.rules_version
        (feed / "delta.yar").write_text("rule delta { condition: true }\n", encoding="utf-8")
        scanner.reload_rules()
        assert scanner.rules_version != before


def test_php_worker_recycles_after_max_requests(tmp_path: Path, monkeypatch) -> None:
    import io
    import json as json_mod
    from antivirus360.scanner.php_ast import PhpAstWorker

    worker_script = tmp_path / "worker.php"
    worker_script.write_text("<?php\n", encoding="utf-8")
    spawns: list[int] = []

    class FakeProc:
        def __init__(self, idx: int) -> None:
            self.idx = idx
            self.returncode: int | None = None
            self.stdin = io.StringIO()
            self.stdout = self._Out()

        class _Out:
            def readline(self) -> str:
                return json_mod.dumps({"ok": True, "data": {"pong": True}}) + "\n"

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            self.returncode = 0
            return 0

        def terminate(self):
            self.returncode = 0

        def kill(self):
            self.returncode = -9

    monkeypatch.setattr(
        "antivirus360.scanner.php_ast.subprocess.Popen",
        lambda *args, **kwargs: spawns.append(len(spawns) + 1) or FakeProc(len(spawns)),
    )
    monkeypatch.setattr("antivirus360.scanner.php_ast._unprivileged_user", lambda: None)

    worker = PhpAstWorker(worker_script, max_requests=2)
    try:
        worker.ping()
        worker.ping()
        assert len(spawns) == 1
        worker.ping()
        assert len(spawns) == 2
    finally:
        worker.close()


