from __future__ import annotations

from pathlib import Path

import pytest

from antivirus360.compare import (
    compare_corpus,
    compare_paths,
    render_path_report,
    render_report,
)
from antivirus360.config import ScannerConfig


def _corpus(tmp_path: Path) -> Path:
    root = tmp_path / "corpus"
    infected = root / "infected"
    clean = root / "clean"
    infected.mkdir(parents=True)
    clean.mkdir()
    (infected / "webshell.php").write_text("<?php system($_POST['cmd']);", encoding="utf-8")
    (infected / "clam_only.txt").write_text("solo clamav", encoding="utf-8")
    (clean / "clean.php").write_text("<?php echo 1;", encoding="utf-8")
    return root


def test_compare_metrics_and_render(tmp_path: Path, monkeypatch) -> None:
    root = _corpus(tmp_path)

    def fake_clam(path: Path, clamscan: str, timeout: float) -> tuple[bool, str]:
        hit = path.name == "clam_only.txt"
        return hit, "Eicar-Test-Signature FOUND" if hit else ""

    monkeypatch.setattr("antivirus360.compare._clamav_scan", fake_clam)
    config = ScannerConfig(enable_yara=False, enable_php_ast=False)

    report = compare_corpus(root, config)

    ours = report["metrics"]["antivirus360"]
    clam = report["metrics"]["clamav"]
    assert (ours["tp"], ours["fp"], ours["fn"], ours["tn"]) == (1, 0, 1, 1)
    assert (clam["tp"], clam["fp"], clam["fn"], clam["tn"]) == (1, 0, 1, 1)
    assert report["parity"] is True

    text = render_report(report)
    assert "solo nuestro" in text
    assert "solo ClamAV" in text
    assert "Recall" in text
    assert "50.0%" in text  # métricas en porcentaje
    assert "Paridad: SÍ" in text


def test_clamav_scan_streams_with_clamdscan(tmp_path: Path, monkeypatch) -> None:
    from antivirus360.compare import _clamav_scan

    calls = []

    class Proc:
        returncode = 0
        stdout = ""
        stderr = ""

    def fake_run(args, **kwargs):
        calls.append(args)
        return Proc()

    monkeypatch.setattr("antivirus360.compare.subprocess.run", fake_run)
    target = tmp_path / "sample.php"
    _clamav_scan(target, "clamdscan", 5)
    assert "--stream" in calls[0]
    _clamav_scan(target, "clamscan", 5)
    assert "--stream" not in calls[1]


def test_clamav_scan_many_parses_batch_output(tmp_path: Path, monkeypatch) -> None:
    from antivirus360.compare import _clamav_scan_many

    a = tmp_path / "a.php"
    b = tmp_path / "b.php"
    c = tmp_path / "c.php"
    calls = []

    class Proc:
        returncode = 1
        stdout = f"{a}: Win.Test FOUND\n{b}: Win.Test FOUND\n"
        stderr = ""

    def fake_run(args, **kwargs):
        calls.append(args)
        return Proc()

    monkeypatch.setattr("antivirus360.compare.subprocess.run", fake_run)

    results = _clamav_scan_many([a, b, c], "clamdscan", 10)

    assert results[str(a)][0]
    assert results[str(b)][0]
    assert results[str(c)] == (False, "")
    assert len(calls) == 1
    assert "--stream" in calls[0]


def test_compare_paths_live_directory(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path / "site"
    root.mkdir()
    (root / "evil.php").write_text("<?php system($_POST['cmd']);", encoding="utf-8")
    (root / "clean.php").write_text("<?php echo 1;", encoding="utf-8")
    monkeypatch.setattr(
        "antivirus360.compare._clamav_scan",
        lambda path, clamscan, timeout: (path.name == "evil.php", "Test FOUND"),
    )
    report = compare_paths(root, ScannerConfig(enable_yara=False, enable_php_ast=False))
    assert report["summary"]["files"] == 2
    assert report["summary"]["clamav_hits"] == 1
    assert report["summary"]["only_clamav"] + report["summary"]["both"] == 1
    text = render_path_report(report)
    assert "Ruta:" in text
    assert "Solo ClamAV" in text


def test_compare_requires_labeled_dirs(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        compare_corpus(tmp_path, ScannerConfig(enable_yara=False, enable_php_ast=False))


def test_parity_fails_with_false_positives(tmp_path: Path, monkeypatch) -> None:
    root = _corpus(tmp_path)
    (root / "clean" / "eval.php").write_text("<?php eval($x);", encoding="utf-8")
    monkeypatch.setattr(
        "antivirus360.compare._clamav_scan", lambda path, clamscan, timeout: (False, "")
    )

    report = compare_corpus(root, ScannerConfig(enable_yara=False, enable_php_ast=False))

    assert report["metrics"]["antivirus360"]["fp"] == 1
    assert report["parity"] is False
    assert "Paridad: NO" in render_report(report)
