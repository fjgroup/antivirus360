from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path

from antivirus360.cms import (
    detect_joomla,
    detect_laravel,
    detect_moodle,
    verify_laravel,
    verify_moodle,
)
from antivirus360.cli import main


def _make_joomla(root: Path) -> None:
    (root / "administrator" / "manifests" / "files").mkdir(parents=True)
    (root / "administrator" / "index.php").write_text("<?php", encoding="utf-8")
    (root / "administrator" / "manifests" / "files" / "joomla.xml").write_text(
        "<extension><version>5.2.3</version></extension>", encoding="utf-8"
    )


def _make_moodle(root: Path) -> None:
    (root / "lib").mkdir(parents=True)
    # Bytes: en Windows write_text convertiría \n en \r\n y cambiaría el hash.
    (root / "lib" / "moodlelib.php").write_bytes(b"<?php // moodle\n")
    (root / "version.php").write_text(
        "<?php\n$release = '4.5.1 (Build: 20241007)';\n$version = 2024100701.00;\n"
        "$branch = '405';\n$maturity = 'STABLE';\n",
        encoding="utf-8",
    )


def test_detect_joomla(tmp_path: Path) -> None:
    _make_joomla(tmp_path)

    installation = detect_joomla(tmp_path)

    assert installation is not None
    assert installation.version == "5.2.3"


def test_detect_moodle(tmp_path: Path) -> None:
    _make_moodle(tmp_path)

    installation = detect_moodle(tmp_path)

    assert installation is not None
    assert installation.branch == "405"
    assert "4.5.1" in installation.release


def test_verify_moodle_with_manifest(tmp_path: Path) -> None:
    _make_moodle(tmp_path)
    (tmp_path / "index.php").write_bytes(b"official")
    manifest = {
        "index.php": hashlib.sha256(b"official").hexdigest(),
        "lib/moodlelib.php": hashlib.sha256(b"<?php // moodle\n").hexdigest(),
        "lib/x.php": "0" * 64,
    }

    report = verify_moodle(tmp_path, manifest)

    assert report.modified == []
    assert report.missing == ["lib/x.php"]

    (tmp_path / "index.php").write_bytes(b"hacked")
    report = verify_moodle(tmp_path, manifest)
    assert report.modified == ["index.php"]


def test_detect_laravel_and_verify(tmp_path: Path) -> None:
    (tmp_path / "artisan").write_text("#!/usr/bin/env php", encoding="utf-8")
    (tmp_path / "composer.json").write_text(
        json.dumps({"require": {"laravel/framework": "^11.0"}}), encoding="utf-8"
    )
    (tmp_path / "composer.lock").write_text(
        json.dumps(
            {
                "packages": [
                    {"name": "laravel/framework", "version": "v11.1.0"},
                    {"name": "symfony/console", "version": "v7.0.0"},
                ]
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "vendor" / "composer").mkdir(parents=True)
    (tmp_path / "vendor" / "composer" / "installed.json").write_text(
        json.dumps(
            {
                "packages": [
                    {"name": "laravel/framework", "version": "v11.1.0"},
                    {"name": "evil/pkg", "version": "1.0.0"},
                ]
            }
        ),
        encoding="utf-8",
    )

    installation = detect_laravel(tmp_path)
    report = verify_laravel(tmp_path)

    assert installation is not None
    assert report.missing == ["symfony/console"]
    assert report.extra == ["evil/pkg"]
    assert report.version_mismatch == []


def test_cli_cms_moodle_with_manifest(tmp_path: Path, capsys) -> None:
    _make_moodle(tmp_path)
    (tmp_path / "index.php").write_bytes(b"official")
    manifest = {
        "files": {
            "index.php": hashlib.sha256(b"official").hexdigest(),
            "lib/moodlelib.php": hashlib.sha256(b"<?php // moodle\n").hexdigest(),
        }
    }
    manifest_path = tmp_path / "m.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    assert main(["cms", str(tmp_path), "--manifest", str(manifest_path), "--json"]) == 0

    (tmp_path / "index.php").write_bytes(b"hacked")
    assert main(["cms", str(tmp_path), "--manifest", str(manifest_path), "--json"]) == 1
    assert "index.php" in capsys.readouterr().out


def test_cli_manifest_build(tmp_path: Path) -> None:
    package = tmp_path / "pkg.tar.gz"
    with tarfile.open(package, "w:gz") as bundle:
        data = b"<?php echo 1;\n"
        info = tarfile.TarInfo("pkg/a.php")
        info.size = len(data)
        bundle.addfile(info, io.BytesIO(data))
    output = tmp_path / "manifest.json"

    code = main(["manifest", str(package), "--output", str(output), "--strip-prefix", "pkg"])

    assert code == 0
    assert set(json.loads(output.read_text(encoding="utf-8"))["files"]) == {"a.php"}


def test_cli_cms_requires_manifest_for_moodle(tmp_path: Path, capsys) -> None:
    _make_moodle(tmp_path)

    code = main(["cms", str(tmp_path)])

    assert code == 2
    assert "requiere --manifest" in capsys.readouterr().err
