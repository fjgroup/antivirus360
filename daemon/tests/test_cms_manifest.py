from __future__ import annotations

import hashlib
import io
import tarfile
import zipfile
from pathlib import Path

from antivirus360.cms import build_manifest_from_archive, load_manifest, save_manifest, verify_tree

FILES = {"pkg/index.php": "<?php echo 1;\n", "pkg/lib/a.php": "<?php // a\n"}


def _tar(path: Path) -> Path:
    with tarfile.open(path, "w:gz") as bundle:
        for name, content in FILES.items():
            data = content.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            bundle.addfile(info, io.BytesIO(data))
    return path


def _zip(path: Path) -> Path:
    with zipfile.ZipFile(path, "w") as bundle:
        for name, content in FILES.items():
            bundle.writestr(name, content)
    return path


def test_build_manifest_from_tar(tmp_path: Path) -> None:
    manifest = build_manifest_from_archive(_tar(tmp_path / "p.tar.gz"), strip_prefix="pkg")

    assert set(manifest) == {"index.php", "lib/a.php"}
    assert manifest["index.php"] == hashlib.sha256(b"<?php echo 1;\n").hexdigest()


def test_build_manifest_from_zip(tmp_path: Path) -> None:
    manifest = build_manifest_from_archive(_zip(tmp_path / "p.zip"), strip_prefix="pkg")

    assert set(manifest) == {"index.php", "lib/a.php"}


def test_save_load_roundtrip(tmp_path: Path) -> None:
    path = tmp_path / "m.json"

    save_manifest(path, {"a.php": "abc"})

    assert load_manifest(path) == {"a.php": "abc"}


def test_verify_tree(tmp_path: Path) -> None:
    root = tmp_path / "root"
    (root / "lib").mkdir(parents=True)
    (root / "a.php").write_bytes(b"good")
    (root / "lib" / "b.php").write_bytes(b"good")
    (root / "lib" / "evil.php").write_bytes(b"x")
    manifest = {
        "a.php": hashlib.sha256(b"good").hexdigest(),
        "lib/b.php": "0" * 64,
        "missing.php": "0" * 64,
    }

    report = verify_tree(root, manifest, extra_prefixes=("lib",))

    assert report.modified == ["lib/b.php"]
    assert report.missing == ["missing.php"]
    assert report.extra == ["lib/evil.php"]
    assert report.issues == 3
