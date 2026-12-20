from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path

import pytest

from antivirus360.cms import (
    WordpressError,
    detect_wordpress,
    download_package,
    restore_wordpress,
    verify_wordpress,
)
from antivirus360.cli import main
from antivirus360.vault import Vault

OFFICIAL = {
    "index.php": "<?php // official index\n",
    "wp-admin/admin.php": "<?php // official admin\n",
    "wp-includes/load.php": "<?php // official load\n",
}


def _make_wp(root: Path, version: str = "6.7.1", locale: str = "en_US") -> dict[str, str]:
    version_content = f"<?php\n$wp_version = '{version}';\n$wp_local_package = '{locale}';\n"
    files = dict(OFFICIAL)
    files["wp-includes/version.php"] = version_content
    (root / "wp-includes").mkdir(parents=True, exist_ok=True)
    for relative, content in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        # Bytes, not text: on Windows write_text would turn \n into \r\n and
        # change the md5 compared with the official manifest.
        path.write_bytes(content.encode("utf-8"))
    return files


def _write_manifest(
    cache: Path, files: dict[str, str], version: str = "6.7.1", locale: str = "en_US"
) -> dict[str, str]:
    cache.mkdir(parents=True, exist_ok=True)
    checksums = {relative: hashlib.md5(content.encode()).hexdigest() for relative, content in files.items()}
    (cache / f"wordpress-core-{version}-{locale}.json").write_text(
        json.dumps({"checksums": checksums}), encoding="utf-8"
    )
    return checksums


def _make_package(path: Path, files: dict[str, str]) -> Path:
    with tarfile.open(path, "w:gz") as tar:
        for relative, content in files.items():
            data = content.encode()
            info = tarfile.TarInfo(f"wordpress/{relative}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return path


def test_detect_wordpress(tmp_path: Path) -> None:
    root = tmp_path / "site"
    _make_wp(root)

    installation = detect_wordpress(root)

    assert installation is not None
    assert installation.root == root
    assert installation.version == "6.7.1"
    assert installation.locale == "en_US"
    assert detect_wordpress(tmp_path / "empty") is None


def test_verify_detects_modified_missing_and_extra(tmp_path: Path) -> None:
    root = tmp_path / "wp"
    files = _make_wp(root)
    cache = tmp_path / "cache"
    _write_manifest(cache, files)

    (root / "index.php").write_text("<?php eval($_POST['x']);", encoding="utf-8")
    (root / "wp-admin" / "admin.php").unlink()
    (root / "wp-admin" / "evil.php").write_text("<?php system($_GET['c']);", encoding="utf-8")

    report = verify_wordpress(root, cache_dir=cache, offline=True)

    assert report.manifest_source == "cache"
    assert [item.path for item in report.modified] == ["index.php"]
    assert [item.path for item in report.missing] == ["wp-admin/admin.php"]
    assert [item.path for item in report.extra] == ["wp-admin/evil.php"]
    assert report.issues == 3


def test_verify_offline_without_cache_reports_error(tmp_path: Path) -> None:
    root = tmp_path / "wp"
    _make_wp(root)

    report = verify_wordpress(root, cache_dir=tmp_path / "empty", offline=True)

    assert report.error is not None
    assert "offline" in report.error
    assert report.issues == 0


def test_verify_clean_install(tmp_path: Path) -> None:
    root = tmp_path / "wp"
    files = _make_wp(root)
    cache = tmp_path / "cache"
    _write_manifest(cache, files)

    report = verify_wordpress(root, cache_dir=cache, offline=True)

    assert report.error is None
    assert report.issues == 0


def test_verify_without_wordpress_raises(tmp_path: Path) -> None:
    with pytest.raises(WordpressError):
        verify_wordpress(tmp_path, cache_dir=tmp_path / "cache", offline=True)


def test_restore_from_local_package_with_vault(tmp_path: Path) -> None:
    root = tmp_path / "wp"
    files = _make_wp(root)
    cache = tmp_path / "cache"
    _write_manifest(cache, files)
    hacked = "<?php eval($_POST['x']);"
    (root / "index.php").write_text(hacked, encoding="utf-8")
    report = verify_wordpress(root, cache_dir=cache, offline=True)
    package = _make_package(tmp_path / "wordpress-6.7.1.tar.gz", files)
    vault = Vault(tmp_path / "vault")

    result = restore_wordpress(
        report,
        report.modified,
        cache_dir=cache,
        vault=vault,
        package_path=package,
        site="site1",
        dry_run=False,
    )

    assert result["restored"] == ["index.php"]
    assert result["skipped"] == []
    assert (root / "index.php").read_text(encoding="utf-8") == files["index.php"]
    entries = vault.list()
    assert len(entries) == 1
    assert entries[0].metadata["action"] == "cms_checksum"


def test_restore_skips_package_with_wrong_hash(tmp_path: Path) -> None:
    root = tmp_path / "wp"
    files = _make_wp(root)
    cache = tmp_path / "cache"
    _write_manifest(cache, files)
    (root / "index.php").write_text("<?php hacked();", encoding="utf-8")
    report = verify_wordpress(root, cache_dir=cache, offline=True)
    tampered = dict(files)
    tampered["index.php"] = "<?php // not official\n"
    package = _make_package(tmp_path / "tampered.tar.gz", tampered)
    vault = Vault(tmp_path / "vault")

    result = restore_wordpress(
        report,
        report.modified,
        cache_dir=cache,
        vault=vault,
        package_path=package,
        dry_run=False,
    )

    assert result["restored"] == []
    assert result["skipped"] == ["index.php"]
    assert (root / "index.php").read_text(encoding="utf-8") == "<?php hacked();"
    assert vault.list() == []


def test_cli_cms_offline_and_restore(tmp_path: Path, capsys) -> None:
    root = tmp_path / "wp"
    files = _make_wp(root)
    cache = tmp_path / "cache"
    _write_manifest(cache, files)
    (root / "index.php").write_text("<?php hacked();", encoding="utf-8")
    vault = tmp_path / "vault"

    code = main(["cms", str(root), "--cache-dir", str(cache), "--offline", "--json"])
    assert code == 1
    assert "index.php" in capsys.readouterr().out

    package = _make_package(tmp_path / "wp.tar.gz", files)
    code = main(
        [
            "cms",
            str(root),
            "--cache-dir",
            str(cache),
            "--offline",
            "--restore",
            "--package",
            str(package),
            "--vault",
            str(vault),
            "--json",
        ]
    )
    assert code == 1
    assert (root / "index.php").read_text(encoding="utf-8") == files["index.php"]
    assert len(Vault(vault).list()) == 1


def test_verify_counts_non_php_root_files_as_present(tmp_path: Path) -> None:
    root = tmp_path / "wp"
    files = _make_wp(root)
    files["readme.html"] = "<html>wp</html>"
    files["license.txt"] = "GPL"
    (root / "readme.html").write_text(files["readme.html"], encoding="utf-8")
    (root / "license.txt").write_text(files["license.txt"], encoding="utf-8")
    cache = tmp_path / "cache"
    _write_manifest(cache, files)

    report = verify_wordpress(root, cache_dir=cache, offline=True)

    assert report.missing == []
    assert report.issues == 0


def test_restore_recreates_missing_parent_directories(tmp_path: Path) -> None:
    root = tmp_path / "wp"
    files = _make_wp(root)
    cache = tmp_path / "cache"
    _write_manifest(cache, files)
    (root / "wp-admin" / "admin.php").unlink()
    (root / "wp-admin").rmdir()
    report = verify_wordpress(root, cache_dir=cache, offline=True)
    assert [item.path for item in report.missing] == ["wp-admin/admin.php"]
    package = _make_package(tmp_path / "wordpress-6.7.1.tar.gz", files)
    vault = Vault(tmp_path / "vault")

    result = restore_wordpress(
        report,
        report.missing,
        cache_dir=cache,
        vault=vault,
        package_path=package,
        site="site1",
        dry_run=False,
    )

    assert result["restored"] == ["wp-admin/admin.php"]
    assert (root / "wp-admin" / "admin.php").read_text(encoding="utf-8") == files["wp-admin/admin.php"]


def test_download_package_tries_localized_then_falls_back(tmp_path: Path, monkeypatch) -> None:
    seen: list[str] = []

    class Response:
        def __init__(self) -> None:
            self._sent = False

        def read(self, size: int = -1) -> bytes:
            if self._sent:
                return b""
            self._sent = True
            return b"tarball"

        def __enter__(self) -> "Response":
            return self

        def __exit__(self, *args: object) -> bool:
            return False

    def fake_urlopen(request, timeout=0):
        seen.append(request.full_url)
        if "es.wordpress.org" in request.full_url:
            raise OSError("404")
        return Response()

    monkeypatch.setattr("antivirus360.cms.wordpress.urllib.request.urlopen", fake_urlopen)

    package = download_package("6.7.1", tmp_path, locale="es_ES")

    assert seen[0].endswith("wordpress-6.7.1-es_ES.tar.gz")
    assert seen[1].endswith("wordpress-6.7.1.tar.gz")
    assert package.read_bytes() == b"tarball"


def test_restore_skips_unsafe_relative_paths(tmp_path: Path) -> None:
    from antivirus360.cms.wordpress import WpFileStatus, WpInstallation, WpVerifyReport

    root = tmp_path / "wp"
    files = _make_wp(root)
    cache = tmp_path / "cache"
    _write_manifest(cache, files)
    package = _make_package(tmp_path / "wp.tar.gz", files)
    report = WpVerifyReport(
        installation=WpInstallation(root=root, version="6.7.1", locale="en_US"),
        modified=[WpFileStatus(path="../evil.php", status="modified")],
        missing=[WpFileStatus(path="/etc/passwd", status="missing")],
    )
    result = restore_wordpress(
        report,
        [*report.modified, *report.missing],
        cache_dir=cache,
        vault=Vault(tmp_path / "vault"),
        package_path=package,
        dry_run=False,
    )
    assert result["restored"] == []
    assert "../evil.php" in result["skipped"]
    assert "/etc/passwd" in result["skipped"]

