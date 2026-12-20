from __future__ import annotations

import hashlib
import io
import json
import zipfile
from pathlib import Path

from antivirus360.cms.wp_addons import (
    detect_plugins,
    detect_themes,
    plugin_manifest,
    theme_manifest,
    verify_addons,
)


class FakeResponse:
    def __init__(self, payload: bytes) -> None:
        self.payload = payload

    def __enter__(self) -> "FakeResponse":
        return self

    def __exit__(self, *exc_info: object) -> bool:
        return False

    def read(self, size: int = -1) -> bytes:
        data, self.payload = self.payload, b""
        return data


def _plugin(root: Path, slug: str = "foo", version: str = "1.2.3") -> Path:
    directory = root / "wp-content" / "plugins" / slug
    directory.mkdir(parents=True)
    (directory / f"{slug}.php").write_text(
        f"<?php\n/*\nPlugin Name: {slug}\nVersion: {version}\n*/\n", encoding="utf-8"
    )
    return directory


def _theme(root: Path, slug: str = "bar", version: str = "2.0.0") -> Path:
    directory = root / "wp-content" / "themes" / slug
    directory.mkdir(parents=True)
    (directory / "style.css").write_text(
        f"/*\nTheme Name: {slug}\nVersion: {version}\n*/\n", encoding="utf-8"
    )
    return directory


def test_detects_plugins_and_themes(tmp_path: Path) -> None:
    _plugin(tmp_path)
    _theme(tmp_path)

    assert detect_plugins(tmp_path) == [
        ("foo", "1.2.3", tmp_path / "wp-content" / "plugins" / "foo")
    ]
    assert detect_themes(tmp_path) == [
        ("bar", "2.0.0", tmp_path / "wp-content" / "themes" / "bar")
    ]


def test_plugin_manifest_network_then_cache(tmp_path: Path, monkeypatch) -> None:
    payload = json.dumps({"files": {"foo.php": "a" * 32}}).encode()
    calls: list[str] = []

    def fake_urlopen(request, timeout=0):
        calls.append(request.full_url)
        return FakeResponse(payload)

    monkeypatch.setattr("antivirus360.cms.wp_addons.urllib.request.urlopen", fake_urlopen)
    cache = tmp_path / "cache"

    manifest, source, error = plugin_manifest("foo", "1.2.3", cache)
    assert manifest == {"foo.php": "a" * 32}
    assert source == "network" and error is None

    manifest, source, _ = plugin_manifest("foo", "1.2.3", cache)
    assert manifest == {"foo.php": "a" * 32}
    assert source == "cache"
    assert len(calls) == 1


def test_plugin_manifest_offline_without_cache(tmp_path: Path) -> None:
    manifest, source, error = plugin_manifest("nope", "1.0", tmp_path / "cache", offline=True)
    assert manifest is None and source == "none" and "offline" in (error or "")


def test_theme_manifest_reads_official_zip(tmp_path: Path, monkeypatch) -> None:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("bar/style.css", b"body{}")
        archive.writestr("bar/functions.php", b"<?php")
    monkeypatch.setattr(
        "antivirus360.cms.wp_addons.urllib.request.urlopen",
        lambda request, timeout=0: FakeResponse(buffer.getvalue()),
    )

    manifest, source, error = theme_manifest("bar", "2.0.0", tmp_path / "cache")

    assert source == "network" and error is None
    assert manifest == {
        "style.css": hashlib.md5(b"body{}").hexdigest(),
        "functions.php": hashlib.md5(b"<?php").hexdigest(),
    }


def test_verify_addons_reports_modified_missing_and_extra(tmp_path: Path, monkeypatch) -> None:
    directory = _plugin(tmp_path)
    (directory / "inc.php").write_text("<?php // cambiado\n", encoding="utf-8")
    (directory / "extra.php").write_text("<?php // inyectado\n", encoding="utf-8")
    manifest = {
        "foo.php": hashlib.md5((directory / "foo.php").read_bytes()).hexdigest(),
        "inc.php": hashlib.md5(b"<?php // original\n").hexdigest(),
        "missing.php": "b" * 32,
    }
    monkeypatch.setattr(
        "antivirus360.cms.wp_addons.plugin_manifest",
        lambda *args, **kwargs: (manifest, "cache", None),
    )

    report = verify_addons(tmp_path, tmp_path / "cache")

    status = report.plugins[0]
    assert status.modified == ["inc.php"]
    assert status.missing == ["missing.php"]
    assert status.extra == ["extra.php"]
    assert status.issues == 3
    assert report.to_dict()["issues"] == 3
