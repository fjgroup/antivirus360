"""Integrity verification for WordPress plugins and themes.

Los plugins tienen checksums oficiales por versión. Los temas no: para ellos
se descarga el ZIP oficial y se calcula el manifiesto MD5 de su contenido.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .. import __version__

PLUGIN_CHECKSUMS_URL = "https://downloads.wordpress.org/plugin-checksums/{slug}/{version}.json"
THEME_PACKAGE_URL = "https://downloads.wordpress.org/theme/{slug}.{version}.zip"

_PLUGIN_NAME = re.compile(r"^\s*\*?\s*Plugin Name:\s*(.+)$", re.MULTILINE | re.IGNORECASE)
_PLUGIN_VERSION = re.compile(r"^\s*\*?\s*Version:\s*([\w.\-]+)\s*$", re.MULTILINE | re.IGNORECASE)
_THEME_NAME = re.compile(r"^\s*Theme Name:\s*(.+)$", re.MULTILINE | re.IGNORECASE)
_THEME_VERSION = re.compile(r"^\s*Version:\s*([\w.\-]+)\s*$", re.MULTILINE | re.IGNORECASE)

# Metadatos de desarrollo que no forman parte del paquete oficial.
_IGNORED_PARTS = {".git", ".svn", ".hg", "node_modules", "__MACOSX"}
_IGNORED_NAMES = {".DS_Store", "Thumbs.db"}
_SAFE_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SAFE_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
MAX_ADDON_BYTES = 64 * 1024 * 1024
MAX_JSON_BYTES = 8 * 1024 * 1024


def _read_bounded(stream: Any, limit: int) -> bytes | None:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = stream.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


@dataclass
class AddonStatus:
    slug: str
    kind: str
    version: str
    source: str = "none"
    error: str | None = None
    modified: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    extra: list[str] = field(default_factory=list)

    @property
    def issues(self) -> int:
        return len(self.modified) + len(self.missing) + len(self.extra)

    def to_dict(self) -> dict[str, Any]:
        return {
            "slug": self.slug,
            "kind": self.kind,
            "version": self.version,
            "source": self.source,
            "error": self.error,
            "modified": self.modified,
            "missing": self.missing,
            "extra": self.extra,
            "issues": self.issues,
        }


@dataclass
class AddonsReport:
    plugins: list[AddonStatus] = field(default_factory=list)
    themes: list[AddonStatus] = field(default_factory=list)

    @property
    def issues(self) -> int:
        return sum(item.issues for item in self.plugins + self.themes)

    def to_dict(self) -> dict[str, Any]:
        return {
            "plugins": [item.to_dict() for item in self.plugins],
            "themes": [item.to_dict() for item in self.themes],
            "issues": self.issues,
        }


def detect_plugins(root: str | Path) -> list[tuple[str, str, Path]]:
    """Devuelve (slug, versión, directorio) de cada plugin instalado."""
    base = Path(root) / "wp-content" / "plugins"
    found: list[tuple[str, str, Path]] = []
    if not base.is_dir():
        return found
    for directory in sorted(base.iterdir()):
        if not directory.is_dir() or directory.is_symlink() or directory.name in _IGNORED_PARTS:
            continue
        version = ""
        for php in sorted(directory.glob("*.php")):
            if php.is_symlink() or not php.is_file():
                continue
            try:
                header = php.read_text(encoding="utf-8", errors="replace")[:8192]
            except OSError:
                continue
            if _PLUGIN_NAME.search(header):
                match = _PLUGIN_VERSION.search(header)
                version = match.group(1) if match else ""
                break
        if version:
            found.append((directory.name, version, directory))
    return found


def detect_themes(root: str | Path) -> list[tuple[str, str, Path]]:
    """Devuelve (slug, versión, directorio) de cada tema instalado."""
    base = Path(root) / "wp-content" / "themes"
    found: list[tuple[str, str, Path]] = []
    if not base.is_dir():
        return found
    for directory in sorted(base.iterdir()):
        style = directory / "style.css"
        if not directory.is_dir() or directory.is_symlink() or style.is_symlink() or not style.is_file():
            continue
        try:
            header = style.read_text(encoding="utf-8", errors="replace")[:8192]
        except OSError:
            continue
        if not _THEME_NAME.search(header):
            continue
        match = _THEME_VERSION.search(header)
        found.append((directory.name, match.group(1) if match else "", directory))
    return found


def plugin_manifest(
    slug: str,
    version: str,
    cache_dir: Path,
    *,
    offline: bool = False,
    timeout: float = 20.0,
) -> tuple[dict[str, str] | None, str, str | None]:
    """Checksums oficiales de un plugin: (manifiesto, origen, error)."""
    cache_file = cache_dir / f"wordpress-plugin-{_safe(slug)}-{_safe(version)}.json"
    cached = _load_manifest(cache_file)
    if cached is not None:
        return cached, "cache", None
    if offline:
        return None, "none", "sin manifiesto en caché y modo offline"
    if not _SAFE_SLUG_RE.fullmatch(slug) or not _SAFE_VERSION_RE.fullmatch(version):
        return None, "none", "slug o versión de plugin inválidos"
    url = PLUGIN_CHECKSUMS_URL.format(
        slug=urllib.parse.quote(slug, safe=""), version=urllib.parse.quote(version, safe="")
    )
    payload = _fetch_json(url, timeout)
    if payload is None:
        return None, "none", "no se pudieron descargar los checksums del plugin"
    files = payload.get("files") or payload.get("checksums") or {}
    if not files:
        return None, "none", "WordPress.org no devolvió checksums para esta versión"
    manifest = {str(name): str(value) for name, value in files.items()}
    _save_manifest(cache_file, manifest)
    return manifest, "network", None


def theme_manifest(
    slug: str,
    version: str,
    cache_dir: Path,
    *,
    offline: bool = False,
    timeout: float = 60.0,
) -> tuple[dict[str, str] | None, str, str | None]:
    """Manifiesto MD5 del ZIP oficial de un tema (no hay API de checksums)."""
    cache_file = cache_dir / f"wordpress-theme-{_safe(slug)}-{_safe(version)}.json"
    cached = _load_manifest(cache_file)
    if cached is not None:
        return cached, "cache", None
    if offline:
        return None, "none", "sin manifiesto en caché y modo offline"
    if not _SAFE_SLUG_RE.fullmatch(slug) or not _SAFE_VERSION_RE.fullmatch(version):
        return None, "none", "slug o versión de tema inválidos"
    url = THEME_PACKAGE_URL.format(
        slug=urllib.parse.quote(slug, safe=""), version=urllib.parse.quote(version, safe="")
    )
    request = urllib.request.Request(url, headers={"User-Agent": f"Antivirus360/{__version__}"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            content = _read_bounded(response, MAX_ADDON_BYTES)
    except Exception as exc:  # red, 404, timeout
        return None, "none", f"no se pudo descargar el tema oficial: {exc}"
    if content is None:
        return None, "none", "el ZIP oficial del tema excede el tamaño máximo"
    manifest = _zip_manifest(content)
    if not manifest:
        return None, "none", "el ZIP oficial del tema está vacío"
    _save_manifest(cache_file, manifest)
    return manifest, "network", None


def verify_addons(
    root: str | Path,
    cache_dir: Path,
    *,
    offline: bool = False,
) -> AddonsReport:
    report = AddonsReport()
    for slug, version, directory in detect_plugins(root):
        manifest, source, error = plugin_manifest(
            slug, version, cache_dir, offline=offline
        )
        report.plugins.append(
            _verify_directory("plugin", slug, version, directory, manifest, source, error)
        )
    for slug, version, directory in detect_themes(root):
        manifest, source, error = theme_manifest(
            slug, version, cache_dir, offline=offline
        )
        report.themes.append(
            _verify_directory("theme", slug, version, directory, manifest, source, error)
        )
    return report


def _verify_directory(
    kind: str,
    slug: str,
    version: str,
    directory: Path,
    manifest: dict[str, str] | None,
    source: str,
    error: str | None,
) -> AddonStatus:
    status = AddonStatus(slug=slug, kind=kind, version=version, source=source, error=error)
    if manifest is None:
        return status
    present: set[str] = set()
    for relative, expected in manifest.items():
        if not _is_safe_relative(relative):
            continue
        path = directory / relative
        if not path.is_file() or path.is_symlink():
            continue
        present.add(relative)
        if _md5_file(path) != expected:
            status.modified.append(relative)
    for relative, _path in _files(directory):
        if relative not in manifest:
            status.extra.append(relative)
    status.missing = sorted(set(manifest) - present)
    status.modified.sort()
    status.extra.sort()
    return status


def _files(directory: Path) -> list[tuple[str, Path]]:
    out: list[tuple[str, Path]] = []
    for path in sorted(directory.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        if any(part in _IGNORED_PARTS for part in path.relative_to(directory).parts):
            continue
        if path.name in _IGNORED_NAMES:
            continue
        out.append((path.relative_to(directory).as_posix(), path))
    return out


def _zip_manifest(content: bytes) -> dict[str, str]:
    manifest: dict[str, str] = {}
    try:
        archive = zipfile.ZipFile(io.BytesIO(content))
    except zipfile.BadZipFile:
        return manifest
    total = 0
    with archive:
        for info in archive.infolist():
            if info.is_dir():
                continue
            parts = Path(info.filename.replace("\\", "/")).parts
            if not parts or ".." in parts or Path(info.filename).is_absolute():
                continue
            if parts[-1] in _IGNORED_NAMES:
                continue
            # Los ZIP de WordPress.org envuelven todo en <slug>/.
            relative = Path(*parts[1:]).as_posix() if len(parts) > 1 else parts[0]
            if not _is_safe_relative(relative):
                continue
            with archive.open(info, "r") as member:
                data = _read_bounded(member, MAX_ADDON_BYTES - total)
            if data is None:
                break
            total += len(data)
            manifest[relative] = hashlib.md5(data).hexdigest()
    return manifest


def _fetch_json(url: str, timeout: float) -> dict[str, Any] | None:
    request = urllib.request.Request(url, headers={"User-Agent": f"Antivirus360/{__version__}"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = _read_bounded(response, MAX_JSON_BYTES)
            if raw is None:
                return None
            payload = json.loads(raw.decode("utf-8"))
    except Exception:  # red, 404, JSON inválido
        return None
    return payload if isinstance(payload, dict) else None


def _load_manifest(path: Path) -> dict[str, str] | None:
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    files = payload.get("files") if isinstance(payload, dict) else None
    if not isinstance(files, dict) or not files:
        return None
    return {str(name): str(value) for name, value in files.items()}


def _save_manifest(path: Path, manifest: dict[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"files": manifest}, indent=2), encoding="utf-8")


def _md5_file(path: Path) -> str:
    digest = hashlib.md5()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _safe(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", value) or "unknown"


def _is_safe_relative(relative: str) -> bool:
    if not relative or relative.startswith(("/", "\\")) or "\\" in relative:
        return False
    parts = relative.split("/")
    return all(part not in ("", ".", "..") for part in parts)
