"""WordPress integrity verification and safe restoration from official packages."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import tarfile
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Iterable

from .. import __version__
from ..vault import Vault, atomic_write, unified_diff

CHECKSUMS_URL = "https://api.wordpress.org/core/checksums/1.0/?version={version}&locale={locale}"
PACKAGE_URL = "https://wordpress.org/wordpress-{version}.tar.gz"
LOCALIZED_PACKAGE_URL = "https://{lang}.wordpress.org/wordpress-{version}-{locale}.tar.gz"
IGNORED_ROOT_FILES = {"wp-config.php", ".htaccess", ".user.ini", ".htpasswd"}
_VERSION_RE = re.compile(r"\$wp_version\s*=\s*['\"]([^'\"]+)['\"]")
_LOCALE_RE = re.compile(r"\$wp_local_package\s*=\s*['\"]([^'\"]+)['\"]")
_SAFE_WP_VERSION_RE = re.compile(r"^[0-9]+(?:\.[0-9]+){1,3}(?:-[A-Za-z0-9.]+)?$")
_SAFE_WP_LOCALE_RE = re.compile(r"^[a-z]{2,3}(?:_[A-Z]{2})?(?:_[A-Za-z0-9]+)?$")
MAX_DOWNLOAD_BYTES = 128 * 1024 * 1024
MAX_MEMBER_BYTES = 32 * 1024 * 1024
MAX_JSON_BYTES = 8 * 1024 * 1024


def _read_bounded(stream: Any, limit: int, label: str) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = stream.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise WordpressError(f"{label} excede el tamaño máximo permitido")
        chunks.append(chunk)
    return b"".join(chunks)


class WordpressError(RuntimeError):
    pass


@dataclass(frozen=True)
class WpInstallation:
    root: Path
    version: str
    locale: str = "en_US"


@dataclass
class WpFileStatus:
    path: str
    status: str
    expected_md5: str | None = None
    actual_md5: str | None = None


@dataclass
class WpVerifyReport:
    installation: WpInstallation
    manifest_source: str = "none"
    modified: list[WpFileStatus] = field(default_factory=list)
    missing: list[WpFileStatus] = field(default_factory=list)
    extra: list[WpFileStatus] = field(default_factory=list)
    error: str | None = None

    @property
    def issues(self) -> int:
        return len(self.modified) + len(self.missing) + len(self.extra)

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": str(self.installation.root),
            "version": self.installation.version,
            "locale": self.installation.locale,
            "manifest_source": self.manifest_source,
            "error": self.error,
            "modified": [item.path for item in self.modified],
            "missing": [item.path for item in self.missing],
            "extra": [item.path for item in self.extra],
        }


def detect_wordpress(root: str | Path) -> WpInstallation | None:
    base = Path(root)
    candidates = [base, base / "wordpress", base / "public", base / "htdocs"]
    for candidate in candidates:
        version_file = candidate / "wp-includes" / "version.php"
        if version_file.is_symlink() or not version_file.is_file():
            continue
        try:
            text = version_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        version_match = _VERSION_RE.search(text)
        if not version_match:
            continue
        locale_match = _LOCALE_RE.search(text)
        return WpInstallation(
            root=candidate,
            version=version_match.group(1),
            locale=locale_match.group(1) if locale_match else "en_US",
        )
    return None


def core_manifest(
    version: str,
    locale: str,
    cache_dir: Path,
    *,
    offline: bool = False,
    timeout: float = 20.0,
) -> tuple[dict[str, str] | None, str, str | None]:
    """Returns (checksums, source, error)."""
    cache_file = cache_dir / f"wordpress-core-{_safe(version)}-{_safe(locale)}.json"
    if cache_file.is_file():
        try:
            payload = json.loads(cache_file.read_text(encoding="utf-8"))
            checksums = payload.get("checksums") or {}
            if checksums:
                return checksums, "cache", None
        except (OSError, json.JSONDecodeError):
            pass
    if offline:
        return None, "none", f"sin manifiesto en caché ({cache_file.name}) y modo offline"

    if not _SAFE_WP_VERSION_RE.fullmatch(version):
        return None, "none", f"versión de WordPress inválida: {version!r}"
    if not _SAFE_WP_LOCALE_RE.fullmatch(locale):
        return None, "none", f"locale de WordPress inválido: {locale!r}"
    url = CHECKSUMS_URL.format(
        version=urllib.parse.quote(version, safe=""),
        locale=urllib.parse.quote(locale, safe=""),
    )
    request = urllib.request.Request(url, headers={"User-Agent": f"Antivirus360/{__version__}"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = json.loads(_read_bounded(response, MAX_JSON_BYTES, "manifiesto").decode("utf-8"))
    except Exception as exc:
        return None, "none", f"no se pudo descargar el manifiesto: {exc}"
    checksums = payload.get("checksums") or {}
    if not checksums:
        return None, "none", "la API de WordPress no devolvió checksums"
    cache_dir.mkdir(parents=True, exist_ok=True)
    cache_file.write_text(
        json.dumps({"version": version, "locale": locale, "checksums": checksums}, indent=2),
        encoding="utf-8",
    )
    return checksums, "network", None


def verify_wordpress(
    root: str | Path,
    *,
    cache_dir: Path,
    locale: str | None = None,
    offline: bool = False,
) -> WpVerifyReport:
    installation = detect_wordpress(root)
    if installation is None:
        raise WordpressError(f"no se detectó una instalación de WordPress en {root}")
    if locale:
        installation = WpInstallation(installation.root, installation.version, locale)

    report = WpVerifyReport(installation=installation)
    manifest, source, error = core_manifest(
        installation.version, installation.locale, cache_dir, offline=offline
    )
    report.manifest_source = source
    if manifest is None:
        report.error = error
        return report

    present: set[str] = set()
    for relative, expected in manifest.items():
        if not _is_safe_relative(relative):
            continue
        path = installation.root / relative
        if not path.is_file() or path.is_symlink():
            continue
        present.add(relative)
        actual = _md5_file(path)
        if actual != expected:
            report.modified.append(WpFileStatus(relative, "modified", expected, actual))

    for relative, _path in _core_files(installation.root):
        if relative not in manifest and relative not in IGNORED_ROOT_FILES:
            report.extra.append(WpFileStatus(relative, "extra"))

    for relative, expected in manifest.items():
        if relative not in present:
            report.missing.append(WpFileStatus(relative, "missing", expected, None))

    report.modified.sort(key=lambda item: item.path)
    report.missing.sort(key=lambda item: item.path)
    report.extra.sort(key=lambda item: item.path)
    return report


def download_package(
    version: str, cache_dir: Path, *, locale: str = "en_US", timeout: float = 60.0
) -> Path:
    destination = cache_dir / f"wordpress-{_safe(version)}-{_safe(locale)}.tar.gz"
    legacy = cache_dir / f"wordpress-{_safe(version)}.tar.gz"
    if destination.is_file():
        return destination
    if locale == "en_US" and legacy.is_file():
        return legacy
    if not _SAFE_WP_VERSION_RE.fullmatch(version):
        raise WordpressError(f"versión de WordPress inválida: {version!r}")
    if locale and not _SAFE_WP_LOCALE_RE.fullmatch(locale):
        raise WordpressError(f"locale de WordPress inválido: {locale!r}")
    cache_dir.mkdir(parents=True, exist_ok=True)
    urls: list[str] = []
    if locale and locale != "en_US":
        lang = locale.split("_")[0]
        if re.fullmatch(r"[a-z]{2,3}", lang):
            urls.append(
                LOCALIZED_PACKAGE_URL.format(
                    lang=lang,
                    version=urllib.parse.quote(version, safe=""),
                    locale=urllib.parse.quote(locale, safe=""),
                )
            )
    urls.append(PACKAGE_URL.format(version=urllib.parse.quote(version, safe="")))
    last_error: Exception | None = None
    for url in urls:
        request = urllib.request.Request(url, headers={"User-Agent": f"Antivirus360/{__version__}"})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                data = _read_bounded(response, MAX_DOWNLOAD_BYTES, "paquete de WordPress")
        except Exception as exc:  # el paquete localizado puede no existir
            last_error = exc
            continue
        atomic_write(destination, data)
        return destination
    raise WordpressError(f"no se pudo descargar el paquete de WordPress: {last_error}")


def restore_wordpress(
    report: WpVerifyReport,
    files: Iterable[WpFileStatus],
    *,
    cache_dir: Path,
    vault: Vault,
    package_path: Path | None = None,
    site: str = "",
    dry_run: bool = True,
) -> dict[str, list[str]]:
    wanted = {item.path: item for item in files}
    if not wanted:
        return {"restored": [], "skipped": []}

    manifest, _, error = core_manifest(
        report.installation.version, report.installation.locale, cache_dir, offline=True
    )
    if manifest is None:
        raise WordpressError(error or "sin manifiesto en caché para restaurar")

    package = package_path or download_package(
        report.installation.version, cache_dir, locale=report.installation.locale
    )
    contents = _package_files(package, set(wanted))
    restored: list[str] = []
    skipped: list[str] = []

    for relative, item in sorted(wanted.items()):
        if not _is_safe_relative(relative):
            skipped.append(relative)
            continue
        data = contents.get(relative)
        expected = manifest.get(relative)
        if data is None or expected is None:
            skipped.append(relative)
            continue
        if hashlib.md5(data).hexdigest() != expected:
            skipped.append(relative)
            continue
        target = report.installation.root / relative
        if _has_symlink_component(report.installation.root, relative):
            skipped.append(relative)
            continue
        if dry_run:
            restored.append(relative)
            continue
        if target.exists():
            stat: Any = target.stat()
            original = target.read_bytes()
        else:
            ancestor = target.parent
            while not ancestor.exists() and ancestor != report.installation.root:
                ancestor = ancestor.parent
            parent = ancestor.stat()
            stat = SimpleNamespace(st_uid=parent.st_uid, st_gid=parent.st_gid, st_mode=0o100644)
            original = b""
        entry = vault.store(
            path=target,
            original=original,
            proposed=data,
            stat=stat,
            site=site,
            action="cms_checksum",
            rule_ids=["CMS-WORDPRESS-CHECKSUM"],
            diff=unified_diff(original, data, relative),
            logical_path=relative,
        )
        # El manifiesto puede incluir rutas cuyo directorio padre fue eliminado.
        _ensure_parent_dirs(
            target.parent,
            report.installation.root,
            uid=getattr(stat, "st_uid", None),
            gid=getattr(stat, "st_gid", None),
        )
        atomic_write(
            target,
            data,
            mode=int(getattr(stat, "st_mode", 0o644)) & 0o0777,
            uid=getattr(stat, "st_uid", None),
            gid=getattr(stat, "st_gid", None),
            safe_root=report.installation.root,
        )
        vault.mark_applied(entry.incident_id, hashlib.md5(data).hexdigest())
        restored.append(relative)

    return {"restored": restored, "skipped": skipped}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _core_files(root: Path) -> Iterable[tuple[str, Path]]:
    for dirname in ("wp-admin", "wp-includes"):
        base = root / dirname
        if not base.is_dir():
            continue
        for path in base.rglob("*"):
            if path.is_file() and not path.is_symlink():
                yield path.relative_to(root).as_posix(), path
    for path in root.iterdir():
        if path.is_file() and not path.is_symlink() and path.suffix == ".php":
            yield path.name, path


def _md5_file(path: Path) -> str:
    digest = hashlib.md5()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _has_symlink_component(root: Path, relative: str) -> bool:
    current = root
    for part in relative.split("/"):
        current = current / part
        if current.is_symlink():
            return True
    return False


def _package_files(package: Path, wanted: set[str]) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    if package.suffix.lower() == ".zip":
        with zipfile.ZipFile(package) as archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                relative = _strip_package_prefix(info.filename)
                if relative in wanted:
                    with archive.open(info, "r") as member:
                        out[relative] = _read_bounded(member, MAX_MEMBER_BYTES, info.filename)
        return out
    with tarfile.open(package, "r:*") as tar:
        for member in tar.getmembers():
            if not member.isfile():
                continue
            relative = _strip_package_prefix(member.name)
            if relative not in wanted:
                continue
            extracted = tar.extractfile(member)
            if extracted is not None:
                out[relative] = _read_bounded(extracted, MAX_MEMBER_BYTES, member.name)
    return out


def _strip_package_prefix(name: str) -> str:
    parts = [part for part in name.replace("\\", "/").split("/") if part not in ("", ".")]
    if parts and parts[0] == "wordpress":
        parts = parts[1:]
    if not parts or ".." in parts:
        return ""
    return "/".join(parts)


def _safe(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", value)


def _is_safe_relative(relative: str) -> bool:
    if not relative or relative.startswith(("/", "\\")):
        return False
    parts = relative.replace("\\", "/").split("/")
    return all(part not in ("", ".", "..") for part in parts)


def _ensure_parent_dirs(
    target_dir: Path, root: Path, *, uid: int | None, gid: int | None
) -> None:
    root_resolved = root.resolve(strict=False)
    missing: list[Path] = []
    current = target_dir
    while current != root_resolved and not current.exists():
        missing.append(current)
        current = current.parent
        if current == current.parent:
            break
    for directory in reversed(missing):
        directory.mkdir(mode=0o755, exist_ok=True)
        if uid is not None and hasattr(os, "chown"):
            try:
                os.chown(directory, uid, gid if gid is not None else -1)
            except OSError:
                pass
