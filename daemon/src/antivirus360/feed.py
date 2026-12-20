"""Actualización firmada de reglas YARA y firmas complementarias de ClamAV.

Formato del feed:
- ``manifest.json``: ``{"version", "rules_sha256", "clamav_sha256"?}``.
- ``manifest.json.asc``: firma GPG separada (se exige VALIDSIG).
- ZIP de reglas (solo ``.yar``/``.yara``) y ZIP opcional de firmas ClamAV
  (``.hdb/.ndb/.ldb/.hsb/.mdb/.cdb/.sdb``).

La verificación es fail-closed: sin firma válida o sin coincidencia de hash no
se instala nada. El directorio anterior se conserva como ``backup-<versión>``.
"""

from __future__ import annotations

import hashlib
import io
import ipaddress
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import tempfile
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Callable

from . import __version__

YARA_SUFFIXES = (".yar", ".yara")
CLAMAV_SUFFIXES = (".hdb", ".ndb", ".ldb", ".hsb", ".mdb", ".cdb", ".sdb")
MAX_FEED_BYTES = 64 * 1024 * 1024
_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_READ_CHUNK = 65536


class FeedError(RuntimeError):
    pass


@dataclass(frozen=True)
class FeedManifest:
    version: str
    rules_sha256: str
    clamav_sha256: str = ""


def load_manifest(data: bytes) -> FeedManifest:
    try:
        payload = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FeedError(f"manifiesto inválido: {exc}") from exc
    if not isinstance(payload, dict):
        raise FeedError("manifiesto inválido")
    version = str(payload.get("version") or "").strip()
    rules = str(payload.get("rules_sha256") or "").strip().lower()
    clamav = str(payload.get("clamav_sha256") or "").strip().lower()
    if not _VERSION_RE.fullmatch(version):
        raise FeedError("el manifiesto tiene una versión inválida")
    if not _HEX64_RE.fullmatch(rules):
        raise FeedError("el manifiesto no tiene rules_sha256 válido")
    if clamav and not _HEX64_RE.fullmatch(clamav):
        raise FeedError("el manifiesto tiene clamav_sha256 inválido")
    return FeedManifest(version, rules, clamav)


def verify_gpg(manifest: Path, signature: Path, key: str = "") -> None:
    """Verifica la firma separada; con ``key`` exige esa clave (sufijo)."""
    command = [
        "gpg",
        "--batch",
        "--no-tty",
        "--no-options",
        "--status-fd",
        "1",
        "--verify",
        "--",
        str(signature),
        str(manifest),
    ]
    try:
        process = subprocess.run(command, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as exc:
        raise FeedError(f"gpg no disponible: {exc}") from exc
    status = process.stdout or ""
    valid_sigs = [
        line.split()[2]
        for line in status.splitlines()
        if line.startswith("[GNUPG:] VALIDSIG ") and len(line.split()) > 2
    ]
    if process.returncode != 0 or not valid_sigs:
        detail = (process.stderr or "").strip().splitlines()
        raise FeedError("firma GPG inválida" + (f": {detail[-1]}" if detail else ""))
    if key:
        expected_key = key.strip().upper()
        if len(expected_key) < 16 or not re.fullmatch(r"[0-9A-F]+", expected_key):
            raise FeedError("identificador de clave GPG inválido (se exigen >= 16 hex)")
        if not any(item.upper().endswith(expected_key) for item in valid_sigs):
            raise FeedError("la firma no corresponde a la clave esperada")


def _validate_feed_url(url: str) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise FeedError(f"URL de feed no permitida (solo https://): {url}")
    if parsed.username or parsed.password:
        raise FeedError("URL de feed con credenciales no permitida")
    host = parsed.hostname.strip().lower()
    if host in {"localhost", "localhost.localdomain"} or host.endswith(".local"):
        raise FeedError(f"destino de feed no permitido: {host}")
    try:
        infos = socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise FeedError(f"no se pudo resolver {host}: {exc}") from exc
    for info in infos:
        addr = info[4][0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            raise FeedError(f"destino de feed bloqueado por política de red: {addr}")


def fetch_bytes(url: str, timeout: float = 60.0) -> bytes:
    _validate_feed_url(url)
    request = urllib.request.Request(url, headers={"User-Agent": f"Antivirus360/{__version__}"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            final_url = response.geturl()
            if final_url and final_url != url:
                _validate_feed_url(final_url)
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = response.read(_READ_CHUNK)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_FEED_BYTES:
                    raise FeedError("el feed descargado excede el tamaño máximo permitido")
                chunks.append(chunk)
            return b"".join(chunks)
    except FeedError:
        raise
    except Exception as exc:  # red, 404, timeout
        raise FeedError(f"no se pudo descargar {url}: {exc}") from exc


def current_version(dest_root: str | Path) -> str:
    try:
        payload = json.loads((Path(dest_root) / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return ""
    value = str(payload.get("version") or "").strip()
    return value if _VERSION_RE.fullmatch(value) else ""


def apply_feed(
    manifest_bytes: bytes,
    signature_bytes: bytes,
    rules_zip: bytes,
    dest_root: str | Path,
    *,
    key: str = "",
    clamav_zip: bytes | None = None,
    verifier: Callable[[Path, Path, str], None] | None = None,
) -> dict[str, Any]:
    """Verifica e instala un feed; no deja nada a medias si algo falla."""
    root = Path(dest_root)
    root.mkdir(parents=True, exist_ok=True)
    manifest = load_manifest(manifest_bytes)
    if hashlib.sha256(rules_zip).hexdigest() != manifest.rules_sha256:
        raise FeedError("el ZIP de reglas no coincide con el manifiesto")
    if clamav_zip is not None:
        if not manifest.clamav_sha256:
            raise FeedError("el manifiesto no declara firmas de ClamAV")
        if hashlib.sha256(clamav_zip).hexdigest() != manifest.clamav_sha256:
            raise FeedError("el ZIP de ClamAV no coincide con el manifiesto")

    staging = Path(tempfile.mkdtemp(prefix=".a360-feed-", dir=root))
    try:
        manifest_path = staging / "manifest.json"
        manifest_path.write_bytes(manifest_bytes)
        signature_path = staging / "manifest.json.asc"
        signature_path.write_bytes(signature_bytes)
        (verifier or verify_gpg)(manifest_path, signature_path, key)

        yara_files = _extract(rules_zip, staging / "yara", YARA_SUFFIXES)
        if not yara_files:
            raise FeedError("el feed no contiene reglas YARA")
        clamav_files = 0
        if clamav_zip is not None:
            clamav_files = _extract(clamav_zip, staging / "clamav", CLAMAV_SUFFIXES)
            if not clamav_files:
                raise FeedError("el feed no contiene firmas de ClamAV")

        previous = current_version(root)
        backup = ""
        if (root / "yara").exists():
            safe_prev = previous if _VERSION_RE.fullmatch(previous) else "old"
            root_resolved = root.resolve(strict=False)
            backup_dir = root / f"backup-{safe_prev}"
            if backup_dir.is_symlink() or not backup_dir.resolve(strict=False).is_relative_to(root_resolved):
                raise FeedError("ruta de respaldo insegura fuera de dest_root")
            if backup_dir.exists():
                shutil.rmtree(backup_dir)
            (root / "yara").rename(backup_dir)
            backup = str(backup_dir)
        (staging / "yara").rename(root / "yara")

        if clamav_zip is not None:
            if (root / "clamav").exists():
                shutil.rmtree(root / "clamav")
            (staging / "clamav").rename(root / "clamav")

        (root / "manifest.json").write_bytes(manifest_bytes)
        return {
            "version": manifest.version,
            "previous": previous,
            "yara_files": yara_files,
            "clamav_files": clamav_files,
            "backup": backup,
        }
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def update_from_urls(
    manifest_url: str,
    archive_url: str,
    dest_root: str | Path,
    *,
    key: str = "",
    clamav_url: str = "",
    timeout: float = 60.0,
    verifier: Callable[[Path, Path, str], None] | None = None,
) -> dict[str, Any]:
    manifest = fetch_bytes(manifest_url, timeout)
    signature = fetch_bytes(manifest_url + ".asc", timeout)
    rules = fetch_bytes(archive_url, timeout)
    clamav = fetch_bytes(clamav_url, timeout) if clamav_url else None
    return apply_feed(
        manifest,
        signature,
        rules,
        dest_root,
        key=key,
        clamav_zip=clamav,
        verifier=verifier,
    )


def _extract(content: bytes, destination: Path, suffixes: tuple[str, ...]) -> int:
    destination.mkdir(parents=True, exist_ok=True)
    dest_resolved = destination.resolve(strict=False)
    count = 0
    total_bytes = 0
    try:
        archive = zipfile.ZipFile(io.BytesIO(content))
    except zipfile.BadZipFile as exc:
        raise FeedError(f"ZIP inválido: {exc}") from exc
    with archive:
        for info in archive.infolist():
            if info.is_dir():
                continue
            raw_name = info.filename
            if "\x00" in raw_name or "\\" in raw_name:
                raise FeedError(f"ruta insegura en el ZIP: {raw_name}")
            mode = (info.external_attr >> 16) & 0o170000
            if mode == stat.S_IFLNK:
                raise FeedError(f"symlink no permitido en el ZIP: {raw_name}")
            name = PurePosixPath(raw_name)
            if name.is_absolute() or ".." in name.parts or "" in name.parts[1:]:
                raise FeedError(f"ruta insegura en el ZIP: {raw_name}")
            if not name.name.lower().endswith(suffixes):
                continue
            chunks: list[bytes] = []
            entry_bytes = 0
            with archive.open(info, "r") as member:
                while True:
                    chunk = member.read(_READ_CHUNK)
                    if not chunk:
                        break
                    entry_bytes += len(chunk)
                    total_bytes += len(chunk)
                    if entry_bytes > MAX_FEED_BYTES or total_bytes > MAX_FEED_BYTES:
                        raise FeedError("el archivo del feed excede el tamaño máximo descomprimido")
                    chunks.append(chunk)
            data = b"".join(chunks)
            parts = name.parts
            # Se acepta tanto "a.yar" como "yara/a.yar" (o "clamav/x.ldb").
            if len(parts) > 1 and parts[0].lower() in {"yara", "rules", "clamav", "signatures"}:
                parts = parts[1:]
            if not parts:
                continue
            target = destination.joinpath(*parts)
            if not target.resolve(strict=False).is_relative_to(dest_resolved):
                raise FeedError(f"ruta de destino fuera del directorio permitido: {raw_name}")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            count += 1
    return count


def sync_clamav_signatures(
    clamav_dir: str | Path,
    db_dir: str | Path = "/var/lib/clamav",
    *,
    reload_cmd: list[str] | None = None,
) -> dict[str, Any]:
    """Sincroniza firmas firmadas ``a360-*`` hacia ClamAV y recarga ``clamd`` si cambian."""
    source = Path(clamav_dir)
    dest = Path(db_dir)
    if not source.is_dir():
        return {"synced": 0, "removed": 0, "unchanged": 0, "reloaded": False, "skipped": "sin firmas"}
    if not dest.is_dir() or not os.access(dest, os.W_OK):
        return {
            "synced": 0,
            "removed": 0,
            "unchanged": 0,
            "reloaded": False,
            "skipped": f"directorio no disponible: {dest}",
        }

    expected: dict[str, Path] = {}
    for item in sorted(source.rglob("*")):
        if item.is_symlink() or not item.is_file():
            continue
        if not item.name.lower().endswith(CLAMAV_SUFFIXES):
            continue
        rel = "-".join(item.relative_to(source).parts)
        expected[f"a360-{rel}"] = item

    copied = 0
    unchanged = 0
    for target_name, src_file in expected.items():
        data = src_file.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        dest_file = dest / target_name
        if dest_file.is_file() and not dest_file.is_symlink():
            try:
                if hashlib.sha256(dest_file.read_bytes()).hexdigest() == digest:
                    unchanged += 1
                    continue
            except OSError:
                pass
        tmp_path: str | None = None
        try:
            with tempfile.NamedTemporaryFile(dir=dest, prefix=".a360-clam-", delete=False) as handle:
                tmp_path = handle.name
                handle.write(data)
            os.chmod(tmp_path, 0o644)
            os.replace(tmp_path, dest_file)
            tmp_path = None
            copied += 1
        finally:
            if tmp_path is not None:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

    removed = 0
    for existing in list(dest.glob("a360-*")):
        if existing.is_symlink() or not existing.is_file():
            continue
        if not existing.name.lower().endswith(CLAMAV_SUFFIXES):
            continue
        if existing.name not in expected:
            try:
                existing.unlink()
                removed += 1
            except OSError:
                pass

    reloaded = False
    reload_error = ""
    if copied > 0 or removed > 0:
        cmd = reload_cmd or ["clamdscan", "--reload"]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            if proc.returncode == 0:
                reloaded = True
            else:
                detail = (proc.stderr or proc.stdout or "").strip().splitlines()
                reload_error = detail[-1] if detail else f"exit {proc.returncode}"
        except (OSError, subprocess.SubprocessError) as exc:
            reload_error = str(exc)

    payload: dict[str, Any] = {
        "synced": copied,
        "removed": removed,
        "unchanged": unchanged,
        "reloaded": reloaded,
        "dest": str(dest),
    }
    if reload_error:
        payload["reload_error"] = reload_error
    return payload
