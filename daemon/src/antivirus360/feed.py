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
import json
import shutil
import subprocess
import tempfile
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Callable

from . import __version__

YARA_SUFFIXES = (".yar", ".yara")
CLAMAV_SUFFIXES = (".hdb", ".ndb", ".ldb", ".hsb", ".mdb", ".cdb", ".sdb")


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
    if not version:
        raise FeedError("el manifiesto no tiene versión")
    if len(rules) != 64:
        raise FeedError("el manifiesto no tiene rules_sha256 válido")
    if clamav and len(clamav) != 64:
        raise FeedError("el manifiesto tiene clamav_sha256 inválido")
    return FeedManifest(version, rules, clamav)


def verify_gpg(manifest: Path, signature: Path, key: str = "") -> None:
    """Verifica la firma separada; con ``key`` exige esa clave (sufijo)."""
    command = ["gpg", "--status-fd", "1", "--verify", str(signature), str(manifest)]
    try:
        process = subprocess.run(command, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as exc:
        raise FeedError(f"gpg no disponible: {exc}") from exc
    status = process.stdout or ""
    if process.returncode != 0 or "[GNUPG:] VALIDSIG" not in status:
        detail = (process.stderr or "").strip().splitlines()
        raise FeedError("firma GPG inválida" + (f": {detail[-1]}" if detail else ""))
    if key:
        valid = [
            line.split()[2]
            for line in status.splitlines()
            if line.startswith("[GNUPG:] VALIDSIG") and len(line.split()) > 2
        ]
        if not any(item.upper().endswith(key.upper()) for item in valid):
            raise FeedError("la firma no corresponde a la clave esperada")


def fetch_bytes(url: str, timeout: float = 60.0) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": f"Antivirus360/{__version__}"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.read()
    except Exception as exc:  # red, 404, timeout
        raise FeedError(f"no se pudo descargar {url}: {exc}") from exc


def current_version(dest_root: str | Path) -> str:
    try:
        payload = json.loads((Path(dest_root) / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return ""
    return str(payload.get("version") or "")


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
            backup_dir = root / f"backup-{previous or 'old'}"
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
    count = 0
    try:
        archive = zipfile.ZipFile(io.BytesIO(content))
    except zipfile.BadZipFile as exc:
        raise FeedError(f"ZIP inválido: {exc}") from exc
    with archive:
        for info in archive.infolist():
            if info.is_dir():
                continue
            name = PurePosixPath(info.filename)
            if name.is_absolute() or ".." in name.parts:
                raise FeedError(f"ruta insegura en el ZIP: {info.filename}")
            if not name.name.lower().endswith(suffixes):
                continue
            parts = name.parts
            # Se acepta tanto "a.yar" como "yara/a.yar" (o "clamav/x.ldb").
            if len(parts) > 1 and parts[0].lower() in {"yara", "rules", "clamav", "signatures"}:
                parts = parts[1:]
            target = destination.joinpath(*parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(archive.read(info))
            count += 1
    return count
