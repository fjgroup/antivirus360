"""Incident vault: immutable snapshots before any modification, with rollback."""

from __future__ import annotations

import difflib
import gzip
import hashlib
import json
import os
import tempfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from . import __version__

DEFAULT_VAULT = Path("/var/lib/antivirus360/vault")


class VaultError(RuntimeError):
    pass


@dataclass(frozen=True)
class VaultEntry:
    incident_id: str
    site: str
    directory: Path
    metadata: dict[str, Any]


class Vault:
    def __init__(self, root: str | Path = DEFAULT_VAULT) -> None:
        self.root = Path(root)

    # -- write -------------------------------------------------------------
    def store(
        self,
        *,
        path: Path,
        original: bytes,
        proposed: bytes | None,
        stat: os.stat_result,
        site: str = "",
        action: str = "surgical",
        rule_ids: Iterable[str] = (),
        diff: str = "",
        logical_path: str = "",
    ) -> VaultEntry:
        incident_id = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + uuid.uuid4().hex[:8]
        site_name = site or "unscoped"
        site_dir = self.root / site_name
        directory = site_dir / incident_id
        _ensure_dir(self.root)
        _ensure_dir(site_dir)
        _ensure_dir(directory)

        with gzip.open(directory / "original.bak.gz", "wb") as handle:
            handle.write(original)
        if proposed is not None:
            with gzip.open(directory / "proposed.bak.gz", "wb") as handle:
                handle.write(proposed)
        if diff:
            (directory / "patch.diff").write_text(diff, encoding="utf-8")

        metadata: dict[str, Any] = {
            "incident_id": incident_id,
            "site": site_name,
            "path": str(path.resolve()),
            "logical_path": logical_path,
            "uid": stat.st_uid,
            "gid": stat.st_gid,
            "mode": stat.st_mode & 0o7777,
            "size": len(original),
            "sha256_before": hashlib.sha256(original).hexdigest(),
            "sha256_proposed": hashlib.sha256(proposed).hexdigest() if proposed is not None else None,
            "sha256_after": None,
            "action": action,
            "rule_ids": list(rule_ids),
            "created_at": _now(),
            "applied_at": None,
            "restored_at": None,
            "tool_version": __version__,
        }
        _write_metadata(directory, metadata)
        for file in directory.iterdir():
            _chmod(file, 0o600)
        return VaultEntry(incident_id, site_name, directory, metadata)

    def store_blob(
        self,
        *,
        site: str,
        action: str,
        identifier: str,
        original: bytes,
        proposed: bytes | None = None,
        diff: str = "",
        extra: dict[str, Any] | None = None,
    ) -> VaultEntry:
        """Snapshot of non-file data (e.g. a database row) for audit and rollback."""
        incident_id = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + uuid.uuid4().hex[:8]
        site_name = site or "unscoped"
        site_dir = self.root / site_name
        directory = site_dir / incident_id
        _ensure_dir(self.root)
        _ensure_dir(site_dir)
        _ensure_dir(directory)

        with gzip.open(directory / "original.bak.gz", "wb") as handle:
            handle.write(original)
        if proposed is not None:
            with gzip.open(directory / "proposed.bak.gz", "wb") as handle:
                handle.write(proposed)
        if diff:
            (directory / "patch.diff").write_text(diff, encoding="utf-8")

        metadata: dict[str, Any] = {
            "incident_id": incident_id,
            "site": site_name,
            "kind": "blob",
            "path": identifier,
            "logical_path": identifier,
            "sha256_before": hashlib.sha256(original).hexdigest(),
            "sha256_proposed": hashlib.sha256(proposed).hexdigest() if proposed is not None else None,
            "sha256_after": None,
            "action": action,
            "rule_ids": [],
            "created_at": _now(),
            "applied_at": None,
            "restored_at": None,
            "tool_version": __version__,
        }
        if extra:
            metadata.update(extra)
        _write_metadata(directory, metadata)
        for file in directory.iterdir():
            _chmod(file, 0o600)
        return VaultEntry(incident_id, site_name, directory, metadata)

    def mark_applied(self, incident_id: str, sha256_after: str) -> VaultEntry:
        entry = self.load(incident_id)
        metadata = dict(entry.metadata)
        metadata["applied_at"] = _now()
        metadata["sha256_after"] = sha256_after
        _write_metadata(entry.directory, metadata)
        return VaultEntry(entry.incident_id, entry.site, entry.directory, metadata)

    def mark_restored(self, incident_id: str) -> VaultEntry:
        entry = self.load(incident_id)
        metadata = dict(entry.metadata)
        metadata["restored_at"] = _now()
        _write_metadata(entry.directory, metadata)
        return VaultEntry(entry.incident_id, entry.site, entry.directory, metadata)

    # -- read / restore ----------------------------------------------------
    def load(self, incident_id: str) -> VaultEntry:
        matches = list(self.root.glob(f"*/{incident_id}"))
        if not matches:
            raise VaultError(f"incidente no encontrado: {incident_id}")
        directory = matches[0]
        metadata = json.loads((directory / "metadata.json").read_text(encoding="utf-8"))
        return VaultEntry(incident_id, str(metadata.get("site", "")), directory, metadata)

    def list(self, site: str | None = None) -> list[VaultEntry]:
        if not self.root.is_dir():
            return []
        pattern = f"{site}/*" if site else "*/*"
        entries: list[VaultEntry] = []
        for directory in sorted(self.root.glob(pattern)):
            metadata_file = directory / "metadata.json"
            if not metadata_file.is_file():
                continue
            metadata = json.loads(metadata_file.read_text(encoding="utf-8"))
            entries.append(
                VaultEntry(directory.name, str(metadata.get("site", "")), directory, metadata)
            )
        return entries

    def read_original(self, incident_id: str) -> bytes:
        entry = self.load(incident_id)
        with gzip.open(entry.directory / "original.bak.gz", "rb") as handle:
            return handle.read()

    def restore(self, incident_id: str, expected_path: str | Path | None = None) -> Path:
        entry = self.load(incident_id)
        metadata = entry.metadata
        if metadata.get("kind") == "blob":
            raise VaultError("este incidente es un snapshot de datos (BD), no un archivo restaurable")
        target = Path(str(metadata["path"]))
        if expected_path is not None and target != Path(expected_path).resolve():
            raise VaultError(f"el incidente pertenece a {target}, no a {expected_path}")

        original = self.read_original(incident_id)
        if hashlib.sha256(original).hexdigest() != metadata.get("sha256_before"):
            raise VaultError("snapshot corrupto: el hash no coincide con los metadatos")

        atomic_write(
            target,
            original,
            mode=int(metadata.get("mode", 0o644)),
            uid=metadata.get("uid"),
            gid=metadata.get("gid"),
        )
        metadata = dict(metadata)
        metadata["restored_at"] = _now()
        _write_metadata(entry.directory, metadata)
        return target

    def quarantine(
        self,
        *,
        path: str | Path,
        site: str = "",
        rule_ids: Iterable[str] = (),
        logical_path: str = "",
        expected_sha256: str | None = None,
    ) -> VaultEntry:
        """Snapshots the file in the vault and removes it from the site.

        The copy stays restorable with :meth:`restore` (same path, owner and mode).
        """
        target = Path(path)
        stat = target.stat()
        original = target.read_bytes()
        digest = hashlib.sha256(original).hexdigest()
        if expected_sha256 and digest != expected_sha256:
            raise VaultError(
                "el archivo cambió desde el escaneo; se aborta para no poner en cuarentena contenido equivocado"
            )
        entry = self.store(
            path=target,
            original=original,
            proposed=None,
            stat=stat,
            site=site,
            action="quarantine",
            rule_ids=rule_ids,
            diff=f"archivo puesto en cuarentena y eliminado del sitio: {target}\n",
            logical_path=logical_path,
        )
        target.unlink()
        metadata = dict(entry.metadata)
        metadata["applied_at"] = _now()
        metadata["quarantined"] = True
        _write_metadata(entry.directory, metadata)
        return VaultEntry(entry.incident_id, entry.site, entry.directory, metadata)

    def prune(self, days: int = 30) -> int:
        if days < 0 or not self.root.is_dir():
            return 0
        cutoff = time.time() - days * 86400
        removed = 0
        for entry in self.list():
            try:
                if entry.directory.stat().st_mtime < cutoff:
                    _rmtree(entry.directory)
                    removed += 1
            except OSError:
                continue
        return removed


# ---------------------------------------------------------------------------
# Surgical write
# ---------------------------------------------------------------------------


def apply_ranges(data: bytes, ranges: list[dict[str, Any]]) -> bytes:
    """Remove inclusive byte ranges [start, end] from data."""
    out = data
    for byte_range in sorted(ranges, key=lambda item: int(item["start"]), reverse=True):
        start = int(byte_range["start"])
        end = int(byte_range["end"])
        if start < 0 or end < start or end >= len(out):
            raise VaultError(f"rango inválido: [{start}, {end}] sobre {len(out)} bytes")
        out = out[:start] + out[end + 1 :]
    return out


def apply_removal(
    path: str | Path,
    ranges: list[dict[str, Any]],
    vault: Vault,
    *,
    site: str = "",
    rule_ids: Iterable[str] = (),
    logical_path: str = "",
    expected_sha256: str | None = None,
) -> VaultEntry:
    target = Path(path)
    stat = target.stat()
    original = target.read_bytes()
    digest = hashlib.sha256(original).hexdigest()
    if expected_sha256 and digest != expected_sha256:
        raise VaultError("el archivo cambió desde el escaneo; se aborta para no limpiar contenido equivocado")

    proposed = apply_ranges(original, ranges)
    diff = unified_diff(original, proposed, str(target))
    entry = vault.store(
        path=target,
        original=original,
        proposed=proposed,
        stat=stat,
        site=site,
        action="surgical",
        rule_ids=rule_ids,
        diff=diff,
        logical_path=logical_path,
    )
    atomic_write(
        target,
        proposed,
        mode=stat.st_mode & 0o7777,
        uid=stat.st_uid,
        gid=stat.st_gid,
    )
    # mtime changes so OPcache (validate_timestamps=On) picks the new content up.
    try:
        os.utime(target, None)
    except OSError:
        pass
    return vault.mark_applied(entry.incident_id, hashlib.sha256(proposed).hexdigest())


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def atomic_write(
    path: str | Path,
    data: bytes,
    *,
    mode: int | None = None,
    uid: int | None = None,
    gid: int | None = None,
) -> None:
    target = Path(path)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=target.parent)
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        # chown before chmod: chown may clear mode bits, and a silent failure
        # would leave the web file owned by root with a restrictive mode.
        if uid is not None and hasattr(os, "chown"):
            try:
                os.chown(tmp, uid, gid if gid is not None else -1)
            except OSError as exc:
                raise OSError(
                    f"no se pudo preservar el propietario {uid}:{gid if gid is not None else -1} de {target}: {exc}"
                ) from exc
        if mode is not None:
            try:
                os.chmod(tmp, mode)
            except OSError:
                pass
        os.replace(tmp, target)
        if hasattr(os, "O_DIRECTORY"):
            try:
                dir_fd = os.open(target.parent, os.O_DIRECTORY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                pass
    finally:
        if tmp.exists():
            tmp.unlink(missing_ok=True)


def unified_diff(original: bytes, proposed: bytes, name: str = "file") -> str:
    before = original.decode("utf-8", "replace").splitlines(keepends=True)
    after = proposed.decode("utf-8", "replace").splitlines(keepends=True)
    return "".join(
        difflib.unified_diff(before, after, fromfile=f"a/{name}", tofile=f"b/{name}")
    )


def _ensure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    _chmod(path, 0o700)


def _chmod(path: Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _write_metadata(directory: Path, metadata: dict[str, Any]) -> None:
    path = directory / "metadata.json"
    path.write_text(json.dumps(metadata, indent=2, ensure_ascii=False), encoding="utf-8")
    _chmod(path, 0o600)


def _rmtree(path: Path) -> None:
    import shutil

    shutil.rmtree(path, ignore_errors=True)


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
