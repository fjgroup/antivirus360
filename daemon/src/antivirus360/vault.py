"""Incident vault: immutable snapshots before any modification, with rollback."""

from __future__ import annotations

import difflib
import gzip
import hashlib
import json
import os
import re
import stat as stat_module
import tempfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from . import __version__
from .paths import resolve_within

DEFAULT_VAULT = Path("/var/lib/antivirus360/vault")
_INCIDENT_ID_RE = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$")
_SAFE_SITE_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
MAX_RESTORE_BYTES = 64 * 1024 * 1024


class VaultError(RuntimeError):
    pass


@dataclass(frozen=True)
class VaultEntry:
    incident_id: str
    site: str
    directory: Path
    metadata: dict[str, Any]


class Vault:
    def __init__(self, root: str | Path = DEFAULT_VAULT, safe_root: str | Path | None = None) -> None:
        self.root = Path(root)
        # Cuando se define, todas las operaciones que escriben o borran en el
        # árbol del cliente deben caer dentro de esta raíz sin symlinks.
        self.safe_root = Path(safe_root) if safe_root is not None else None

    def _checked_target(self, path: Path) -> Path:
        if self.safe_root is None:
            return path
        return resolve_within(path, self.safe_root)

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
        if not _SAFE_SITE_RE.match(site_name) or site_name in {".", ".."}:
            raise VaultError(f"nombre de sitio inválido para el Vault: {site_name!r}")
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
        if not _SAFE_SITE_RE.match(site_name) or site_name in {".", ".."}:
            raise VaultError(f"nombre de sitio inválido para el Vault: {site_name!r}")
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
        if not isinstance(incident_id, str) or not _INCIDENT_ID_RE.match(incident_id):
            raise VaultError(f"identificador de incidente inválido: {incident_id!r}")
        if not self.root.is_dir():
            raise VaultError(f"incidente no encontrado: {incident_id}")
        directory: Path | None = None
        for site_dir in sorted(self.root.iterdir()):
            if not site_dir.is_dir() or site_dir.is_symlink():
                continue
            candidate = site_dir / incident_id
            metadata_file = candidate / "metadata.json"
            if (
                candidate.is_dir()
                and not candidate.is_symlink()
                and metadata_file.is_file()
                and not metadata_file.is_symlink()
            ):
                directory = candidate
                break
        if directory is None:
            raise VaultError(f"incidente no encontrado: {incident_id}")
        metadata = json.loads((directory / "metadata.json").read_text(encoding="utf-8"))
        return VaultEntry(incident_id, str(metadata.get("site", "")), directory, metadata)

    def list(self, site: str | None = None, *, limit: int | None = None) -> list[VaultEntry]:
        if not self.root.is_dir():
            return []
        if site is not None:
            if not isinstance(site, str) or not _SAFE_SITE_RE.match(site) or site in {".", ".."}:
                return []
            site_dirs = [self.root / site] if (self.root / site).is_dir() else []
        else:
            site_dirs = sorted(
                path for path in self.root.iterdir() if path.is_dir() and not path.is_symlink()
            )
        candidates: list[Path] = []
        for site_dir in site_dirs:
            if site_dir.is_symlink():
                continue
            try:
                children = sorted(site_dir.iterdir())
            except OSError:
                continue
            for directory in children:
                if not directory.is_dir() or directory.is_symlink():
                    continue
                if not _INCIDENT_ID_RE.match(directory.name):
                    continue
                candidates.append(directory)
        if limit is not None:
            if limit <= 0:
                return []
            candidates.sort(key=lambda item: item.name, reverse=True)
        entries: list[VaultEntry] = []
        for directory in candidates:
            metadata_file = directory / "metadata.json"
            if not metadata_file.is_file() or metadata_file.is_symlink():
                continue
            try:
                metadata = json.loads(metadata_file.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if not isinstance(metadata, dict):
                continue
            entries.append(
                VaultEntry(directory.name, str(metadata.get("site", "")), directory, metadata)
            )
            if limit is not None and len(entries) >= limit:
                break
        return entries

    def read_original(self, incident_id: str) -> bytes:
        entry = self.load(incident_id)
        bak_path = entry.directory / "original.bak.gz"
        if bak_path.is_symlink():
            raise VaultError("snapshot inseguro: enlace simbólico detectado")
        chunks: list[bytes] = []
        total = 0
        with gzip.open(bak_path, "rb") as handle:
            while True:
                chunk = handle.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_RESTORE_BYTES:
                    raise VaultError("snapshot excede el tamaño máximo restaurable")
                chunks.append(chunk)
        return b"".join(chunks)

    def restore(self, incident_id: str, expected_path: str | Path | None = None) -> Path:
        entry = self.load(incident_id)
        metadata = entry.metadata
        if metadata.get("kind") == "blob":
            raise VaultError("este incidente es un snapshot de datos (BD), no un archivo restaurable")
        target = self._checked_target(Path(str(metadata["path"])))
        if expected_path is not None and target != Path(expected_path).resolve():
            raise VaultError(f"el incidente pertenece a {target}, no a {expected_path}")

        original = self.read_original(incident_id)
        if hashlib.sha256(original).hexdigest() != metadata.get("sha256_before"):
            raise VaultError("snapshot corrupto: el hash no coincide con los metadatos")

        atomic_write(
            target,
            original,
            mode=int(metadata.get("mode", 0o644)) & 0o0777,
            uid=metadata.get("uid"),
            gid=metadata.get("gid"),
            safe_root=self.safe_root,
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
        target = self._checked_target(Path(path))
        stat, original = _read_nofollow(target)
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
        _unlink_nofollow(target, self.safe_root)
        metadata = dict(entry.metadata)
        metadata["applied_at"] = _now()
        metadata["quarantined"] = True
        _write_metadata(entry.directory, metadata)
        return VaultEntry(entry.incident_id, entry.site, entry.directory, metadata)

    def prune(self, days: int = 30, *, require_resolved: bool = False) -> int:
        """Elimina snapshots más antiguos que ``days``.

        Con ``require_resolved`` solo se purgan los ya restaurados o aplicados:
        un original pendiente de rollback nunca se borra por antigüedad.
        """
        if days < 0 or not self.root.is_dir():
            return 0
        cutoff = time.time() - days * 86400
        removed = 0
        for site_dir in sorted(self.root.iterdir()):
            if not site_dir.is_dir() or site_dir.is_symlink():
                continue
            try:
                children = list(site_dir.iterdir())
            except OSError:
                continue
            for directory in children:
                if not directory.is_dir() or directory.is_symlink():
                    continue
                if not _INCIDENT_ID_RE.match(directory.name):
                    continue
                try:
                    if directory.stat().st_mtime >= cutoff:
                        continue
                    if require_resolved:
                        metadata_file = directory / "metadata.json"
                        if not metadata_file.is_file() or metadata_file.is_symlink():
                            continue
                        try:
                            metadata = json.loads(metadata_file.read_text(encoding="utf-8"))
                        except (OSError, json.JSONDecodeError):
                            continue
                        if not isinstance(metadata, dict) or not (
                            metadata.get("restored_at")
                            or metadata.get("applied_at")
                            or metadata.get("quarantined")
                        ):
                            continue
                    _rmtree(directory)
                    removed += 1
                except OSError:
                    continue
        return removed


# ---------------------------------------------------------------------------
# Surgical write
# ---------------------------------------------------------------------------


def apply_ranges(data: bytes, ranges: list[dict[str, Any]]) -> bytes:
    """Remove inclusive byte ranges [start, end] from data."""
    normalized: list[tuple[int, int]] = []
    for byte_range in ranges:
        start = int(byte_range["start"])
        end = int(byte_range["end"])
        if start < 0 or end < start or end >= len(data):
            raise VaultError(f"rango inválido: [{start}, {end}] sobre {len(data)} bytes")
        normalized.append((start, end))
    normalized.sort(key=lambda item: item[0])
    for idx in range(1, len(normalized)):
        if normalized[idx][0] <= normalized[idx - 1][1]:
            raise VaultError(
                f"rangos solapados detectados: {normalized[idx - 1]} y {normalized[idx]}"
            )
    out = data
    for start, end in reversed(normalized):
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
    target = vault._checked_target(Path(path))
    stat, original = _read_nofollow(target)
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
        mode=stat.st_mode & 0o0777,
        uid=stat.st_uid,
        gid=stat.st_gid,
        safe_root=vault.safe_root,
    )
    # mtime changes so OPcache (validate_timestamps=On) picks the new content up.
    try:
        if not target.is_symlink():
            os.utime(target, None)
    except OSError:
        pass
    return vault.mark_applied(entry.incident_id, hashlib.sha256(proposed).hexdigest())


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _open_parent_nofollow(target: Path, root: Path) -> tuple[int, str]:
    """Abre el directorio padre con una cadena openat(O_NOFOLLOW) desde root."""
    root = Path(root).resolve(strict=False)
    target = Path(os.path.abspath(target))
    try:
        relative = target.relative_to(root)
    except ValueError as exc:
        raise VaultError(f"{target} queda fuera de {root}") from exc
    if not relative.parts:
        raise VaultError(f"destino inválido: {target}")
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in relative.parts[:-1]:
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = next_fd
    except OSError:
        os.close(fd)
        raise
    return fd, relative.parts[-1]


def _read_nofollow(target: Path) -> tuple[os.stat_result, bytes]:
    """Lee el archivo sin seguir symlinks y devuelve (stat, contenido)."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(target, flags)
    try:
        stat = os.fstat(fd)
        if not stat_module.S_ISREG(stat.st_mode):
            raise VaultError(f"no es un archivo regular: {target}")
        with os.fdopen(os.dup(fd), "rb") as handle:
            return stat, handle.read()
    finally:
        os.close(fd)


def _unlink_nofollow(target: Path, safe_root: Path | None) -> None:
    if safe_root is not None and os.name == "posix" and hasattr(os, "O_NOFOLLOW"):
        parent_fd, name = _open_parent_nofollow(target, safe_root)
        try:
            os.unlink(name, dir_fd=parent_fd)
        finally:
            os.close(parent_fd)
        return
    target.unlink()


def _atomic_write_at(
    target: Path,
    data: bytes,
    *,
    mode: int | None,
    uid: int | None,
    gid: int | None,
    safe_root: Path,
) -> None:
    parent_fd, name = _open_parent_nofollow(target, safe_root)
    tmp_name = f".{name}.{uuid.uuid4().hex}"
    fd = -1
    try:
        fd = os.open(
            tmp_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=parent_fd,
        )
        with os.fdopen(fd, "wb", closefd=False) as handle:
            handle.write(data)
            handle.flush()
            os.fsync(fd)
        if uid is not None:
            os.fchown(fd, uid, gid if gid is not None else -1)
        if mode is not None:
            os.fchmod(fd, mode)
        os.close(fd)
        fd = -1
        os.rename(tmp_name, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        tmp_name = ""
        os.fsync(parent_fd)
    except OSError as exc:
        raise OSError(f"no se pudo escribir de forma segura {target}: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp_name:
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
            except OSError:
                pass
        os.close(parent_fd)


def atomic_write(
    path: str | Path,
    data: bytes,
    *,
    mode: int | None = None,
    uid: int | None = None,
    gid: int | None = None,
    safe_root: str | Path | None = None,
) -> None:
    target = Path(path)
    if safe_root is not None and os.name == "posix" and hasattr(os, "O_NOFOLLOW"):
        _atomic_write_at(
            target, data, mode=mode, uid=uid, gid=gid, safe_root=Path(safe_root)
        )
        return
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
