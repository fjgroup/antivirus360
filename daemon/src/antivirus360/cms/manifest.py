"""Generic hash manifests for CMS trees (Joomla, Moodle, custom packages)."""

from __future__ import annotations

import hashlib
import json
import tarfile
import zipfile
from dataclasses import dataclass
from pathlib import Path

ALGORITHM = "sha256"
MAX_MEMBER_BYTES = 64 * 1024 * 1024


@dataclass
class TreeReport:
    modified: list[str]
    missing: list[str]
    extra: list[str]

    @property
    def issues(self) -> int:
        return len(self.modified) + len(self.missing) + len(self.extra)

    def to_dict(self) -> dict[str, list[str]]:
        return {"modified": self.modified, "missing": self.missing, "extra": self.extra}


def _hash_stream(stream) -> str | None:
    digest = hashlib.sha256()
    total = 0
    while True:
        chunk = stream.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_MEMBER_BYTES:
            return None
        digest.update(chunk)
    return digest.hexdigest()


def build_manifest_from_archive(archive: str | Path, strip_prefix: str | None = None) -> dict[str, str]:
    """Hash every regular file of an official package (tar.gz/zip)."""
    path = Path(archive)
    manifest: dict[str, str] = {}
    if path.suffix.lower() == ".zip":
        with zipfile.ZipFile(path) as bundle:
            for info in bundle.infolist():
                if info.is_dir():
                    continue
                relative = _normalize(info.filename, strip_prefix)
                if not relative or info.filename.endswith("/"):
                    continue
                with bundle.open(info, "r") as member:
                    hashed = _hash_stream(member)
                if hashed is not None:
                    manifest[relative] = hashed
        return manifest
    with tarfile.open(path, "r:*") as bundle:
        for member in bundle.getmembers():
            if not member.isfile():
                continue
            relative = _normalize(member.name, strip_prefix)
            if not relative:
                continue
            extracted = bundle.extractfile(member)
            if extracted is None:
                continue
            hashed = _hash_stream(extracted)
            if hashed is not None:
                manifest[relative] = hashed
    return manifest


def save_manifest(path: str | Path, manifest: dict[str, str]) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps({"algorithm": ALGORITHM, "files": manifest}, indent=2, sort_keys=True),
        encoding="utf-8",
    )


def load_manifest(path: str | Path) -> dict[str, str]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(payload, dict) and "files" in payload:
        return dict(payload["files"])
    if isinstance(payload, dict):
        return {str(key): str(value) for key, value in payload.items()}
    raise ValueError(f"manifiesto inválido: {path}")


def verify_tree(
    root: str | Path,
    manifest: dict[str, str],
    *,
    ignore_prefixes: tuple[str, ...] = (),
    extra_prefixes: tuple[str, ...] = (),
) -> TreeReport:
    base = Path(root)
    modified: list[str] = []
    missing: list[str] = []

    for relative, expected in sorted(manifest.items()):
        if not _is_safe_relative(relative) or _ignored(relative, ignore_prefixes):
            continue
        path = base / relative
        if _has_symlink(base, relative) or not path.is_file():
            missing.append(relative)
            continue
        if sha256_file(path) != expected:
            modified.append(relative)

    extra: list[str] = []
    for prefix in extra_prefixes:
        candidate = base / prefix
        if not candidate.exists():
            continue
        files = [candidate] if candidate.is_file() else [
            path for path in candidate.rglob("*") if path.is_file() and not path.is_symlink()
        ]
        for path in files:
            relative = path.relative_to(base).as_posix()
            if relative not in manifest and not _ignored(relative, ignore_prefixes):
                extra.append(relative)

    return TreeReport(sorted(modified), sorted(missing), sorted(set(extra)))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _normalize(name: str, strip_prefix: str | None) -> str:
    parts = [part for part in name.replace("\\", "/").split("/") if part not in ("", ".")]
    if ".." in parts:
        return ""
    if strip_prefix and parts and parts[0] == strip_prefix:
        parts = parts[1:]
    return "/".join(parts)


def _is_safe_relative(relative: str) -> bool:
    if not relative or relative.startswith(("/", "\\")) or "\\" in relative or "\x00" in relative:
        return False
    parts = relative.split("/")
    return all(part not in ("", ".", "..") for part in parts)


def _has_symlink(root: Path, relative: str) -> bool:
    current = root
    for part in relative.split("/"):
        current = current / part
        if current.is_symlink():
            return True
    return False


def _ignored(relative: str, prefixes: tuple[str, ...]) -> bool:
    for prefix in prefixes:
        clean = prefix.rstrip("/")
        if relative == clean or relative.startswith(clean + "/"):
            return True
    return False
