from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .manifest import TreeReport, verify_tree

_XML_VERSION = re.compile(r"<version>\s*([^<]+?)\s*</version>")
_RELEASE = re.compile(r"const\s+RELEASE\s*=\s*'([^']+)'")
_DEV_LEVEL = re.compile(r"const\s+DEV_LEVEL\s*=\s*'([^']+)'")

IGNORE_PREFIXES = (
    "administrator/cache",
    "administrator/logs",
    "cache",
    "logs",
    "tmp",
    "configuration.php",
    "cli/index.html",
)
EXTRA_PREFIXES = ("libraries", "includes", "administrator/includes")


@dataclass(frozen=True)
class JoomlaInstallation:
    root: Path
    version: str


def detect_joomla(root: str | Path) -> JoomlaInstallation | None:
    base = Path(root)
    if not (base / "administrator" / "index.php").is_file():
        return None
    version = _version_from_xml(base) or _version_from_php(base)
    if version is None:
        return None
    return JoomlaInstallation(base, version)


def verify_joomla(root: str | Path, manifest: dict[str, str]) -> TreeReport:
    return verify_tree(
        root,
        manifest,
        ignore_prefixes=IGNORE_PREFIXES,
        extra_prefixes=EXTRA_PREFIXES,
    )


def _version_from_xml(root: Path) -> str | None:
    path = root / "administrator" / "manifests" / "files" / "joomla.xml"
    if not path.is_file():
        return None
    match = _XML_VERSION.search(path.read_text(encoding="utf-8", errors="replace"))
    return match.group(1) if match else None


def _version_from_php(root: Path) -> str | None:
    path = root / "libraries" / "src" / "Version.php"
    if not path.is_file():
        return None
    text = path.read_text(encoding="utf-8", errors="replace")
    release = _RELEASE.search(text)
    level = _DEV_LEVEL.search(text)
    if not release:
        return None
    return f"{release.group(1)}.{level.group(1) if level else '0'}"
