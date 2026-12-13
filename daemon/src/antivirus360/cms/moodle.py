from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .manifest import TreeReport, verify_tree

_RELEASE = re.compile(r"\$release\s*=\s*'([^']+)'")
_VERSION = re.compile(r"\$version\s*=\s*([0-9.]+)")
_BRANCH = re.compile(r"\$branch\s*=\s*'([^']+)'")

IGNORE_PREFIXES = (
    "config.php",
    "moodledata",
    "cache",
    "localcache",
    "temp",
    "trashdir",
    "phpunit.xml",
    "phpunit.xml.dist",
    "behat.yml",
    "behat.yml.dist",
)
EXTRA_PREFIXES = ("lib", "admin", "backup", "calendar", "course", "enrol", "grade", "login", "user")


@dataclass(frozen=True)
class MoodleInstallation:
    root: Path
    release: str
    version: str
    branch: str


def detect_moodle(root: str | Path) -> MoodleInstallation | None:
    base = Path(root)
    version_file = base / "version.php"
    if not version_file.is_file() or not (base / "lib" / "moodlelib.php").is_file():
        return None
    text = version_file.read_text(encoding="utf-8", errors="replace")
    if "$maturity" not in text and "$release" not in text:
        return None
    release = _RELEASE.search(text)
    version = _VERSION.search(text)
    branch = _BRANCH.search(text)
    return MoodleInstallation(
        root=base,
        release=release.group(1) if release else "desconocida",
        version=version.group(1) if version else "desconocida",
        branch=branch.group(1) if branch else "",
    )


def verify_moodle(root: str | Path, manifest: dict[str, str]) -> TreeReport:
    return verify_tree(
        root,
        manifest,
        ignore_prefixes=IGNORE_PREFIXES,
        extra_prefixes=EXTRA_PREFIXES,
    )
