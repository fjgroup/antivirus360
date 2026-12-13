from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class LaravelReport:
    root: Path
    missing: list[str] = field(default_factory=list)
    extra: list[str] = field(default_factory=list)
    version_mismatch: list[dict[str, str]] = field(default_factory=list)
    error: str | None = None

    @property
    def issues(self) -> int:
        return len(self.missing) + len(self.extra) + len(self.version_mismatch)

    def to_dict(self) -> dict[str, object]:
        return {
            "root": str(self.root),
            "missing": self.missing,
            "extra": self.extra,
            "version_mismatch": self.version_mismatch,
            "error": self.error,
        }


@dataclass(frozen=True)
class LaravelInstallation:
    root: Path
    framework_version: str | None


def detect_laravel(root: str | Path) -> LaravelInstallation | None:
    base = Path(root)
    composer_json = base / "composer.json"
    if not (base / "artisan").is_file() or not composer_json.is_file():
        return None
    try:
        payload = json.loads(composer_json.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    requires: dict[str, str] = {}
    requires.update(payload.get("require") or {})
    requires.update(payload.get("require-dev") or {})
    if "laravel/framework" not in requires:
        return None
    return LaravelInstallation(base, requires.get("laravel/framework"))


def verify_laravel(root: str | Path) -> LaravelReport:
    base = Path(root)
    report = LaravelReport(root=base)
    lock_file = base / "composer.lock"
    installed_file = base / "vendor" / "composer" / "installed.json"
    if not lock_file.is_file():
        report.error = "no existe composer.lock"
        return report
    if not installed_file.is_file():
        report.error = "no existe vendor/composer/installed.json: ejecuta composer install"
        return report

    locked = _locked_packages(json.loads(lock_file.read_text(encoding="utf-8")))
    installed = _installed_packages(json.loads(installed_file.read_text(encoding="utf-8")))

    report.missing = sorted(set(locked) - set(installed))
    report.extra = sorted(set(installed) - set(locked))
    report.version_mismatch = [
        {"package": name, "locked": locked[name], "installed": installed[name]}
        for name in sorted(set(locked) & set(installed))
        if locked[name] != installed[name]
    ]
    return report


def _locked_packages(payload: dict) -> dict[str, str]:
    packages: dict[str, str] = {}
    for section in ("packages", "packages-dev"):
        for package in payload.get(section) or []:
            packages[str(package.get("name"))] = str(package.get("version"))
    return packages


def _installed_packages(payload: object) -> dict[str, str]:
    if isinstance(payload, dict):
        packages = payload.get("packages") or []
    else:
        packages = payload or []
    return {
        str(package.get("name")): str(package.get("version"))
        for package in packages
        if isinstance(package, dict) and package.get("name")
    }
