from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import Severity


DEFAULT_EXCLUDED_DIRS = (
    ".git",
    ".svn",
    ".hg",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".idea",
    ".vscode",
)


@dataclass
class ScannerConfig:
    max_file_size: int = 10 * 1024 * 1024
    include_hidden: bool = False
    follow_symlinks: bool = False
    enable_yara: bool = True
    enable_php_ast: bool = True
    php_binary: str = "php"
    php_worker: Path | None = None
    php_timeout: float = 30.0
    php_workers: int = 1
    php_max_requests: int = 500
    rules_dir: Path | None = None
    extra_rules_dirs: tuple[Path, ...] = field(default_factory=tuple)
    min_severity: Severity = Severity.INFO
    excluded_dirs: tuple[str, ...] = DEFAULT_EXCLUDED_DIRS
    exclude_globs: tuple[str, ...] = field(default_factory=tuple)
    virtual_root: Path = Path("/home/virtual")
    # Hashes marcados como maliciosos desde el panel (botón Aprender) y sus
    # tamaños, para comprobarlos incluso en archivos que el filtro saltaría.
    hash_blacklist: frozenset[str] = frozenset()
    hash_blacklist_sizes: frozenset[int] = frozenset()

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScannerConfig":
        known = {field_name for field_name in cls.__dataclass_fields__}
        clean: dict[str, Any] = {}
        for key, value in data.items():
            if key not in known:
                continue
            if key in {"php_worker", "rules_dir", "virtual_root"} and value:
                value = Path(value)
            elif key == "extra_rules_dirs" and value:
                value = tuple(Path(item) for item in value)
            elif key == "min_severity":
                value = Severity.parse(value)
            elif key in {"excluded_dirs", "exclude_globs"}:
                value = tuple(value)
            elif key in {"hash_blacklist", "hash_blacklist_sizes"}:
                value = frozenset(value)
            clean[key] = value
        return cls(**clean)
