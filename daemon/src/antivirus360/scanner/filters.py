from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

PHP_EXTENSIONS = {
    ".php",
    ".phtml",
    ".phar",
    ".pht",
    ".phpt",
    ".phps",
    ".php2",
    ".php3",
    ".php4",
    ".php5",
    ".php6",
    ".php7",
    ".php8",
    ".inc",
    ".module",
    ".theme",
    ".install",
    ".tpl",
    ".suspected",
}

TEXT_EXTENSIONS = {".js", ".html", ".htm", ".shtml", ".xhtml", ".xml", ".css"}
SPECIAL_NAMES = {".htaccess", ".user.ini"}
# Documentación/configuración: un snippet `<?php` en un README no es un webshell.
DOC_EXTENSIONS = {
    ".md", ".txt", ".rst", ".json", ".lock", ".yml", ".yaml", ".ini", ".conf", ".log", ".xml",
}
# Archivos comprimidos: los gestiona ClamAV, no se interpretan como texto.
ARCHIVE_EXTENSIONS = {".zip", ".gz", ".tar", ".rar", ".7z", ".bz2", ".xz"}
# Contenedores donde PHP es un webshell camuflado, no un backup/script legítimo.
MEDIA_EXTENSIONS = {
    ".jpg", ".jpeg", ".png", ".gif", ".ico", ".bmp", ".webp", ".svg",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".zip", ".gz", ".tar", ".rar", ".7z",
    ".mp3", ".mp4", ".avi", ".mov",
}

WEB_EXTENSIONS = PHP_EXTENSIONS | TEXT_EXTENSIONS


@dataclass(frozen=True)
class FilterDecision:
    scan: bool
    kind: str
    reason: str = ""


class FileFilter:
    """Cheap pre-filter: size, extension, magic bytes and binary detection."""

    def __init__(self, max_file_size: int = 10 * 1024 * 1024) -> None:
        self.max_file_size = max_file_size

    def decide(self, path: Path) -> FilterDecision:
        if path.is_symlink():
            return FilterDecision(False, "other", "symlink")
        try:
            stat = path.stat()
        except OSError as exc:
            return FilterDecision(False, "other", f"unreadable: {exc}")
        if not path.is_file():
            return FilterDecision(False, "other", "not a regular file")
        if stat.st_size == 0:
            return FilterDecision(False, "other", "empty file")
        if stat.st_size > self.max_file_size:
            return FilterDecision(False, "other", f"too large ({stat.st_size} bytes)")

        suffix = path.suffix.lower()
        name = path.name.lower()
        if name in SPECIAL_NAMES:
            return FilterDecision(True, "htaccess" if name == ".htaccess" else "userini")

        tail = b""
        try:
            with path.open("rb") as handle:
                head = handle.read(4096)
                if suffix in MEDIA_EXTENSIONS and stat.st_size > 4096:
                    handle.seek(max(0, stat.st_size - 4096))
                    tail = handle.read(4096)
        except OSError as exc:
            return FilterDecision(False, "other", f"unreadable: {exc}")

        if suffix in PHP_EXTENSIONS:
            return FilterDecision(True, "php")
        if suffix == ".js":
            return FilterDecision(True, "js")
        if suffix in {".html", ".htm", ".shtml", ".xhtml"}:
            return FilterDecision(True, "html")
        if suffix == ".xml":
            return FilterDecision(True, "xml")

        if suffix in ARCHIVE_EXTENSIONS:
            return FilterDecision(False, "other", "archive (delegado a ClamAV)")

        if suffix in DOC_EXTENSIONS:
            stripped = head.lstrip().lower()
            if stripped.startswith(b"<?php") or (
                stripped.startswith(b"#!") and b"php" in stripped[:40]
            ):
                return FilterDecision(True, "php", "PHP entry point in a doc/config file")
            return FilterDecision(False, "other", "documentation/config file")

        sample = head + (b"\n" + tail if tail else b"")
        if b"<?php" in sample.lower() or b"<?=" in sample:
            if suffix in MEDIA_EXTENSIONS or _is_binary(head):
                return FilterDecision(True, "php_disguised", "PHP code in a binary/media file")
            # Backups (.php.old), scripts sin extensión (artisan) o texto: se
            # escanean como PHP normal, sin disparar la alarma de camuflaje.
            return FilterDecision(True, "php", "PHP code in a text/backup/extensionless file")

        if suffix in TEXT_EXTENSIONS:
            if _is_binary(head):
                return FilterDecision(False, "other", "binary content")
            return FilterDecision(True, "text")

        if _is_binary(head):
            return FilterDecision(False, "other", "binary content")
        return FilterDecision(False, "other", "unsupported extension")


def _is_binary(head: bytes) -> bool:
    return b"\x00" in head
