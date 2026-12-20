"""Discover database credentials from CMS configuration files."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

_WP_DEFINE = re.compile(
    r"define\(\s*['\"](DB_NAME|DB_USER|DB_PASSWORD|DB_HOST)['\"]\s*,\s*['\"](.*?)['\"]\s*\)"
)
_WP_PREFIX = re.compile(r"\$table_prefix\s*=\s*['\"]([^'\"]+)['\"]")
_JOOMLA = re.compile(r"public\s+\$(host|user|password|db|dbprefix|dbtype)\s*=\s*'([^']*)'")
_MOODLE = re.compile(r"\$CFG->(dbtype|dbhost|dbuser|dbpass|dbname|prefix)\s*=\s*'([^']*)'")
_ENV = re.compile(r"^DB_(HOST|PORT|DATABASE|USERNAME|PASSWORD)\s*=\s*(.+?)\s*$", re.MULTILINE)


@dataclass
class DbCredential:
    cms: str
    source: Path
    database: str
    user: str
    password: str = field(repr=False)
    host: str = "localhost"
    port: int = 3306
    prefix: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "cms": self.cms,
            "source": str(self.source),
            "database": self.database,
            "user": self.user,
            "host": self.host,
            "port": self.port,
            "prefix": self.prefix,
        }


def discover_databases(root: str | Path) -> list[DbCredential]:
    base = Path(root)
    found: list[DbCredential] = []
    for finder in (_wordpress, _joomla, _moodle, _laravel):
        found.extend(finder(base))
    unique: dict[tuple[str, str, str, str], DbCredential] = {}
    for credential in found:
        key = (credential.cms, credential.database, credential.user, str(credential.source))
        unique.setdefault(key, credential)
    return list(unique.values())


def _wordpress(root: Path) -> list[DbCredential]:
    candidates = [root / "wp-config.php"] + list(root.glob("*/wp-config.php"))
    out: list[DbCredential] = []
    for path in candidates:
        if not _safe_config_file(path, root):
            continue
        text = _read(path)
        values = {key: value for key, value in _WP_DEFINE.findall(text)}
        if not values.get("DB_NAME"):
            continue
        host, port = _split_host(values.get("DB_HOST", "localhost"))
        prefix = _WP_PREFIX.search(text)
        out.append(
            DbCredential(
                cms="wordpress",
                source=path,
                database=values.get("DB_NAME", ""),
                user=values.get("DB_USER", ""),
                password=values.get("DB_PASSWORD", ""),
                host=host,
                port=port,
                prefix=prefix.group(1) if prefix else "wp_",
            )
        )
    return out


def _joomla(root: Path) -> list[DbCredential]:
    candidates = [root / "configuration.php"] + list(root.glob("*/configuration.php"))
    out: list[DbCredential] = []
    for path in candidates:
        if not _safe_config_file(path, root):
            continue
        text = _read(path)
        values = {key: value for key, value in _JOOMLA.findall(text)}
        if not values.get("db"):
            continue
        host, port = _split_host(values.get("host", "localhost"))
        out.append(
            DbCredential(
                cms="joomla",
                source=path,
                database=values.get("db", ""),
                user=values.get("user", ""),
                password=values.get("password", ""),
                host=host,
                port=port,
                prefix=values.get("dbprefix", ""),
            )
        )
    return out


def _moodle(root: Path) -> list[DbCredential]:
    candidates = [root / "config.php"] + list(root.glob("*/config.php"))
    out: list[DbCredential] = []
    for path in candidates:
        if not _safe_config_file(path, root):
            continue
        text = _read(path)
        values = {key: value for key, value in _MOODLE.findall(text)}
        if not values.get("dbname"):
            continue
        host, port = _split_host(values.get("dbhost", "localhost"))
        out.append(
            DbCredential(
                cms="moodle",
                source=path,
                database=values.get("dbname", ""),
                user=values.get("dbuser", ""),
                password=values.get("dbpass", ""),
                host=host,
                port=port,
                prefix=values.get("prefix", "mdl_"),
            )
        )
    return out


def _laravel(root: Path) -> list[DbCredential]:
    candidates = [root / ".env"] + list(root.glob("*/.env"))
    out: list[DbCredential] = []
    for path in candidates:
        if not _safe_config_file(path, root):
            continue
        values = {key: value.strip().strip('"').strip("'") for key, value in _ENV.findall(_read(path))}
        if not values.get("DATABASE"):
            continue
        host, port = _split_host(values.get("HOST", "127.0.0.1"))
        if values.get("PORT"):
            try:
                parsed_port = int(values["PORT"])
                if 1 <= parsed_port <= 65535:
                    port = parsed_port
            except ValueError:
                pass
        out.append(
            DbCredential(
                cms="laravel",
                source=path,
                database=values.get("DATABASE", ""),
                user=values.get("USERNAME", ""),
                password=values.get("PASSWORD", ""),
                host=host,
                port=port,
            )
        )
    return out


def _safe_config_file(path: Path, root: Path) -> bool:
    try:
        if path.is_symlink() or path.parent.is_symlink() or not path.is_file():
            return False
        base = root.resolve(strict=False)
        resolved = path.resolve(strict=False)
        return resolved.is_relative_to(base)
    except OSError:
        return False


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def _split_host(value: str) -> tuple[str, int]:
    if ":" in value and not value.startswith("/"):
        host, _, port = value.partition(":")
        try:
            return host, int(port)
        except ValueError:
            return host, 3306
    return value, 3306
