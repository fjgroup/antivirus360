"""Auditoría de post-explotación en el host ApisCP.

Cubre lo que los escáneres web clásicos no ven: persistencia por cron y claves
SSH, procesos bajo UIDs de sitios y abuso de la cola de correo. Es de solo
lectura y no ejecuta nada del contenido auditado.
"""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .models import Severity

MAX_FILE_SIZE = 1024 * 1024
MAX_MAIL_FILES = 5000
MAX_AUDIT_DIRS = 5000
MAX_AUDIT_FILES = 25000

_SITE_RE = re.compile(r"^site\d+$")
_WEBSERVER_RE = re.compile(r"^webserver=(\S+)", re.MULTILINE)
_PHP_INI_NAMES = frozenset({".user.ini", "php.ini", ".htaccess"})
_PHP_PREPEND_INI_RE = re.compile(
    r"^\s*(?:auto_prepend_file|auto_append_file)\s*=\s*([^\r\n;#]+)",
    re.IGNORECASE,
)
_PHP_PREPEND_HT_RE = re.compile(
    r"^\s*php_(?:admin_)?value\s+(?:auto_prepend_file|auto_append_file)\s+([^\r\n#]+)",
    re.IGNORECASE,
)
_PHP_URL_INCLUDE_RE = re.compile(
    r"^\s*(?:php_(?:admin_)?(?:flag|value)\s+)?allow_url_include(?:\s*=|\s+)\s*[\"']?(on|1|true|yes)\b[\"']?",
    re.IGNORECASE,
)
_CRON_SUSPICIOUS = re.compile(
    r"(?i)(?:curl|wget)[^|;\n]*\|\s*(?:ba|z|d)?sh\b"
    r"|base64\s+(?:-d|--decode)"
    r"|(?:^|\s)(?:/dev/shm|/var/tmp)/\S+"
    r"|(?:nc|ncat|netcat)\s+(?:-\w+\s+)*-e\s"
    r"|xmrig|kdevtmpfsi|kinsing"
    r"|python[0-9.]*\s+-c\s+['\"].*(?:socket|urlopen|exec\()"
)
_KEYS_SUSPICIOUS = re.compile(
    r"(?i)command=\".*(?:curl|wget|base64|/dev/tcp|nc\s|python).*\""
)
_PROCESS_RULES: tuple[tuple[str, Severity, re.Pattern[str]], ...] = (
    (
        "A360-HOST-MINER",
        Severity.CRITICAL,
        re.compile(r"(?i)xmrig|minerd|kdevtmpfsi|kinsing|stratum\+tcp"),
    ),
    (
        "A360-HOST-REVERSE-SHELL",
        Severity.CRITICAL,
        re.compile(r"(?i)/dev/tcp/|(?:nc|ncat|netcat)\s+(?:-\w+\s+)*-e\s|bash\s+-i"),
    ),
    (
        "A360-HOST-TMP-EXEC",
        Severity.HIGH,
        re.compile(r"(?:^|\s)/(?:tmp|dev/shm|var/tmp)/\S+"),
    ),
    ("A360-HOST-DELETED-EXE", Severity.HIGH, re.compile(r"\(deleted\)$")),
)


@dataclass
class HostFinding:
    section: str
    rule_id: str
    severity: Severity
    detail: str
    path: str = ""
    site: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "section": self.section,
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "detail": self.detail,
            "path": self.path,
            "site": self.site,
        }


@dataclass
class HostAuditReport:
    findings: list[HostFinding] = field(default_factory=list)
    inventory: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        counts: dict[str, int] = {}
        for finding in self.findings:
            counts[finding.rule_id] = counts.get(finding.rule_id, 0) + 1
        return {
            "findings": [finding.to_dict() for finding in self.findings],
            "inventory": self.inventory,
            "counts": counts,
            "issues": len(self.findings),
        }


def _read_text(path: Path) -> str:
    try:
        if path.stat().st_size > MAX_FILE_SIZE:
            return ""
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def audit_crontabs(cron_dirs: Iterable[Path]) -> list[HostFinding]:
    findings: list[HostFinding] = []
    for directory in cron_dirs:
        if not directory.is_dir():
            continue
        for path in sorted(directory.rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            for number, line in enumerate(_read_text(path).splitlines(), 1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if _CRON_SUSPICIOUS.search(stripped):
                    findings.append(
                        HostFinding(
                            section="cron",
                            rule_id="A360-HOST-CRON-SUSPICIOUS",
                            severity=Severity.HIGH,
                            detail=f"{path}:{number}: {stripped[:200]}",
                            path=str(path),
                        )
                    )
    return findings


def audit_authorized_keys(
    site_roots: Iterable[tuple[str, Path]],
) -> tuple[list[HostFinding], list[dict[str, Any]]]:
    findings: list[HostFinding] = []
    inventory: list[dict[str, Any]] = []
    patterns = (
        "root/.ssh/authorized_keys",
        "home/*/.ssh/authorized_keys",
        "usr/local/*/.ssh/authorized_keys",
    )
    for site, root in site_roots:
        for pattern in patterns:
            for path in root.glob(pattern):
                if not path.is_file() or path.is_symlink():
                    continue
                for number, line in enumerate(_read_text(path).splitlines(), 1):
                    stripped = line.strip()
                    if not stripped or stripped.startswith("#"):
                        continue
                    parts = stripped.split()
                    kind = next(
                        (part for part in parts if part.startswith(("ssh-", "ecdsa-", "sk-"))),
                        "",
                    )
                    options = " ".join(parts[: parts.index(kind)]) if kind in parts else ""
                    comment = parts[-1] if parts and parts[-1] != kind else ""
                    inventory.append(
                        {
                            "site": site,
                            "path": str(path),
                            "line": number,
                            "type": kind,
                            "comment": comment[:120],
                            "options": options[:200],
                        }
                    )
                    if _KEYS_SUSPICIOUS.search(options):
                        findings.append(
                            HostFinding(
                                section="authorized_keys",
                                rule_id="A360-HOST-SSH-KEY-SUSPICIOUS",
                                severity=Severity.CRITICAL,
                                detail=f"clave con opciones sospechosas en {path}:{number}",
                                path=str(path),
                                site=site,
                            )
                        )
    return findings, inventory


def audit_processes(
    proc_root: Path, site_uids: dict[int, str]
) -> list[HostFinding]:
    findings: list[HostFinding] = []
    if not proc_root.is_dir():
        return findings
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        status = _read_text(entry / "status")
        uid = None
        for line in status.splitlines():
            if line.startswith("Uid:"):
                try:
                    uid = int(line.split()[1])
                except (IndexError, ValueError):
                    uid = None
                break
        if uid is None or uid not in site_uids:
            continue
        try:
            cmdline = (entry / "cmdline").read_bytes().replace(b"\0", b" ")
            command = cmdline.decode("utf-8", "replace").strip()
        except OSError:
            command = ""
        try:
            exe = os.readlink(entry / "exe")
        except OSError:
            exe = ""
        text = f"{exe} {command}".strip()
        seen: set[str] = set()
        for rule_id, severity, pattern in _PROCESS_RULES:
            if rule_id in seen or not pattern.search(text):
                continue
            seen.add(rule_id)
            findings.append(
                HostFinding(
                    section="process",
                    rule_id=rule_id,
                    severity=severity,
                    detail=f"pid {entry.name} ({site_uids[uid]}): {text[:200]}",
                    site=site_uids[uid],
                )
            )
    return findings


def audit_mail_queue(
    queue_dir: Path,
    site_domains: dict[str, str],
    *,
    threshold: int = 50,
) -> tuple[list[HostFinding], dict[str, int]]:
    counts: dict[str, int] = {site: 0 for site in site_domains}
    if not queue_dir.is_dir():
        return [], counts
    domains = {
        site: re.compile(r"(?<![a-z0-9.-])" + re.escape(domain.lower()) + r"(?![a-z0-9.-])")
        for site, domain in site_domains.items()
        if domain
    }
    examined = 0
    for sub in ("active", "deferred", "maildrop"):
        directory = queue_dir / sub
        if not directory.is_dir():
            continue
        for path in directory.iterdir():
            if examined >= MAX_MAIL_FILES:
                break
            if not path.is_file() or path.is_symlink():
                continue
            examined += 1
            content = _read_text(path).lower()
            for site, pattern in domains.items():
                if pattern.search(content):
                    counts[site] += 1
    findings: list[HostFinding] = []
    for site, count in counts.items():
        if count > threshold:
            findings.append(
                HostFinding(
                    section="mail",
                    rule_id="A360-HOST-MAIL-FLOOD",
                    severity=Severity.HIGH,
                    detail=f"{count} mensajes en cola para {site_domains[site]} (umbral {threshold})",
                    site=site,
                )
            )
    return findings, counts


def _clean_ini_value(raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
        value = value[1:-1].strip()
    return value


def audit_php_ini_persistence(
    site_roots: Iterable[tuple[str, Path]],
) -> tuple[list[HostFinding], int]:
    """Detecta persistencia vía auto_prepend/append_file o allow_url_include en sitios."""
    findings: list[HostFinding] = []
    inspected = 0
    for site, root in site_roots:
        webroot = root / "var" / "www"
        if not webroot.is_dir() or webroot.is_symlink():
            continue
        dirs_seen = 0
        for dirpath, dirnames, filenames in os.walk(webroot, followlinks=False):
            dirs_seen += 1
            if dirs_seen > MAX_AUDIT_DIRS:
                dirnames[:] = []
                continue
            for name in filenames:
                if name not in _PHP_INI_NAMES:
                    continue
                path = Path(dirpath) / name
                if path.is_symlink() or not path.is_file():
                    continue
                inspected += 1
                is_htaccess = name == ".htaccess"
                text = _read_text(path)
                for number, line in enumerate(text.splitlines(), 1):
                    stripped = line.strip()
                    if not stripped or stripped.startswith(("#", ";")):
                        continue
                    match = (
                        _PHP_PREPEND_HT_RE.match(stripped)
                        if is_htaccess
                        else _PHP_PREPEND_INI_RE.match(stripped)
                    )
                    if match:
                        target = _clean_ini_value(match.group(1))
                        if target and target.lower() not in {"none", "off", "false", "0"}:
                            findings.append(
                                HostFinding(
                                    section="php_ini",
                                    rule_id="A360-HOST-PHP-PREPEND",
                                    severity=Severity.CRITICAL,
                                    detail=f"{path}:{number}: {stripped[:180]}",
                                    path=str(path),
                                    site=site,
                                )
                            )
                            continue
                    if _PHP_URL_INCLUDE_RE.match(stripped):
                        findings.append(
                            HostFinding(
                                section="php_ini",
                                rule_id="A360-HOST-PHP-URL-INCLUDE",
                                severity=Severity.HIGH,
                                detail=f"{path}:{number}: {stripped[:180]}",
                                path=str(path),
                                site=site,
                            )
                        )
    return findings, inspected


def audit_suid_files(site_roots: Iterable[tuple[str, Path]]) -> list[HostFinding]:
    """Detecta binarios regulares con bit SUID/SGID dentro de cuentas de sitios."""
    findings: list[HostFinding] = []
    subdirs = ("var/www", "home", "tmp", "var/tmp", "dev/shm")
    for site, root in site_roots:
        files_seen = 0
        stack: list[Path] = []
        for sub in subdirs:
            candidate = root / sub
            if candidate.is_dir() and not candidate.is_symlink():
                stack.append(candidate)
        while stack and files_seen < MAX_AUDIT_FILES:
            current = stack.pop()
            try:
                with os.scandir(current) as entries:
                    for entry in entries:
                        if files_seen >= MAX_AUDIT_FILES:
                            break
                        try:
                            if entry.is_symlink():
                                continue
                            if entry.is_dir(follow_symlinks=False):
                                stack.append(Path(entry.path))
                                continue
                            if not entry.is_file(follow_symlinks=False):
                                continue
                            files_seen += 1
                            st = entry.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if stat.S_ISREG(st.st_mode) and (
                            st.st_mode & (stat.S_ISUID | stat.S_ISGID)
                        ):
                            mode_oct = oct(stat.S_IMODE(st.st_mode))
                            findings.append(
                                HostFinding(
                                    section="suid",
                                    rule_id="A360-HOST-SUID-FILE",
                                    severity=Severity.CRITICAL,
                                    detail=f"archivo con bit especial ({mode_oct}) en {site}: {entry.path}",
                                    path=entry.path,
                                    site=site,
                                )
                            )
            except OSError:
                continue
    return findings


def _site_domain(site_dir: Path) -> str:
    text = _read_text(site_dir / "info" / "current" / "apache")
    match = _WEBSERVER_RE.search(text)
    if not match:
        return ""
    host = match.group(1).strip().lower()
    return re.sub(r"^(?:www|mail|webmail)\.", "", host)


def _site_roots(virtual_root: Path) -> list[tuple[str, Path]]:
    roots: list[tuple[str, Path]] = []
    for site_dir in sorted(virtual_root.glob("site*")):
        if not _SITE_RE.match(site_dir.name) or site_dir.is_symlink() or not site_dir.is_dir():
            continue
        for layer in ("fst", "shadow"):
            candidate = site_dir / layer
            if candidate.is_dir() and not candidate.is_symlink():
                roots.append((site_dir.name, candidate))
                break
    return roots


def _site_uids(virtual_root: Path) -> dict[int, str]:
    uids: dict[int, str] = {}
    for site_dir in sorted(virtual_root.glob("site*")):
        if not _SITE_RE.match(site_dir.name) or site_dir.is_symlink() or not site_dir.is_dir():
            continue
        for layer in ("fst", "shadow"):
            candidate = site_dir / layer
            if candidate.is_symlink():
                continue
            try:
                uid = candidate.stat().st_uid
            except OSError:
                continue
            uids[uid] = site_dir.name
            break
    return uids


def audit_ld_preload(preload_file: Path = Path("/etc/ld.so.preload")) -> list[HostFinding]:
    """Detecta entradas en /etc/ld.so.preload (persistencia de rootkits userland)."""
    if not preload_file.exists() or preload_file.is_symlink() or not preload_file.is_file():
        return []
    findings: list[HostFinding] = []
    for number, line in enumerate(_read_text(preload_file).splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        findings.append(
            HostFinding(
                section="rootkit",
                rule_id="A360-HOST-LD-PRELOAD",
                severity=Severity.CRITICAL,
                detail=f"{preload_file}:{number}: {stripped[:180]}",
                path=str(preload_file),
            )
        )
    return findings


def audit_uid_zero_accounts(passwd_file: Path = Path("/etc/passwd")) -> list[HostFinding]:
    """Detecta cuentas adicionales con UID 0 distintas de root."""
    if not passwd_file.is_file() or passwd_file.is_symlink():
        return []
    findings: list[HostFinding] = []
    for line in _read_text(passwd_file).splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(":")
        if len(parts) < 3:
            continue
        name, _, uid_raw = parts[0], parts[1], parts[2]
        if uid_raw == "0" and name != "root":
            findings.append(
                HostFinding(
                    section="accounts",
                    rule_id="A360-HOST-UID-ZERO",
                    severity=Severity.CRITICAL,
                    detail=f"cuenta inesperada con UID 0: {name}",
                    path=str(passwd_file),
                )
            )
    return findings


def run_host_audit(
    virtual_root: str | Path = "/home/virtual",
    *,
    proc_root: str | Path = "/proc",
    queue_dir: str | Path = "/var/spool/postfix",
    cron_dirs: Iterable[str | Path] | None = None,
    mail_threshold: int = 50,
    preload_file: str | Path = "/etc/ld.so.preload",
    passwd_file: str | Path = "/etc/passwd",
) -> HostAuditReport:
    """Ejecuta las auditorías de post-explotación de solo lectura y agrega el resultado."""
    base = Path(virtual_root)
    report = HostAuditReport()
    roots = _site_roots(base)

    cron_paths = [Path(path) for path in (cron_dirs or ())] if cron_dirs is not None else []
    if not cron_paths:
        cron_paths = [Path("/var/spool/cron"), Path("/etc/cron.d")]
        cron_paths.extend(root / "var" / "spool" / "cron" for _, root in roots)
    report.findings.extend(audit_crontabs(cron_paths))

    key_findings, keys = audit_authorized_keys(roots)
    report.findings.extend(key_findings)
    report.inventory["authorized_keys"] = keys

    report.findings.extend(audit_processes(Path(proc_root), _site_uids(base)))

    php_ini_findings, ini_count = audit_php_ini_persistence(roots)
    report.findings.extend(php_ini_findings)
    report.inventory["php_ini_files"] = ini_count

    suid_findings = audit_suid_files(roots)
    report.findings.extend(suid_findings)
    report.inventory["suid_files"] = len(suid_findings)

    report.findings.extend(audit_ld_preload(Path(preload_file)))
    report.findings.extend(audit_uid_zero_accounts(Path(passwd_file)))

    domains = {site: _site_domain(base / site) for site, _root in roots}
    mail_findings, mail_counts = audit_mail_queue(
        Path(queue_dir), domains, threshold=mail_threshold
    )
    report.findings.extend(mail_findings)
    report.inventory["mail_queue"] = mail_counts
    report.inventory["sites"] = [site for site, _root in roots]
    return report
