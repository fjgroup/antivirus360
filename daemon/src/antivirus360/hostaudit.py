"""Auditoría de post-explotación en el host ApisCP.

Cubre lo que los escáneres web clásicos no ven: persistencia por cron y claves
SSH, procesos bajo UIDs de sitios y abuso de la cola de correo. Es de solo
lectura y no ejecuta nada del contenido auditado.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .models import Severity

MAX_FILE_SIZE = 1024 * 1024
MAX_MAIL_FILES = 5000

_SITE_RE = re.compile(r"^site\d+$")
_WEBSERVER_RE = re.compile(r"^webserver=(\S+)", re.MULTILINE)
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
    domains = {site: domain.lower() for site, domain in site_domains.items() if domain}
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
            for site, domain in domains.items():
                if domain in content:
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
        if not _SITE_RE.match(site_dir.name):
            continue
        for layer in ("fst", "shadow"):
            candidate = site_dir / layer
            if candidate.is_dir():
                roots.append((site_dir.name, candidate))
                break
    return roots


def _site_uids(virtual_root: Path) -> dict[int, str]:
    uids: dict[int, str] = {}
    for site_dir in sorted(virtual_root.glob("site*")):
        if not _SITE_RE.match(site_dir.name):
            continue
        for layer in ("fst", "shadow"):
            try:
                uid = (site_dir / layer).stat().st_uid
            except OSError:
                continue
            uids[uid] = site_dir.name
            break
    return uids


def run_host_audit(
    virtual_root: str | Path = "/home/virtual",
    *,
    proc_root: str | Path = "/proc",
    queue_dir: str | Path = "/var/spool/postfix",
    cron_dirs: Iterable[str | Path] | None = None,
    mail_threshold: int = 50,
) -> HostAuditReport:
    """Ejecuta las cuatro auditorías de solo lectura y agrega el resultado."""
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

    domains = {site: _site_domain(base / site) for site, _root in roots}
    mail_findings, mail_counts = audit_mail_queue(
        Path(queue_dir), domains, threshold=mail_threshold
    )
    report.findings.extend(mail_findings)
    report.inventory["mail_queue"] = mail_counts
    report.inventory["sites"] = [site for site, _root in roots]
    return report
