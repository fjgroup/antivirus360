"""Telemetría de ModSecurity (reglas A360) y Snuffleupagus hacia el panel.

Es de solo lectura sobre los logs; el baneo automático es opt-in y solo actúa
sobre IPs públicas cuando Fail2ban está disponible.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterable

from .core.state import StateStore
from .models import Severity

MODSEC_JAIL = "antivirus360-modsec"
DEFAULT_LOGS = (Path("/var/log/httpd/error_log"),)
MAX_LOG_BYTES = 2 * 1024 * 1024

_MODSEC_CLIENT = re.compile(r"\[(?:client|remote) (?P<addr>[0-9a-fA-F:.]+)\]")
_MODSEC_RULE = re.compile(r'\[id "(?P<rule>9000\d\d)"\]')
_MODSEC_URI = re.compile(r'\[uri "(?P<uri>[^"]+)"\]')
_MODSEC_HOST = re.compile(r'\[hostname "(?P<host>[^"]+)"\]')
_MODSEC_VALUE = re.compile(r'\(Value: "(?P<value>[^"]*)"\)')
_APACHE_TS = re.compile(r"^\[(?P<ts>[A-Z][a-z]{2} [A-Z][a-z]{2} +\d+ [\d:.]+ \d{4})\]")
_SNUFFLE_RULE = re.compile(r"\b(sp\.[a-z0-9_.]+)", re.IGNORECASE)
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SITE_RE = re.compile(r"^site\d+$")
_JAIL_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_SNUFFLE_SITE = re.compile(r"/home/virtual/(site\d+)/")
_WEBSERVER_RE = re.compile(r"^webserver=(\S+)", re.MULTILINE)


@dataclass
class WafEvent:
    source: str
    rule_id: str
    ip: str
    uri: str
    site: str
    severity: Severity
    detail: str
    created_at: float
    raw: str

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(self.raw.strip().encode("utf-8", "replace")).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "rule_id": self.rule_id,
            "ip": self.ip,
            "uri": self.uri,
            "site": self.site,
            "severity": self.severity.value,
            "detail": self.detail,
            "created_at": self.created_at,
        }


def _timestamp(line: str) -> float:
    match = _APACHE_TS.search(line)
    if not match:
        return time.time()
    raw = " ".join(match.group("ts").split())
    for fmt in ("%a %b %d %H:%M:%S.%f %Y", "%a %b %d %H:%M:%S %Y"):
        try:
            return datetime.strptime(raw, fmt).timestamp()
        except ValueError:
            continue
    return time.time()


def _clean_ip(value: str) -> str:
    """''.join: el log trae 'IP:puerto'; se valida y se descarta el puerto."""
    value = value.strip("[]")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    head, sep, port = value.rpartition(":")
    if sep and port.isdigit():
        try:
            return str(ipaddress.ip_address(head))
        except ValueError:
            pass
    return value


def _site_for_host(host: str, domains: dict[str, str]) -> str:
    clean = re.sub(r"^(?:www|mail|webmail)\.", "", host.strip().lower())
    for site, domain in domains.items():
        if domain and (clean == domain or clean.endswith("." + domain)):
            return site
    return ""


def parse_modsecurity(line: str, domains: dict[str, str] | None = None) -> WafEvent | None:
    client = _MODSEC_CLIENT.search(line)
    rule = _MODSEC_RULE.search(line)
    if not client or not rule:
        return None
    uri = ""
    match = _MODSEC_URI.search(line)
    if match:
        uri = match.group("uri")
    else:
        match = _MODSEC_VALUE.search(line)
        if match:
            uri = match.group("value")
    host_match = _MODSEC_HOST.search(line)
    host = host_match.group("host") if host_match else ""
    rule_id = rule.group("rule")
    if rule_id in {"900001", "900009", "900012", "900013"}:
        severity = Severity.HIGH
    elif rule_id in {"900007", "900011"}:
        severity = Severity.MEDIUM
    else:
        severity = Severity.MEDIUM
    return WafEvent(
        source="modsecurity",
        rule_id=rule_id,
        ip=_clean_ip(client.group("addr")),
        uri=uri,
        site=_site_for_host(host, domains or {}),
        severity=severity,
        detail=line.strip()[:300],
        created_at=_timestamp(line),
        raw=line,
    )


def parse_snuffleupagus(line: str, domains: dict[str, str] | None = None) -> WafEvent | None:
    if "snuffle" not in line.lower():
        return None
    rule = _SNUFFLE_RULE.search(line)
    if not rule:
        return None
    client = _MODSEC_CLIENT.search(line)
    ip = ""
    if client:
        candidate = _clean_ip(client.group("addr"))
        try:
            ip = str(ipaddress.ip_address(candidate))
        except ValueError:
            ip = ""
    else:
        for found in _IPV4.findall(line):
            try:
                ip = str(ipaddress.ip_address(found))
                break
            except ValueError:
                continue
    site = ""
    site_match = _SNUFFLE_SITE.search(line)
    if site_match:
        site = site_match.group(1)
    elif domains:
        host_match = _MODSEC_HOST.search(line)
        if host_match:
            site = _site_for_host(host_match.group("host"), domains)
    rule_id = rule.group(1)
    severity = (
        Severity.HIGH
        if re.search(r"(?i)rce|eval|upload|disabled|readonly", rule_id)
        else Severity.MEDIUM
    )
    return WafEvent(
        source="snuffleupagus",
        rule_id=rule_id,
        ip=ip,
        uri="",
        site=site,
        severity=severity,
        detail=line.strip()[:300],
        created_at=_timestamp(line),
        raw=line,
    )


def collect_events(
    logs: Iterable[str | Path],
    domains: dict[str, str] | None = None,
    *,
    max_bytes: int = MAX_LOG_BYTES,
) -> list[WafEvent]:
    events: list[WafEvent] = []
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    for log in logs:
        path = Path(log)
        try:
            if path.is_symlink():
                continue
            fd = os.open(path, flags)
            with os.fdopen(fd, "rb") as handle:
                handle.seek(0, 2)
                size = handle.tell()
                handle.seek(max(0, size - max_bytes))
                data = handle.read(max_bytes)
        except OSError:
            continue
        for line in data.decode("utf-8", "replace").splitlines():
            event = parse_modsecurity(line, domains) or parse_snuffleupagus(line, domains)
            if event is not None:
                events.append(event)
    return events


def ban_ip(
    ip: str,
    *,
    jail: str = MODSEC_JAIL,
    runner: Callable[..., Any] | None = None,
) -> bool:
    """Banea una IP pública en Fail2ban; nunca loopback ni rangos privados."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if not address.is_global:
        return False
    if not _JAIL_RE.fullmatch(jail):
        return False
    command = ["fail2ban-client", "set", jail, "banip", str(address)]
    run = runner or subprocess.run
    try:
        result = run(command, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return False
    return getattr(result, "returncode", 1) == 0


def ingest_events(
    store: StateStore,
    events: Iterable[WafEvent],
    *,
    auto_ban: bool = False,
    jail: str = MODSEC_JAIL,
    runner: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    inserted = 0
    banned: list[str] = []
    seen: set[str] = set()
    for event in events:
        fingerprint = event.fingerprint
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        row = store.add_waf_event(
            fingerprint=fingerprint,
            source=event.source,
            rule_id=event.rule_id,
            ip=event.ip,
            site=event.site,
            uri=event.uri,
            severity=event.severity.value,
            detail=event.detail,
            created_at=event.created_at,
        )
        if row is None:
            continue
        inserted += 1
        if auto_ban and event.severity.rank >= Severity.HIGH.rank:
            if ban_ip(event.ip, jail=jail, runner=runner):
                banned.append(event.ip)
    return {"new": inserted, "banned": banned}


def site_domains(virtual_root: str | Path = "/home/virtual") -> dict[str, str]:
    """Mapa siteN -> dominio principal, leído de info/current/apache."""
    out: dict[str, str] = {}
    base = Path(virtual_root)
    for site_dir in sorted(base.glob("site*")):
        if not _SITE_RE.match(site_dir.name) or site_dir.is_symlink() or not site_dir.is_dir():
            continue
        apache_file = site_dir / "info" / "current" / "apache"
        if apache_file.is_symlink() or not apache_file.is_file():
            continue
        try:
            text = apache_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        match = _WEBSERVER_RE.search(text)
        if not match:
            continue
        out[site_dir.name] = re.sub(
            r"^(?:www|mail|webmail)\.", "", match.group(1).strip().lower()
        )
    return out
