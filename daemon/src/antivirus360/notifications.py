"""Avisos por correo al administrador cuando aparecen detecciones nuevas."""

from __future__ import annotations

import json
import os
import re
import smtplib
import socket
import subprocess
import tempfile
import time
from dataclasses import asdict, dataclass
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Iterable

DEFAULT_NOTIFY_FILE = Path("/etc/antivirus360/notify.json")
EMAIL_RE = re.compile(r"\A[^@\s,;<>]+@[^@\s,;<>]+\.[^@\s,;<>]+\Z")
SENDMAIL_PATHS = ("/usr/sbin/sendmail", "/usr/lib/sendmail")


@dataclass
class NotifyConfig:
    admin_email: str = ""
    enabled: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def is_valid_email(value: str) -> bool:
    if any(ch in value for ch in ("\r", "\n", "\x00")):
        return False
    candidate = value.strip()
    if not candidate or len(candidate) > 254:
        return False
    return bool(EMAIL_RE.fullmatch(candidate))


def load_notify_config(path: str | Path = DEFAULT_NOTIFY_FILE) -> NotifyConfig:
    target = Path(path)
    try:
        if target.is_symlink():
            return NotifyConfig()
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return NotifyConfig()
    if not isinstance(data, dict):
        return NotifyConfig()
    email = str(data.get("admin_email", "")).strip()
    if not is_valid_email(email):
        email = ""
    return NotifyConfig(admin_email=email, enabled=bool(data.get("enabled", True)))


def save_notify_config(config: NotifyConfig, path: str | Path = DEFAULT_NOTIFY_FILE) -> Path:
    target = Path(path)
    if target.is_symlink():
        raise ValueError(f"no se permite sobrescribir un enlace simbólico: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(target.parent, 0o700)
    except OSError:
        pass
    fd, tmp_name = tempfile.mkstemp(prefix=".notify.", dir=target.parent)
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(config.to_dict(), handle, indent=2, ensure_ascii=False)
            handle.write("\n")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, target)
    finally:
        tmp.unlink(missing_ok=True)
    return target


def _format_incidents(incidents: Iterable[dict[str, Any]], limit: int = 30) -> str:
    lines: list[str] = []
    for item in list(incidents)[:limit]:
        rules = item.get("rule_ids") or []
        rules_text = ", ".join(str(rule) for rule in rules) if isinstance(rules, list) else str(rules)
        engine = str(item.get("engine", "a360"))
        site = str(item.get("site") or "-")
        lines.append(
            f"- [{engine}] {site}  {item.get('path', '')}\n"
            f"  severidad: {item.get('severity', '?')}  accion: {item.get('action', '?')}  "
            f"reglas: {rules_text or '-'}"
        )
    return "\n".join(lines)


def compose_message(
    config: NotifyConfig,
    incidents: Iterable[dict[str, Any]],
    *,
    subject: str | None = None,
    intro: str = "",
    hostname: str | None = None,
) -> EmailMessage:
    host = hostname or socket.gethostname()
    items = list(incidents)
    if subject is None:
        subject = f"[Antivirus360] {len(items)} detección(es) nueva(s) en {host}"
    body_parts = [
        intro or "Antivirus360 registró nuevas detecciones en el servidor.",
        "",
        f"Servidor: {host}",
        f"Fecha: {time.strftime('%d/%m/%Y hora: %H:%M', time.localtime())}",
        "",
        _format_incidents(items),
        "",
        "Revisa el panel de Antivirus360 para limpiar, aprobar o restaurar desde el Vault.",
    ]
    message = EmailMessage()
    message["From"] = f"Antivirus360 <antivirus360@{host}>"
    message["To"] = config.admin_email
    message["Subject"] = subject
    message.set_content("\n".join(body_parts) + "\n")
    return message


def send_message(
    message: EmailMessage,
    *,
    smtp_host: str = "127.0.0.1",
    smtp_port: int = 25,
    timeout: float = 10.0,
    sendmail_paths: Iterable[str] = SENDMAIL_PATHS,
) -> dict[str, Any]:
    """Envía por el MTA local (SMTP 127.0.0.1:25) y, si falla, con sendmail."""
    errors: list[str] = []
    try:
        with smtplib.SMTP(smtp_host, smtp_port, timeout=timeout) as client:
            client.send_message(message)
        return {"sent": True, "via": "smtp"}
    except (OSError, smtplib.SMTPException) as exc:
        errors.append(f"smtp: {exc}")
    for candidate in sendmail_paths:
        path = Path(candidate)
        if not path.is_file():
            continue
        try:
            proc = subprocess.run(
                [str(path), "-t", "-i"],
                input=message.as_bytes(),
                capture_output=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            errors.append(f"sendmail: {exc}")
            continue
        if proc.returncode == 0:
            return {"sent": True, "via": "sendmail"}
        detail = (proc.stderr or proc.stdout or b"").decode("utf-8", "replace").strip()
        errors.append(f"sendmail({proc.returncode}): {detail}")
    return {"sent": False, "error": "; ".join(errors) or "sin MTA local disponible"}


def notify_incidents(
    config: NotifyConfig,
    incidents: Iterable[dict[str, Any]],
    **options: Any,
) -> dict[str, Any]:
    items = list(incidents)
    if not items:
        return {"sent": False, "skipped": True, "detail": "sin detecciones"}
    if not config.enabled or not config.admin_email:
        return {"sent": False, "skipped": True, "detail": "avisos desactivados o sin correo"}
    message = compose_message(config, items, **options)
    result = send_message(message)
    if not result.get("sent"):
        result["error"] = f"no se pudo enviar el aviso a {config.admin_email}: {result.get('error', '')}"
    return result


def send_test(config: NotifyConfig, **options: Any) -> dict[str, Any]:
    return notify_incidents(
        config,
        [
            {
                "site": "prueba",
                "engine": "a360",
                "path": "/var/www/html/ejemplo.php",
                "rule_ids": ["PRUEBA"],
                "severity": "info",
                "action": "revisar",
            }
        ],
        subject="[Antivirus360] Correo de prueba",
        intro="Este es un aviso de prueba de Antivirus360. Si lo recibes, los avisos por correo funcionan.",
        **options,
    )
