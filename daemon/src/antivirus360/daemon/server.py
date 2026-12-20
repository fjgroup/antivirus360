"""antivirus360d: asyncio JSON-lines server over a Unix domain socket."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shlex
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .. import __version__
from ..cms import (
    WordpressError,
    detect_joomla,
    detect_laravel,
    detect_moodle,
    detect_wordpress,
    verify_addons,
    verify_wordpress,
)
from ..compare import _clamav_scan_many as clamav_scan_many
from ..core import StateStore
from ..db import apply_findings, discover_databases, restore_snapshot_from_source, scan_database
from ..db.backend import PymysqlDatabase
from ..hostaudit import run_host_audit
from ..waf import DEFAULT_LOGS, collect_events, ingest_events, site_domains
from ..notifications import (
    NotifyConfig,
    is_valid_email,
    load_notify_config,
    notify_incidents,
    save_notify_config,
    send_test,
)
from ..paths import SitePathResolver, resolve_within, site_webroots
from ..scanner import Scanner
from ..security import (
    EnvelopeError,
    ReplayCache,
    TokenKeyring,
    load_secret,
    open_envelope_keyring,
    token_scope,
)
from ..vault import Vault, VaultError, apply_removal, atomic_write
from ..watchdog import Monitor

MAX_REQUEST = 1024 * 1024
MAX_DIFF = 512 * 1024
MAX_COMPARE_FILES_PER_SITE = 3000

# Catálogo de reglas A360 que el panel puede desactivar por sitio ante falsos
# positivos (SecRuleRemoveById). Solo se aceptan IDs de este rango.
WAF_RULE_CATALOG = (
    {"id": "900001", "label": "PHP en directorios de subida"},
    {"id": "900002", "label": ".htaccess por HTTP"},
    {"id": "900003", "label": "auto_prepend/append_file en entrada"},
    {"id": "900004", "label": "XML-RPC system.multicall"},
    {"id": "900006", "label": "Contador de wp-login"},
    {"id": "900007", "label": "Fuerza bruta wp-login"},
    {"id": "900008", "label": "Enumeración ?author"},
    {"id": "900009", "label": "Código ejecutable en entrada"},
    {"id": "900010", "label": "Enumeración REST de usuarios"},
    {"id": "900011", "label": "Bloqueo por enumeración"},
    {"id": "900012", "label": "Acceso a copias/archivos sensibles (.env, .git, backups)"},
    {"id": "900013", "label": "Wrappers PHP y traversal LFI/RFI"},
    {"id": "900014", "label": "Acceso HTTP a .user.ini / .htpasswd"},
    {"id": "900015", "label": "Doble extensión ejecutable PHP (.jpg.php, etc.)"},
    {"id": "900016", "label": "Marcadores de deserialización PHP/PHAR en entrada"},
    {"id": "900017", "label": "Exposición de logs de depuración y phpinfo"},
)
WAF_RULE_IDS = frozenset(item["id"] for item in WAF_RULE_CATALOG)

# Comandos con I/O potencialmente lento (disco, BD, SMTP, Vault): se ejecutan
# en el threadpool para no congelar el event loop ni serializar sitios no
# relacionados; las mutaciones compartidas usan cerrojos específicos.
BLOCKING_COMMANDS = frozenset(
    {
        "clean",
        "restore",
        "vault_list",
        "vault_diff",
        "notify_get",
        "notify_set",
        "notify_test",
        "prune",
        "learn_hash",
        "unlearn_hash",
        "hash_blacklist",
        "whitelist_add",
        "whitelist_list",
        "whitelist_remove",
        "comparison_runs",
        "comparison_rows",
        "cms_verify",
        "db_scan",
        "db_apply",
        "host_audit",
        "waf_events",
        "waf_rules",
        "rules_update",
    }
)
COMPARE_CORPUS = Path("/var/lib/antivirus360/corpus")


@dataclass
class DaemonConfig:
    socket_path: Path = Path("/run/antivirus360/daemon.sock")
    state_db: Path = Path("/var/lib/antivirus360/state.db")
    socket_mode: int = 0o660
    # Grupo con acceso al socket: debe coincidir con el gid efectivo de los
    # workers PHP-FPM del panel (en ApisCP suelen ser apnscp:root).
    socket_group: str | None = "root"
    watch_paths: tuple[Path, ...] = ()
    watch_debounce: float = 0.15
    # Si está activo, el watchdog aplica la misma limpieza segura que `clean`
    # (extirpación AST de alta confianza o cuarentena) en tiempo real.
    watch_remediate: bool = False
    panel_user: str = "apnscp"
    vault_dir: Path = Path("/var/lib/antivirus360/vault")
    # Retención del historial de comparaciones A360 vs ClamAV (0 = sin límite).
    retention_days: int = 180
    # Retención de snapshots del Vault ya resueltos (restaurados o aplicados).
    vault_retention_days: int = 90
    # Cada cuánto se purga en segundo plano (0 = solo al arrancar y a mano).
    prune_interval: float = 86400.0
    # Secreto de administrador (root / CLI) y token separado para el panel ApisCP,
    # más directorio opcional de tokens por sitio (siteN.token).
    # Fail-closed: sin secreto configurado el daemon rechaza toda petición.
    secret_file: Path = Path("/etc/antivirus360/panel.secret")
    panel_token_file: Path = Path("/etc/antivirus360/panel.token")
    tokens_dir: Path = Path("/etc/antivirus360/tokens")
    # Correo del administrador para avisos de detecciones nuevas.
    notify_file: Path = Path("/etc/antivirus360/notify.json")
    # Telemetría WAF: logs de ModSecurity/Snuffleupagus y baneo automático opt-in.
    waf_logs: tuple[Path, ...] = DEFAULT_LOGS
    waf_auto_ban: bool = False
    waf_poll_interval: float = 60.0
    # Directorio de configuración de Apache por sitio donde se escriben los
    # SecRuleRemoveById (ApisCP incluye /etc/httpd/conf/siteN dentro del vhost).
    httpd_conf_dir: Path = Path("/etc/httpd/conf")
    httpd_reload: bool = True
    # Feed firmado de reglas (opcional): sin manifest/archive no se actualiza.
    rules_feed_manifest: str = ""
    rules_feed_archive: str = ""
    rules_feed_clamav: str = ""
    rules_feed_key: str = ""
    rules_feed_dest: Path = Path("/etc/antivirus360/rules")
    # Actualización y reinicio desde el panel (solo administrador).
    update_repo: Path = Path("/root/a360")
    update_branch: str = "main"
    clamav_db_dir: Path | None = Path("/var/lib/clamav")
    # Trabajos asíncronos en memoria (escaneos largos con progreso).
    max_jobs: int = 64


class Daemon:
    def __init__(self, config: DaemonConfig, scanner: Scanner) -> None:
        self.config = config
        self.scanner = scanner
        self.state = StateStore(config.state_db)
        # safe_root: el Vault solo escribe/borra dentro del árbol de sitios y
        # nunca a través de symlinks.
        self.vault = Vault(config.vault_dir, safe_root=self.scanner.config.virtual_root)
        # Escaneos completos incrementales: la caché de archivos limpios vive
        # en el mismo SQLite WAL que los incidentes.
        self.scanner.cache = self.state
        self.started_at = time.time()
        self._stop: asyncio.Event | None = None
        self._watch_stop = threading.Event()
        self._watch_thread: threading.Thread | None = None
        self._monitor: Monitor | None = None
        self._watchdog_error: str | None = None
        self._watch_counts = {
            "clean": 0,
            "infected": 0,
            "cached": 0,
            "whitelisted": 0,
            "overflow_recoveries": 0,
        }
        self._watch_lock = threading.Lock()
        self._overflow_lock = threading.Lock()
        self._overflow_pending = False
        self._overflow_running = False
        self._overflow_thread: threading.Thread | None = None
        self._scanning: set[str] = set()
        self._scan_lock = threading.Lock()
        self._waf_lock = threading.Lock()
        self._waf_ingest_lock = threading.Lock()
        self._rules_lock = threading.Lock()
        self._notify_lock = threading.Lock()
        self._jobs: dict[str, dict[str, Any]] = {}
        self._jobs_lock = threading.Lock()
        self._job_threads: set[threading.Thread] = set()
        self._secret = load_secret(config.secret_file)
        self._keyring = TokenKeyring(
            config.secret_file, config.panel_token_file, config.tokens_dir
        )
        self._replay = ReplayCache()
        self.notify = load_notify_config(config.notify_file)
        self._ensure_feed_rules_dir()
        self._refresh_hash_blacklist()

    def _ensure_feed_rules_dir(self) -> bool:
        """Asegura que el subdirectorio YARA del feed firmado se carga además de las reglas incluidas."""
        if self.scanner.config.rules_dir is not None:
            return False
        feed_yara = Path(self.config.rules_feed_dest) / "yara"
        resolved = feed_yara.resolve(strict=False)
        existing = tuple(self.scanner.config.extra_rules_dirs)
        if any(Path(item).resolve(strict=False) == resolved for item in existing):
            return False
        self.scanner.config.extra_rules_dirs = (*existing, feed_yara)
        if feed_yara.is_dir() and self.scanner.config.enable_yara:
            self.scanner.reload_rules()
        return True

    # -- protocol ----------------------------------------------------------
    def authenticate_with_scope(self, raw: dict[str, Any]) -> tuple[dict[str, Any], str]:
        """Verifica el sobre HMAC y devuelve `(petición, auth_scope)`."""
        keyring = self._keyring.snapshot()
        if self._secret and "root" not in keyring:
            keyring["root"] = self._secret
        if not keyring:
            raise EnvelopeError(
                "el daemon no tiene secreto compartido configurado; peticiones sin firma rechazadas"
            )
        inner, key_id = open_envelope_keyring(raw, keyring, self._replay)
        scope = token_scope(key_id)
        if not scope:
            raise EnvelopeError("firma inválida")
        return inner, scope

    def authenticate(self, raw: dict[str, Any]) -> dict[str, Any]:
        """Verifica el sobre HMAC. Fail-closed: sin secreto no hay peticiones."""
        inner, _scope = self.authenticate_with_scope(raw)
        return inner

    def dispatch(
        self, request: dict[str, Any], peer_uid: int, auth_scope: str = "legacy"
    ) -> dict[str, Any]:
        command = str(request.get("cmd", ""))
        if command == "ping":
            return {"ok": True, "data": {"pong": True, "version": __version__}}
        if command == "status":
            site = request.get("site")
            if isinstance(site, str) and site:
                if not self._authorized_for_site(site, peer_uid, auth_scope):
                    return {"ok": False, "error": "no autorizado"}
            elif self._scoped_site(auth_scope) is not None:
                return {"ok": False, "error": "site requerido"}
            scoped_site = site if isinstance(site, str) and site else None
            return {
                "ok": True,
                "data": {
                    "version": __version__,
                    "uptime_seconds": round(time.time() - self.started_at, 1),
                    "socket": str(self.config.socket_path),
                    "incidents": len(self.state.list_incidents(site=scoped_site, limit=1000)),
                    "capabilities": self.scanner.capabilities(),
                    "watchdog": self.watchdog_status(),
                    "memory_rss_kb": _rss_kb(),
                },
            }
        if command == "shutdown" and not self._is_root_caller(peer_uid, auth_scope):
            return {"ok": False, "error": "no autorizado"}
        if command == "uninstall":
            # Solo root con su secreto propio: el token del panel nunca puede desinstalar.
            if not self._is_root_caller(peer_uid, auth_scope):
                return {"ok": False, "error": "no autorizado"}
            return self._schedule_uninstall()
        if command in {"compare_sites", "comparison_runs", "comparison_rows"}:
            if not self._is_panel_caller(peer_uid, auth_scope):
                return {"ok": False, "error": "no autorizado"}
            if command == "compare_sites":
                return self._compare_sites()
            if command == "comparison_runs":
                return {"ok": True, "data": self.state.list_comparison_runs()}
            run_id = request.get("run_id")
            if not isinstance(run_id, str) or not run_id:
                return {"ok": False, "error": "falta run_id"}
            return {"ok": True, "data": self.state.list_comparison_rows(run_id)}
        if command == "prune":
            if not self._is_panel_caller(peer_uid, auth_scope):
                return {"ok": False, "error": "no autorizado"}
            return {"ok": True, "data": self._prune_state()}
        if command in {"notify_get", "notify_set", "notify_test"}:
            if not self._is_panel_caller(peer_uid, auth_scope):
                return {"ok": False, "error": "no autorizado"}
            if command == "notify_get":
                with self._notify_lock:
                    self.notify = load_notify_config(self.config.notify_file)
                    return {"ok": True, "data": self.notify.to_dict()}
            if command == "notify_set":
                return self._notify_set(request)
            return self._notify_test()
        if command in {"learn_hash", "hash_blacklist", "unlearn_hash"}:
            if not self._is_panel_caller(peer_uid, auth_scope):
                return {"ok": False, "error": "no autorizado"}
            if command == "hash_blacklist":
                return {"ok": True, "data": self.state.list_hashes()}
            if command == "learn_hash":
                return self._learn_hash(request.get("path"))
            try:
                row_id = int(request.get("id", 0))
            except (TypeError, ValueError):
                row_id = 0
            with self._rules_lock:
                removed = self.state.remove_hash(row_id)
                self._refresh_hash_blacklist()
            return {"ok": True, "data": {"removed": removed}}
        if command == "scan":
            path = request.get("path")
            if not isinstance(path, str) or not path:
                return {"ok": False, "error": "falta path"}
            resolved = SitePathResolver(self.scanner.config.virtual_root).resolve(path)
            if not self._authorized_for_site(resolved.site, peer_uid, auth_scope):
                return {"ok": False, "error": "no autorizado"}
            scan_target = Path(path)
            if (
                peer_uid != 0
                or resolved.site
                or auth_scope == "panel"
                or self._scoped_site(auth_scope) is not None
            ):
                try:
                    scan_target = resolve_within(path, self.scanner.config.virtual_root)
                except (OSError, ValueError) as exc:
                    return {"ok": False, "error": f"ruta no permitida: {exc}"}
            site = resolved.site
            if site and not self._acquire_scan(site):
                return {"ok": False, "error": f"ya hay un escaneo en curso para {site}"}
            try:
                report = self.scanner.scan(scan_target)
                self._apply_whitelist(report)
                new_incidents = list(self._record_report_incidents(report, site))
                clamav = self._scan_with_clamav(report, site, new_incidents)
                self._notify_incidents(new_incidents)
            finally:
                if site:
                    self._release_scan(site)
            payload = report.to_dict()
            payload["clamav"] = clamav
            return {"ok": True, "data": payload}
        if command == "scan_start":
            path = request.get("path")
            if not isinstance(path, str) or not path:
                return {"ok": False, "error": "falta path"}
            resolved = SitePathResolver(self.scanner.config.virtual_root).resolve(path)
            if not self._authorized_for_site(resolved.site, peer_uid, auth_scope):
                return {"ok": False, "error": "no autorizado"}
            scan_target = Path(path)
            if (
                peer_uid != 0
                or resolved.site
                or auth_scope == "panel"
                or self._scoped_site(auth_scope) is not None
            ):
                try:
                    scan_target = resolve_within(path, self.scanner.config.virtual_root)
                except (OSError, ValueError) as exc:
                    return {"ok": False, "error": f"ruta no permitida: {exc}"}
            if not scan_target.exists():
                return {"ok": False, "error": f"no existe: {scan_target}"}
            site = resolved.site
            if site and not self._acquire_scan(site):
                return {"ok": False, "error": f"ya hay un escaneo en curso para {site}"}
            return {"ok": True, "data": self._start_scan_job(scan_target, site)}
        if command == "job_status":
            job_id = request.get("job_id")
            if not isinstance(job_id, str) or not job_id:
                return {"ok": False, "error": "falta job_id"}
            with self._jobs_lock:
                job = self._jobs.get(job_id)
                if job is None:
                    return {"ok": False, "error": "trabajo no encontrado"}
                site = str(job.get("site") or "")
                if site:
                    if not self._authorized_for_site(site, peer_uid, auth_scope):
                        return {"ok": False, "error": "no autorizado"}
                elif not self._is_panel_caller(peer_uid, auth_scope):
                    return {"ok": False, "error": "no autorizado"}
                return {"ok": True, "data": self._job_snapshot(job)}
        if command == "clean":
            path = request.get("path")
            if not isinstance(path, str) or not path:
                return {"ok": False, "error": "falta path"}
            resolved = SitePathResolver(self.scanner.config.virtual_root).resolve(path)
            if not self._authorized_for_site(resolved.site, peer_uid, auth_scope):
                return {"ok": False, "error": "no autorizado"}
            expected_sha256: str | None = None
            raw_sha = request.get("sha256")
            if isinstance(raw_sha, str) and raw_sha:
                if not _valid_sha256(raw_sha):
                    return {"ok": False, "error": "sha256 inválido"}
                expected_sha256 = raw_sha.lower()
            site = resolved.site
            if site and not self._acquire_scan(site):
                return {"ok": False, "error": f"ya hay un escaneo en curso para {site}"}
            try:
                return self._clean_path(Path(path), site, expected_sha256=expected_sha256)
            finally:
                if site:
                    self._release_scan(site)
        if command == "incidents":
            site = request.get("site")
            if not isinstance(site, str) and not self._is_panel_caller(peer_uid, auth_scope):
                return {"ok": False, "error": "site requerido"}
            if isinstance(site, str) and not self._authorized_for_site(site, peer_uid, auth_scope):
                return {"ok": False, "error": "no autorizado"}
            try:
                limit = max(1, min(int(request.get("limit", 50)), 500))
            except (TypeError, ValueError):
                limit = 50
            rows = self.state.list_incidents(site=site if isinstance(site, str) else None, limit=limit)
            return {"ok": True, "data": rows}
        if command == "vault_list":
            site = request.get("site")
            raw_limit = request.get("limit")
            limit: int | None = None
            if raw_limit is not None:
                try:
                    limit = min(max(1, int(raw_limit)), 1000)
                except (TypeError, ValueError):
                    limit = 200
            if isinstance(site, str) and site:
                if not self._authorized_for_site(site, peer_uid, auth_scope):
                    return {"ok": False, "error": "no autorizado"}
                entries = self.vault.list(site, limit=limit)
            elif self._is_panel_caller(peer_uid, auth_scope):
                # El administrador ve las copias de todas las cuentas.
                entries = self.vault.list(None, limit=limit)
            else:
                return {"ok": False, "error": "site requerido"}
            return {
                "ok": True,
                "data": [dict(entry.metadata, site=entry.site) for entry in entries],
            }
        if command == "restore":
            incident_id = request.get("incident_id")
            site = request.get("site")
            if not isinstance(incident_id, str) or not incident_id:
                return {"ok": False, "error": "falta incident_id"}
            try:
                entry = self.vault.load(incident_id)
            except VaultError as exc:
                return {"ok": False, "error": str(exc)}
            if isinstance(site, str) and site:
                if not self._authorized_for_site(site, peer_uid, auth_scope) or entry.site != site:
                    return {"ok": False, "error": "no autorizado"}
            elif not self._is_panel_caller(peer_uid, auth_scope):
                return {"ok": False, "error": "site requerido"}
            try:
                if entry.metadata.get("kind") == "db_row":
                    restored_db = restore_snapshot_from_source(self.vault, incident_id)
                    return {
                        "ok": True,
                        "data": {
                            "incident_id": incident_id,
                            "path": f"{restored_db['table']}.{restored_db['column']}",
                            "kind": "db_row",
                        },
                    }
                target = self.vault.restore(incident_id)
            except (VaultError, OSError, RuntimeError) as exc:
                return {"ok": False, "error": str(exc)}
            return {"ok": True, "data": {"incident_id": incident_id, "path": str(target)}}
        if command == "vault_diff":
            incident_id = request.get("incident_id")
            site = request.get("site")
            if not isinstance(incident_id, str) or not incident_id:
                return {"ok": False, "error": "falta incident_id"}
            try:
                entry = self.vault.load(incident_id)
            except VaultError as exc:
                return {"ok": False, "error": str(exc)}
            if isinstance(site, str) and site:
                if not self._authorized_for_site(site, peer_uid, auth_scope) or entry.site != site:
                    return {"ok": False, "error": "no autorizado"}
            elif not self._is_panel_caller(peer_uid, auth_scope):
                return {"ok": False, "error": "site requerido"}
            patch = entry.directory / "patch.diff"
            if patch.is_symlink():
                return {"ok": False, "error": "no se pudo leer el diff: enlace simbólico rechazado"}
            try:
                flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(patch, flags)
                try:
                    with os.fdopen(fd, "rb") as handle:
                        raw_diff = handle.read(MAX_DIFF + 1)
                except Exception:
                    raise
            except OSError as exc:
                return {"ok": False, "error": f"no se pudo leer el diff: {exc}"}
            truncated = len(raw_diff) > MAX_DIFF
            diff = raw_diff[:MAX_DIFF].decode("utf-8", errors="replace")
            return {
                "ok": True,
                "data": {
                    "incident_id": incident_id,
                    "path": entry.metadata.get("path", ""),
                    "diff": diff,
                    "truncated": truncated,
                },
            }
        if command == "whitelist_add":
            path = request.get("path")
            site = request.get("site")
            if not isinstance(path, str) or not path:
                return {"ok": False, "error": "falta path"}
            if not isinstance(site, str) or not site:
                return {"ok": False, "error": "site requerido"}
            resolved = SitePathResolver(self.scanner.config.virtual_root).resolve(path)
            if resolved.site != site or not self._authorized_for_site(site, peer_uid, auth_scope):
                return {"ok": False, "error": "no autorizado"}
            try:
                safe_path = resolve_within(path, Path(self.scanner.config.virtual_root) / site)
            except (OSError, ValueError) as exc:
                return {"ok": False, "error": f"ruta no permitida: {exc}"}
            digest = request.get("sha256")
            if digest is None:
                digest = _file_sha256(safe_path)
            if not isinstance(digest, str) or not _valid_sha256(digest):
                return {"ok": False, "error": "no se pudo leer el archivo para calcular su hash"}
            digest = digest.lower()
            rule_ids = request.get("rule_ids") or []
            if not isinstance(rule_ids, list):
                return {"ok": False, "error": "rule_ids inválido"}
            note = str(request.get("note", ""))[:200]
            row = self.state.add_whitelist(
                path=self._canonical_path(path),
                site=site,
                sha256=digest,
                rule_ids=[str(rule) for rule in rule_ids],
                note=note,
            )
            return {"ok": True, "data": row}
        if command == "whitelist_list":
            site = request.get("site")
            if not isinstance(site, str) or not site:
                return {"ok": False, "error": "site requerido"}
            if not self._authorized_for_site(site, peer_uid, auth_scope):
                return {"ok": False, "error": "no autorizado"}
            return {"ok": True, "data": self.state.list_whitelist(site)}
        if command == "whitelist_remove":
            try:
                row_id = int(request.get("id", 0))
            except (TypeError, ValueError):
                return {"ok": False, "error": "id inválido"}
            site = request.get("site")
            if not isinstance(site, str) or not site:
                return {"ok": False, "error": "site requerido"}
            if not self._authorized_for_site(site, peer_uid, auth_scope):
                return {"ok": False, "error": "no autorizado"}
            removed = self.state.remove_whitelist(row_id, site=site)
            if not removed:
                return {"ok": False, "error": "entrada no encontrada"}
            return {"ok": True, "data": {"id": row_id, "removed": True}}
        if command == "cms_verify":
            site = request.get("site")
            if not isinstance(site, str) or not site:
                return {"ok": False, "error": "site requerido"}
            if not self._authorized_for_site(site, peer_uid, auth_scope):
                return {"ok": False, "error": "no autorizado"}
            docroots = self._site_docroots(site)
            if not docroots:
                return {"ok": False, "error": f"sitio no encontrado: {site}"}
            req_docroot = request.get("docroot")
            if isinstance(req_docroot, str) and req_docroot:
                webroot = self._site_webroot(site)
                if webroot is None:
                    return {"ok": False, "error": f"sitio no encontrado: {site}"}
                try:
                    docroots = [resolve_within(webroot / req_docroot.lstrip("/"), webroot)]
                except (OSError, ValueError) as exc:
                    return {"ok": False, "error": f"ruta no permitida: {exc}"}
            try:
                installations: list[dict[str, Any]] = []
                cache = self.vault.root.parent / "cache"
                cache.mkdir(parents=True, exist_ok=True)
                for root in docroots:
                    if detect_wordpress(root) is not None:
                        report = verify_wordpress(root, cache_dir=cache)
                        entry: dict[str, Any] = {
                            "cms": "wordpress",
                            "root": str(root),
                            "report": report.to_dict(),
                        }
                        if request.get("addons", True):
                            entry["addons"] = verify_addons(root, cache).to_dict()
                        installations.append(entry)
                        continue
                    for name, detector in (
                        ("joomla", detect_joomla),
                        ("moodle", detect_moodle),
                        ("laravel", detect_laravel),
                    ):
                        if detector(root) is not None:
                            installations.append(
                                {
                                    "cms": name,
                                    "root": str(root),
                                    "detected": True,
                                    "note": "este CMS requiere un manifiesto para verificación completa",
                                }
                            )
                            break
                if installations:
                    primary = dict(installations[0])
                    if len(installations) > 1:
                        primary["installations"] = installations
                    return {"ok": True, "data": primary}
            except (WordpressError, OSError, ValueError) as exc:
                return {"ok": False, "error": f"no se pudo verificar: {exc}"}
            return {"ok": False, "error": "no se detectó un CMS soportado"}
        if command in {"db_scan", "db_apply"}:
            site = request.get("site")
            if not isinstance(site, str) or not site:
                return {"ok": False, "error": "site requerido"}
            if not self._authorized_for_site(site, peer_uid, auth_scope):
                return {"ok": False, "error": "no autorizado"}
            if command == "db_apply" and not self._is_panel_caller(peer_uid, auth_scope):
                return {"ok": False, "error": "no autorizado"}
            docroots = self._site_docroots(site)
            if not docroots:
                return {"ok": False, "error": f"sitio no encontrado: {site}"}
            credentials = []
            seen_creds: set[tuple[str, int, str, str]] = set()
            for root in docroots:
                for cred in discover_databases(root):
                    key = (cred.host, cred.port, cred.database, cred.user)
                    if key not in seen_creds:
                        seen_creds.add(key)
                        credentials.append(cred)
            if not credentials:
                return {"ok": False, "error": "no se encontraron credenciales de base de datos"}
            try:
                max_rows = max(1, min(int(request.get("max_rows", 100000)), 500000))
            except (TypeError, ValueError):
                max_rows = 100000
            digest = str(request.get("sha256", "")).lower()
            if command == "db_apply" and not _valid_sha256(digest):
                return {"ok": False, "error": "sha256 inválido"}
            payload: list[dict[str, Any]] = []
            for credential in credentials:
                try:
                    database = PymysqlDatabase(credential)
                except Exception as exc:  # conexión rechazada, credenciales, pymysql
                    payload.append(
                        {"credential": credential.to_dict(), "error": f"no se pudo conectar: {exc}"}
                    )
                    continue
                try:
                    findings = scan_database(database, max_rows=max_rows)
                    result: dict[str, list[dict[str, Any]]] = {"applied": [], "skipped": []}
                    if command == "db_apply":
                        selected = [item for item in findings if item.original_sha256 == digest]
                        if selected:
                            result = apply_findings(
                                database,
                                selected,
                                self.vault,
                                site=site,
                                dry_run=False,
                                source=str(credential.source),
                            )
                except Exception as exc:  # SQL, serialización, timeout
                    payload.append(
                        {"credential": credential.to_dict(), "error": f"error escaneando: {exc}"}
                    )
                    continue
                finally:
                    database.close()
                payload.append(
                    {
                        "credential": credential.to_dict(),
                        "findings": [item.to_dict() for item in findings],
                        "result": result,
                    }
                )
            return {"ok": True, "data": payload}
        if command == "waf_events":
            site = request.get("site")
            if isinstance(site, str) and site:
                if not self._authorized_for_site(site, peer_uid, auth_scope):
                    return {"ok": False, "error": "no autorizado"}
            elif not self._is_panel_caller(peer_uid, auth_scope):
                return {"ok": False, "error": "no autorizado"}
            try:
                limit = min(max(1, int(request.get("limit", 100))), 500)
            except (TypeError, ValueError):
                limit = 100
            summary: dict[str, Any] = {"new": 0, "banned": []}
            if request.get("ingest", True):
                summary = self._ingest_waf_once()
            return {
                "ok": True,
                "data": {
                    "events": self.state.list_waf_events(site or None, limit),
                    "count": self.state.count_waf_events(site or None),
                    "ingest": summary,
                },
            }
        if command == "rules_update":
            if not self._is_panel_caller(peer_uid, auth_scope):
                return {"ok": False, "error": "no autorizado"}
            if not self.config.rules_feed_manifest or not self.config.rules_feed_archive:
                return {"ok": False, "error": "no hay feed de reglas configurado"}
            from ..feed import FeedError, sync_clamav_signatures, update_from_urls

            with self._rules_lock:
                try:
                    update = update_from_urls(
                        self.config.rules_feed_manifest,
                        self.config.rules_feed_archive,
                        self.config.rules_feed_dest,
                        key=self.config.rules_feed_key,
                        clamav_url=self.config.rules_feed_clamav,
                    )
                except FeedError as exc:
                    return {"ok": False, "error": f"feed rechazado: {exc}"}
                self._ensure_feed_rules_dir()
                caps = self.scanner.reload_rules()
                clamav_dir = Path(self.config.rules_feed_dest) / "clamav"
                if self.config.clamav_db_dir is not None and clamav_dir.is_dir():
                    update["clamav_sync"] = sync_clamav_signatures(
                        clamav_dir, self.config.clamav_db_dir
                    )
            return {
                "ok": True,
                "data": {"update": update, "capabilities": caps},
            }
        if command in {"restart", "update"}:
            if not self._is_panel_caller(peer_uid, auth_scope):
                return {"ok": False, "error": "no autorizado"}
            if command == "restart":
                return self._schedule_restart()
            return self._schedule_update()
        if command == "waf_rules":
            if not self._is_panel_caller(peer_uid, auth_scope):
                return {"ok": False, "error": "no autorizado"}
            site = request.get("site")
            if not isinstance(site, str) or not _valid_site_name(site):
                return {"ok": False, "error": "site requerido"}
            if not self._authorized_for_site(site, peer_uid, auth_scope):
                return {"ok": False, "error": "no autorizado"}
            action = str(request.get("action", "list"))
            if action == "list":
                return {
                    "ok": True,
                    "data": {
                        "site": site,
                        "rules": [dict(item) for item in WAF_RULE_CATALOG],
                        "disabled": self.state.list_waf_rules(site),
                        "file": str(
                            Path(self.config.httpd_conf_dir) / site / "antivirus360-waf.conf"
                        ),
                    },
                }
            rule_id = str(request.get("rule_id", ""))
            if rule_id not in WAF_RULE_IDS:
                return {"ok": False, "error": "regla desconocida"}
            if action not in {"disable", "enable"}:
                return {"ok": False, "error": "acción inválida"}
            with self._waf_lock:
                return self._set_waf_rule(site, rule_id, action == "disable")
        if command == "host_audit":
            if not self._is_panel_caller(peer_uid, auth_scope):
                return {"ok": False, "error": "no autorizado"}
            try:
                threshold = max(1, int(request.get("mail_threshold", 50)))
            except (TypeError, ValueError):
                threshold = 50
            try:
                report = run_host_audit(
                    self.scanner.config.virtual_root, mail_threshold=threshold
                )
            except Exception as exc:  # permisos, /proc, cola
                return {"ok": False, "error": f"no se pudo auditar: {exc}"}
            return {"ok": True, "data": report.to_dict()}
        if command == "shutdown":
            return {"ok": True, "data": {"shutdown": True}}
        return {"ok": False, "error": f"comando desconocido: {command}"}

    def _is_panel(self, peer_uid: int) -> bool:
        return peer_uid != 0 and peer_uid == _uid_for_user(self.config.panel_user)

    @staticmethod
    def _scoped_site(auth_scope: str) -> str | None:
        if auth_scope.startswith("site:"):
            return auth_scope.split(":", 1)[1] or None
        return None

    def _is_root_caller(self, peer_uid: int, auth_scope: str) -> bool:
        return peer_uid == 0 and auth_scope in {"root", "legacy"}

    def _is_panel_caller(self, peer_uid: int, auth_scope: str) -> bool:
        if auth_scope not in {"root", "panel", "legacy"}:
            return False
        return peer_uid == 0 or self._is_panel(peer_uid)

    def _uid_owns_site(self, site: str, peer_uid: int) -> bool:
        root = Path(self.scanner.config.virtual_root) / site
        return any(_path_uid(root / layer) == peer_uid for layer in ("shadow", "fst"))

    def _acquire_scan(self, site: str) -> bool:
        with self._scan_lock:
            if site in self._scanning:
                return False
            self._scanning.add(site)
            return True

    def _release_scan(self, site: str) -> None:
        with self._scan_lock:
            self._scanning.discard(site)

    @staticmethod
    def _job_snapshot(job: dict[str, Any]) -> dict[str, Any]:
        started = float(job["started_at"])
        finished = job["finished_at"]
        end = float(finished) if finished is not None else time.time()
        return {
            "job_id": job["job_id"],
            "kind": job["kind"],
            "site": job["site"],
            "path": job["path"],
            "status": job["status"],
            "files_scanned": job["files_scanned"],
            "current_path": job["current_path"],
            "started_at": started,
            "finished_at": finished,
            "elapsed_seconds": round(max(0.0, end - started), 2),
            "result": job["result"],
            "error": job["error"],
        }

    def _prune_jobs_locked(self) -> None:
        limit = max(1, int(self.config.max_jobs))
        if len(self._jobs) < limit:
            return
        completed = [
            (jid, float(item.get("finished_at") or item["started_at"]))
            for jid, item in self._jobs.items()
            if item["status"] != "running"
        ]
        completed.sort(key=lambda pair: pair[1])
        while len(self._jobs) >= limit and completed:
            old_id, _ = completed.pop(0)
            self._jobs.pop(old_id, None)

    def _start_scan_job(self, scan_target: Path, site: str) -> dict[str, Any]:
        job_id = uuid.uuid4().hex[:16]
        job: dict[str, Any] = {
            "job_id": job_id,
            "kind": "scan",
            "site": site,
            "path": str(scan_target),
            "status": "running",
            "files_scanned": 0,
            "current_path": "",
            "started_at": time.time(),
            "finished_at": None,
            "result": None,
            "error": "",
        }
        worker = threading.Thread(
            target=self._run_scan_job,
            args=(job_id, scan_target, site),
            name=f"a360-scan-{job_id[:8]}",
            daemon=True,
        )
        with self._jobs_lock:
            self._prune_jobs_locked()
            self._jobs[job_id] = job
            self._job_threads.add(worker)
        try:
            worker.start()
        except Exception:
            with self._jobs_lock:
                self._jobs.pop(job_id, None)
                self._job_threads.discard(worker)
            if site:
                self._release_scan(site)
            raise
        return self._job_snapshot(job)

    def _run_scan_job(self, job_id: str, scan_target: Path, site: str) -> None:
        def on_progress(path: str) -> None:
            with self._jobs_lock:
                job = self._jobs.get(job_id)
                if job is not None:
                    job["files_scanned"] += 1
                    job["current_path"] = path

        try:
            report = self.scanner.scan(scan_target, progress=on_progress)
            self._apply_whitelist(report)
            new_incidents = list(self._record_report_incidents(report, site))
            clamav = self._scan_with_clamav(report, site, new_incidents)
            self._notify_incidents(new_incidents)
            payload = report.to_dict()
            payload["clamav"] = clamav
            with self._jobs_lock:
                job = self._jobs.get(job_id)
                if job is not None:
                    job["status"] = "completed"
                    job["files_scanned"] = report.files_scanned
                    job["current_path"] = ""
                    job["finished_at"] = time.time()
                    job["result"] = payload
        except Exception as exc:
            with self._jobs_lock:
                job = self._jobs.get(job_id)
                if job is not None:
                    job["status"] = "failed"
                    job["finished_at"] = time.time()
                    job["error"] = str(exc)
        finally:
            if site:
                self._release_scan(site)
            current = threading.current_thread()
            with self._jobs_lock:
                self._job_threads.discard(current)

    def _authorized_for_site(
        self, site: str, peer_uid: int, auth_scope: str = "legacy"
    ) -> bool:
        """Autoriza por identidad de socket (SO_PEERCRED) y ámbito criptográfico del token."""
        scoped = self._scoped_site(auth_scope)
        if scoped is not None:
            if not site or site != scoped:
                return False
            return peer_uid == 0 or self._is_panel(peer_uid) or self._uid_owns_site(site, peer_uid)
        if auth_scope == "panel":
            return bool(site) and (peer_uid == 0 or self._is_panel(peer_uid))
        if auth_scope == "root":
            return peer_uid == 0
        if peer_uid == 0:
            return True
        if not site:
            return False
        if self._is_panel(peer_uid):
            return True
        return self._uid_owns_site(site, peer_uid)

    def watchdog_status(self) -> dict[str, Any]:
        running = bool(self._watch_thread and self._watch_thread.is_alive())
        return {
            "running": running,
            "paths": [str(path) for path in self.config.watch_paths],
            "error": self._watchdog_error,
            "stats": dict(self._monitor.stats) if self._monitor else None,
            "results": dict(self._watch_counts),
        }

    def _start_watchdog(self) -> None:
        if not self.config.watch_paths:
            return
        if sys.platform != "linux":
            self._watchdog_error = "fanotify solo está disponible en Linux"
            return
        try:
            self._monitor = Monitor(
                list(self.config.watch_paths),
                self._on_watch_event,
                debounce=self.config.watch_debounce,
                on_overflow=self._on_watch_overflow,
            )
        except OSError as exc:
            self._watchdog_error = str(exc)
            return
        self._watch_thread = threading.Thread(
            target=self._watchdog_loop, name="a360-watchdog", daemon=True
        )
        self._watch_thread.start()

    def _watchdog_loop(self) -> None:
        assert self._monitor is not None
        try:
            self._monitor.run(stop=self._watch_stop)
        except OSError as exc:
            self._watchdog_error = str(exc)

    def _stop_watchdog(self) -> None:
        self._watch_stop.set()
        if self._watch_thread is not None:
            self._watch_thread.join(timeout=3)
        with self._overflow_lock:
            overflow_thread = self._overflow_thread
        if overflow_thread is not None:
            overflow_thread.join(timeout=1.0)

    def _on_watch_overflow(self) -> None:
        with self._overflow_lock:
            self._overflow_pending = True
            if self._overflow_running:
                return
            self._overflow_running = True
        thread = threading.Thread(
            target=self._run_overflow_recovery,
            name="a360-overflow-recovery",
            daemon=True,
        )
        with self._overflow_lock:
            self._overflow_thread = thread
        thread.start()

    def _run_overflow_recovery(self) -> None:
        try:
            while not self._watch_stop.is_set():
                with self._overflow_lock:
                    if not self._overflow_pending:
                        self._overflow_running = False
                        return
                    self._overflow_pending = False
                targets: list[tuple[str, Path]] = []
                virtual_root = Path(self.scanner.config.virtual_root).resolve(strict=False)
                for watch_path in self.config.watch_paths:
                    if self._watch_stop.is_set():
                        break
                    resolved_watch = Path(watch_path).resolve(strict=False)
                    if resolved_watch == virtual_root:
                        webroots = self._site_webroots()
                        if webroots:
                            targets.extend(webroots)
                            continue
                    site = SitePathResolver(self.scanner.config.virtual_root).resolve(watch_path).site
                    targets.append((site, Path(watch_path)))

                for site, target in targets:
                    if self._watch_stop.is_set():
                        break
                    if site and not self._acquire_scan(site):
                        continue
                    try:
                        report = self.scanner.scan(target)
                        self._apply_whitelist(report)
                        new_incidents = list(self._record_report_incidents(report, site))
                        self._notify_incidents(new_incidents)
                    except Exception:
                        pass
                    finally:
                        if site:
                            self._release_scan(site)

                with self._watch_lock:
                    self._watch_counts["overflow_recoveries"] += 1
        finally:
            with self._overflow_lock:
                self._overflow_running = False
                self._overflow_thread = None

    def _canonical_path(self, path: str | Path) -> str:
        """Ruta en la vista fst/ para que whitelist, caché e incidentes coincidan.

        fanotify y los escaneos pueden ver el mismo archivo como shadow/ o fst/.
        """
        try:
            return str(SitePathResolver(self.scanner.config.virtual_root).resolve(path).view)
        except OSError:
            return str(path)

    def _on_watch_event(self, path: Path) -> None:
        try:
            data = path.read_bytes()
            stat_result = path.stat()
        except OSError:
            return
        digest = hashlib.sha256(data).hexdigest()
        canonical = self._canonical_path(path)
        if self.state.get_cached(canonical, digest, self.scanner.rules_version) is not None:
            with self._watch_lock:
                self._watch_counts["cached"] += 1
            return
        result = self.scanner.scan_file(path)
        findings = result.findings
        verdict = "infected" if findings else "clean"
        self.state.put_cache(
            canonical,
            digest,
            stat_result.st_size,
            stat_result.st_mtime_ns,
            self.scanner.rules_version,
            verdict,
            len(findings),
        )
        with self._watch_lock:
            self._watch_counts[verdict] += 1
        if findings:
            remaining = [
                finding
                for finding in findings
                if not self.state.is_whitelisted(canonical, digest, finding.rule_id)
            ]
            if not remaining:
                with self._watch_lock:
                    self._watch_counts["whitelisted"] += 1
                return
            site = SitePathResolver(self.scanner.config.virtual_root).resolve(path).site
            incident = self._record_incident(
                path=canonical,
                action=result.recommended_action.value,
                severity=result.max_severity.value,
                rule_ids=[finding.rule_id for finding in remaining],
                site=site,
                sha256=digest,
            )
            if incident is not None:
                self._notify_incidents([incident])
            if self.config.watch_remediate:
                if site and not self._acquire_scan(site):
                    return
                try:
                    self._clean_path(path, site)
                finally:
                    if site:
                        self._release_scan(site)

    def _set_waf_rule(self, site: str, rule_id: str, disabled: bool) -> dict[str, Any]:
        """Activa/desactiva una regla A360 para un sitio y recarga Apache."""
        site_dir = Path(self.config.httpd_conf_dir) / site
        if site_dir.is_symlink() or not site_dir.is_dir():
            return {"ok": False, "error": f"no existe la configuración de Apache para {site}"}
        path = site_dir / "antivirus360-waf.conf"
        if path.is_symlink():
            return {"ok": False, "error": "archivo WAF inválido (enlace simbólico)"}
        previous = path.read_bytes() if path.is_file() else None
        self.state.set_waf_rule(site, rule_id, disabled)
        disabled_ids = self.state.list_waf_rules(site)
        try:
            if disabled_ids:
                content = (
                    "# Generado por Antivirus360 (panel): no editar a mano.\n"
                    "# Excepciones ModSecurity para este sitio.\n"
                    "SecRuleRemoveById " + " ".join(disabled_ids) + "\n"
                ).encode("utf-8")
                atomic_write(path, content, mode=0o644, safe_root=self.config.httpd_conf_dir)
            elif path.exists():
                path.unlink()
            if self.config.httpd_reload:
                self._reload_httpd()
        except Exception as exc:
            # Revertir estado y archivo: o se aplica todo, o nada.
            self.state.set_waf_rule(site, rule_id, not disabled)
            try:
                if previous is None:
                    if not path.is_symlink():
                        path.unlink(missing_ok=True)
                else:
                    atomic_write(path, previous, mode=0o644, safe_root=self.config.httpd_conf_dir)
            except OSError:
                pass
            return {"ok": False, "error": f"no se pudo aplicar (sin cambios): {exc}"}
        return {"ok": True, "data": {"site": site, "disabled": disabled_ids, "file": str(path)}}

    def _reload_httpd(self) -> None:
        test = subprocess.run(["httpd", "-t"], capture_output=True, text=True, timeout=30)
        if test.returncode != 0:
            detail = (test.stderr or test.stdout or "").strip().splitlines()
            raise RuntimeError("httpd -t falló: " + (detail[-1] if detail else "sin detalle"))
        reload_proc = subprocess.run(
            ["systemctl", "reload", "httpd"], capture_output=True, text=True, timeout=30
        )
        if reload_proc.returncode != 0:
            raise RuntimeError("no se pudo recargar httpd")

    def _site_webroot(self, site: str) -> Path | None:
        for name, webroot in self._site_webroots():
            if name == site:
                return webroot
        return None

    def _site_docroots(self, site: str) -> list[Path]:
        webroot = self._site_webroot(site)
        if webroot is None:
            return []
        roots: list[Path] = []
        html = webroot / "html"
        if html.is_dir() and not html.is_symlink():
            roots.append(html)
        for child in sorted(webroot.iterdir()):
            if child.name == "html" or child.name.startswith("."):
                continue
            if child.is_dir() and not child.is_symlink():
                roots.append(child)
        if not roots:
            roots.append(webroot)
        return roots

    def _site_docroot(self, site: str) -> Path | None:
        docroots = self._site_docroots(site)
        return docroots[0] if docroots else None

    def _site_webroots(self) -> list[tuple[str, Path]]:
        return site_webroots(self.scanner.config.virtual_root)

    def _iter_web_files(self, root: Path):
        excluded = {name.lower() for name in self.scanner.config.excluded_dirs}
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [name for name in dirnames if name.lower() not in excluded]
            for name in filenames:
                path = Path(dirpath) / name
                if self.scanner.file_filter.decide(path).scan:
                    yield path

    def _whitelisted_findings(self, result: Any) -> list[Any]:
        canonical = self._canonical_path(result.path)
        return [
            finding
            for finding in result.findings
            if not self.state.is_whitelisted(canonical, result.sha256, finding.rule_id)
        ]

    def _compare_sites(self) -> dict[str, Any]:
        """Pasa A360 y ClamAV por los archivos web reales de cada sitio."""
        rows: list[dict[str, Any]] = []
        new_incidents: list[dict[str, Any]] = []
        truncated = False
        for site, webroot in self._site_webroots():
            if not self._acquire_scan(site):
                continue
            try:
                paths: list[Path] = []
                for path in self._iter_web_files(webroot):
                    if len(paths) >= MAX_COMPARE_FILES_PER_SITE:
                        truncated = True
                        break
                    paths.append(path)
                if not paths:
                    continue
                # Un proceso de ClamAV por lote en vez de uno por archivo.
                detections = clamav_scan_many(
                    paths, "clamdscan", 120.0 + len(paths) * 2.0
                )
                for path in paths:
                    result = self.scanner.scan_file(path)
                    findings = self._whitelisted_findings(result)
                    clam_hit, clam_detail = detections.get(str(path), (False, ""))
                    rows.append(
                        {
                            "site": site,
                            "path": str(path),
                            "sha256": result.sha256,
                            "antivirus360": bool(findings),
                            "clamav": clam_hit,
                            "our_rules": sorted({finding.rule_id for finding in findings}),
                            "clamav_detail": clam_detail,
                        }
                    )
            finally:
                self._release_scan(site)
        run_id = self.state.add_comparison("sitios", rows)
        for row in rows:
            if row["antivirus360"]:
                incident = self._record_incident(
                    path=row["path"],
                    action=row.get("action", "review"),
                    severity=row.get("severity", "high"),
                    rule_ids=row["our_rules"],
                    site=row["site"],
                    engine="a360",
                    sha256=row["sha256"],
                    run_id=run_id,
                )
                if incident is not None:
                    new_incidents.append(incident)
            if row["clamav"]:
                incident = self._record_incident(
                    path=row["path"],
                    action="review",
                    severity="high",
                    rule_ids=_clamav_rule_ids(row["clamav_detail"]),
                    site=row["site"],
                    engine="clamav",
                    sha256=row["sha256"],
                    run_id=run_id,
                )
                if incident is not None:
                    new_incidents.append(incident)
        self._notify_incidents(new_incidents)
        both = sum(1 for row in rows if row["antivirus360"] and row["clamav"])
        only_a360 = sum(1 for row in rows if row["antivirus360"] and not row["clamav"])
        only_clamav = sum(1 for row in rows if not row["antivirus360"] and row["clamav"])
        return {
            "ok": True,
            "data": {
                "run_id": run_id,
                "files": len(rows),
                "truncated": truncated,
                "both": both,
                "only_a360": only_a360,
                "only_clamav": only_clamav,
                "a360_hits": both + only_a360,
                "clamav_hits": both + only_clamav,
            },
        }

    def _prune_state(self) -> dict[str, int]:
        """Purga comparaciones antiguas y caché de archivos que ya no existen."""
        comparisons = self.state.prune_comparisons(self.config.retention_days)
        cache = self.state.prune_file_cache()
        vault = 0
        if self.config.vault_retention_days > 0:
            vault = self.vault.prune(
                self.config.vault_retention_days, require_resolved=True
            )
        waf = self.state.prune_waf_events(self.config.retention_days)
        return {"comparisons": comparisons, "cache": cache, "vault": vault, "waf": waf}

    def _ingest_waf_once(self) -> dict[str, Any]:
        with self._waf_ingest_lock:
            domains = site_domains(self.scanner.config.virtual_root)
            events = collect_events(self.config.waf_logs, domains)
            return ingest_events(
                self.state, events, auto_ban=self.config.waf_auto_ban
            )

    async def _waf_loop(self) -> None:
        interval = self.config.waf_poll_interval
        if not self.config.waf_auto_ban or interval <= 0:
            return
        try:
            while True:
                await asyncio.sleep(interval)
                try:
                    await asyncio.to_thread(self._ingest_waf_once)
                except Exception:
                    pass
        except asyncio.CancelledError:
            return

    async def _prune_loop(self) -> None:
        interval = self.config.prune_interval
        if interval <= 0:
            return
        try:
            while True:
                await asyncio.sleep(interval)
                try:
                    await asyncio.to_thread(self._prune_state)
                except Exception:
                    pass
        except asyncio.CancelledError:
            return

    def _refresh_hash_blacklist(self) -> None:
        self.scanner.config.hash_blacklist = frozenset(self.state.hashes())
        self.scanner.config.hash_blacklist_sizes = frozenset(self.state.hash_sizes())

    def _learn_hash(self, relative: Any) -> dict[str, Any]:
        """Marca el hash de una muestra del corpus o de un archivo de sitio."""
        if not isinstance(relative, str) or not relative:
            return {"ok": False, "error": "falta path"}
        corpus = COMPARE_CORPUS.resolve()
        virtual = Path(self.scanner.config.virtual_root).resolve()
        candidate = Path(relative)
        raw_target = candidate if candidate.is_absolute() else (corpus / relative)
        target = None
        for allowed_root in (corpus, virtual):
            try:
                target = resolve_within(raw_target, allowed_root)
                break
            except (OSError, ValueError):
                continue
        if target is None:
            return {"ok": False, "error": "ruta no permitida"}
        if target.is_symlink() or not target.is_file():
            return {"ok": False, "error": "no existe el archivo"}
        try:
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(target, flags)
            with os.fdopen(fd, "rb") as handle:
                info = os.fstat(handle.fileno())
                if not stat.S_ISREG(info.st_mode):
                    return {"ok": False, "error": "no es un archivo regular"}
                max_bytes = int(self.scanner.config.max_file_size)
                if info.st_size > max_bytes:
                    return {"ok": False, "error": "el archivo excede el tamaño máximo permitido"}
                data = handle.read(max_bytes + 1)
                if len(data) > max_bytes:
                    return {"ok": False, "error": "el archivo excede el tamaño máximo permitido"}
        except OSError as exc:
            return {"ok": False, "error": f"no se pudo leer el archivo: {exc}"}
        digest = hashlib.sha256(data).hexdigest()
        with self._rules_lock:
            row_id = self.state.add_hash(digest, path=str(target), size=len(data))
            self._refresh_hash_blacklist()
        return {"ok": True, "data": {"id": row_id, "sha256": digest, "path": str(target)}}

    def _schedule_uninstall(self) -> dict[str, Any]:
        """Programa la desinstalación fuera del cgroup del daemon (sobrevive a su parada)."""
        command = [
            "systemd-run",
            "--on-active=8",
            "--collect",
            "--unit=antivirus360-uninstall",
            "--description=Antivirus360 uninstall",
            "/usr/local/bin/a360",
            "uninstall",
            "--yes",
        ]
        return self._schedule_unit(command, "la desinstalación")

    def _schedule_restart(self) -> dict[str, Any]:
        """Reinicia los servicios fuera del cgroup del daemon (sobrevive al reinicio)."""
        script = (
            "systemctl try-restart antivirus360d; "
            "systemctl try-restart antivirus360-webshield 2>/dev/null || true"
        )
        command = [
            "systemd-run",
            "--on-active=3",
            "--collect",
            "--unit=antivirus360-restart",
            "--description=Antivirus360 restart",
            "/bin/sh",
            "-c",
            script,
        ]
        return self._schedule_unit(command, "el reinicio")

    def _schedule_update(self) -> dict[str, Any]:
        """Actualiza desde git y reinstala fuera del cgroup del daemon."""
        repo = Path(self.config.update_repo)
        if repo.is_symlink() or not repo.is_dir():
            return {
                "ok": False,
                "error": f"repositorio inválido o inexistente: {repo}",
            }
        install = repo / "deploy" / "install.sh"
        if install.is_symlink() or not install.is_file():
            return {
                "ok": False,
                "error": f"no se encontró {install}; configura update_repo",
            }
        branch = str(self.config.update_branch or "").strip()
        allowed_branch_chars = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._/-")
        if (
            not branch
            or len(branch) > 128
            or branch.startswith("-")
            or ".." in branch
            or not all(ch in allowed_branch_chars for ch in branch)
        ):
            return {"ok": False, "error": "rama de actualización inválida"}
        script = (
            f"cd {shlex.quote(str(repo))} && "
            f"git fetch origin && "
            f"git pull --ff-only origin -- {shlex.quote(branch)} && "
            f"bash {shlex.quote(str(install))}"
        )
        command = [
            "systemd-run",
            "--on-active=3",
            "--collect",
            "--unit=antivirus360-update",
            "--description=Antivirus360 update",
            "/bin/bash",
            "-lc",
            script,
        ]
        result = self._schedule_unit(command, "la actualización")
        if result["ok"]:
            result["data"]["log"] = "journalctl -u antivirus360-update"
        return result

    @staticmethod
    def _schedule_unit(command: list[str], what: str) -> dict[str, Any]:
        """Lanza un `systemd-run` transitorio y traduce sus errores."""
        try:
            proc = subprocess.run(
                command, capture_output=True, text=True, timeout=15, check=False
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return {"ok": False, "error": f"no se pudo programar {what}: {exc}"}
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()
            return {
                "ok": False,
                "error": f"no se pudo programar {what}: {detail or proc.returncode}",
            }
        return {"ok": True, "data": {"scheduled": True}}

    def _apply_whitelist(self, report: Any) -> None:
        """Drop findings covered by the whitelist (path + content + rule bound)."""
        for result in report.results:
            if not result.findings:
                continue
            canonical = self._canonical_path(result.path)
            result.findings = [
                finding
                for finding in result.findings
                if not self.state.is_whitelisted(canonical, result.sha256, finding.rule_id)
            ]

    def _clean_path(
        self, path: Path, site: str, *, expected_sha256: str | None = None
    ) -> dict[str, Any]:
        """Aplica extirpaciones AST de alta confianza o cuarentena, con copia previa en el Vault."""
        safe_root = (
            Path(self.scanner.config.virtual_root) / site
            if site
            else Path(self.scanner.config.virtual_root)
        )
        try:
            path = resolve_within(path, safe_root)
        except (OSError, ValueError) as exc:
            return {"ok": False, "error": f"ruta no permitida: {exc}"}
        if expected_sha256 and not path.is_file():
            return {"ok": False, "error": "expected_sha256 requiere un archivo regular"}
        report = self.scanner.scan(path)
        applied: list[dict[str, Any]] = []
        skipped: list[dict[str, Any]] = []
        errors: list[str] = []
        for result in report.results:
            had_findings = bool(result.findings)
            if had_findings:
                canonical = self._canonical_path(result.path)
                result.findings = [
                    finding
                    for finding in result.findings
                    if not self.state.is_whitelisted(canonical, result.sha256, finding.rule_id)
                ]
            removal = (result.ast or {}).get("removal")
            ranges = removal.get("ranges") if isinstance(removal, dict) else None
            if not isinstance(ranges, list):
                ranges = []
            rule_ids = sorted({finding.rule_id for finding in result.findings})
            record: dict[str, Any] = {
                "path": str(result.path),
                "logical_path": result.logical_path,
                "confidence": str(removal.get("confidence", "low")) if isinstance(removal, dict) else "low",
                "ranges": len(ranges),
                "rule_ids": rule_ids,
            }
            if had_findings and not result.findings:
                record["reason"] = "aprobado en lista blanca"
                skipped.append(record)
                continue
            if expected_sha256 and path.is_file() and result.sha256.lower() != expected_sha256:
                record["reason"] = "el archivo cambió desde la detección"
                skipped.append(record)
                continue
            quarantine_reason: str | None = None
            if getattr(result, "kind", "other") == "php_disguised":
                quarantine_reason = "archivo no-PHP con código PHP"
            elif (
                ranges
                and record["confidence"] == "high"
                and removal.get("lint_ok") is True
                and removal.get("would_empty") is True
            ):
                quarantine_reason = "el archivo quedaría vacío"
            if quarantine_reason is not None:
                record["reason"] = quarantine_reason
                try:
                    entry = self.vault.quarantine(
                        path=result.path,
                        site=site,
                        rule_ids=rule_ids,
                        logical_path=result.logical_path,
                        expected_sha256=result.sha256,
                    )
                except (OSError, VaultError) as exc:
                    record["error"] = str(exc)
                    errors.append(f"{result.path}: {exc}")
                    skipped.append(record)
                    continue
                record["action"] = "quarantine"
                record["incident_id"] = entry.incident_id
                applied.append(record)
                # El archivo ya no está: los incidentes del path dejan de aplicar.
                self.state.clear_incidents(self._canonical_path(result.path), site)
                continue
            if not ranges:
                continue
            if record["confidence"] != "high" or removal.get("lint_ok") is not True:
                record["reason"] = "requiere revisión manual"
                skipped.append(record)
                continue
            try:
                entry = apply_removal(
                    result.path,
                    ranges,
                    self.vault,
                    site=site,
                    rule_ids=rule_ids,
                    logical_path=result.logical_path,
                    expected_sha256=result.sha256,
                )
            except (OSError, VaultError) as exc:
                record["error"] = str(exc)
                errors.append(f"{result.path}: {exc}")
                skipped.append(record)
                continue
            record["incident_id"] = entry.incident_id
            applied.append(record)

            # El incidente detectado ya no aplica: se reemplaza por lo que quede.
            remaining = self.scanner.scan(Path(result.path))
            self._apply_whitelist(remaining)
            self.state.clear_incidents(self._canonical_path(result.path), site)
            self._record_report_incidents(remaining, site)
        return {"ok": True, "data": {"applied": applied, "skipped": skipped, "errors": errors}}

    def _record_incident(
        self,
        *,
        path: str,
        action: str,
        severity: str,
        rule_ids: list[str],
        site: str = "",
        incident_uuid: str | None = None,
        engine: str = "a360",
        sha256: str = "",
        run_id: str = "",
    ) -> dict[str, Any] | None:
        """Registra un incidente y lo devuelve solo si es nuevo (para avisar una vez)."""
        path = self._canonical_path(path)
        row_id, created = self.state.record_incident_event(
            path=path,
            action=action,
            severity=severity,
            rule_ids=rule_ids,
            site=site,
            incident_uuid=incident_uuid,
            engine=engine,
            sha256=sha256,
            run_id=run_id,
        )
        if not created:
            return None
        return {
            "id": row_id,
            "site": site,
            "path": path,
            "action": action,
            "severity": severity,
            "rule_ids": rule_ids,
            "engine": engine,
            "sha256": sha256,
        }

    def _notify_incidents(self, incidents: list[dict[str, Any]]) -> None:
        with self._notify_lock:
            notify = self.notify
        if not incidents or not notify.enabled or not notify.admin_email:
            return
        result = notify_incidents(notify, incidents)
        if not result.get("sent"):
            print(f"a360: aviso por correo no enviado: {result.get('error', result.get('detail', ''))}", file=sys.stderr)

    def _notify_set(self, request: dict[str, Any]) -> dict[str, Any]:
        email = str(request.get("admin_email", "") or "").strip()
        enabled = bool(request.get("enabled", True))
        if email and not is_valid_email(email):
            return {"ok": False, "error": "correo del administrador inválido"}
        if enabled and not email:
            return {"ok": False, "error": "indica un correo para activar los avisos"}
        config = NotifyConfig(admin_email=email, enabled=enabled)
        with self._notify_lock:
            try:
                save_notify_config(config, self.config.notify_file)
            except OSError as exc:
                return {"ok": False, "error": f"no se pudo guardar la configuración: {exc}"}
            self.notify = config
        return {"ok": True, "data": config.to_dict()}

    def _notify_test(self) -> dict[str, Any]:
        with self._notify_lock:
            self.notify = load_notify_config(self.config.notify_file)
            notify = self.notify
        if not notify.admin_email:
            return {"ok": False, "error": "configura primero el correo del administrador"}
        result = send_test(NotifyConfig(admin_email=notify.admin_email, enabled=True))
        if not result.get("sent"):
            return {"ok": False, "error": str(result.get("error", "no se pudo enviar el correo"))}
        return {"ok": True, "data": result}

    def _record_report_incidents(
        self, report: Any, site: str, *, engine: str = "a360", run_id: str = ""
    ) -> list[dict[str, Any]]:
        """Guarda como incidentes las detecciones de un escaneo bajo demanda."""
        created: list[dict[str, Any]] = []
        for result in report.results:
            if not result.findings:
                continue
            incident = self._record_incident(
                path=str(result.path),
                action=result.recommended_action.value,
                severity=result.max_severity.value,
                rule_ids=[finding.rule_id for finding in result.findings],
                site=site,
                engine=engine,
                sha256=result.sha256,
                run_id=run_id,
            )
            if incident is not None:
                created.append(incident)
        return created

    def _scan_with_clamav(
        self,
        report: Any,
        site: str,
        new_incidents: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Pasa ClamAV por los mismos archivos (un proceso por lote) y registra sus detecciones."""
        hits: list[dict[str, Any]] = []
        results = [result for result in report.results[:MAX_COMPARE_FILES_PER_SITE] if not result.error]
        paths = [Path(result.path) for result in results]
        detections = (
            clamav_scan_many(paths, "clamdscan", 120.0 + len(paths) * 2.0) if paths else {}
        )
        for result in results:
            detected, detail = detections.get(str(Path(result.path)), (False, ""))
            if not detected:
                continue
            rule_ids = _clamav_rule_ids(detail)
            incident = self._record_incident(
                path=str(result.path),
                action="review",
                severity="high",
                rule_ids=rule_ids,
                site=site,
                engine="clamav",
                sha256=result.sha256,
            )
            if incident is not None and new_incidents is not None:
                new_incidents.append(incident)
            hits.append({"path": str(result.path), "detail": detail, "rule_ids": rule_ids})
        return {"hits": len(hits), "files": hits}

    # -- server ------------------------------------------------------------
    async def serve(self) -> None:
        self._stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                loop.add_signal_handler(sig, self._stop.set)
            except (NotImplementedError, RuntimeError):
                pass

        sock = self.config.socket_path
        sock.parent.mkdir(parents=True, exist_ok=True)
        if sock.exists():
            if stat.S_ISSOCK(sock.stat().st_mode):
                sock.unlink()
            else:
                raise OSError(f"{sock} existe y no es un socket")
        server = await asyncio.start_unix_server(
            self._handle_client, path=str(sock), limit=MAX_REQUEST
        )
        os.chmod(sock, self.config.socket_mode)
        if self.config.socket_group and hasattr(os, "chown"):
            try:
                import grp

                gid = grp.getgrnam(self.config.socket_group).gr_gid
                os.chown(sock, 0, gid)
            except (KeyError, OSError):
                pass
        self._start_watchdog()
        try:
            await asyncio.to_thread(self._prune_state)
        except Exception:
            pass
        prune_task = asyncio.create_task(self._prune_loop())
        waf_task = (
            asyncio.create_task(self._waf_loop())
            if self.config.waf_auto_ban and self.config.waf_poll_interval > 0
            else None
        )
        try:
            async with server:
                await self._stop.wait()
        finally:
            prune_task.cancel()
            if waf_task is not None:
                waf_task.cancel()
            self._stop_watchdog()
            with self._jobs_lock:
                pending_jobs = list(self._job_threads)
            for thread in pending_jobs:
                thread.join(timeout=0.5)
            self.state.close()
            try:
                sock.unlink()
            except OSError:
                pass

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer_uid = _peer_uid(writer)
        error_streak = 0
        try:
            while True:
                try:
                    line = await asyncio.wait_for(reader.readline(), timeout=30.0)
                except asyncio.TimeoutError:
                    await _send(writer, {"ok": False, "error": "tiempo de espera agotado"})
                    break
                except (asyncio.LimitOverrunError, ValueError):
                    await _send(writer, {"ok": False, "error": "petición demasiado grande"})
                    break
                if not line:
                    break
                if len(line) > MAX_REQUEST:
                    await _send(writer, {"ok": False, "error": "petición demasiado grande"})
                    break
                try:
                    request = json.loads(line)
                except json.JSONDecodeError:
                    error_streak += 1
                    await _send(writer, {"ok": False, "error": "JSON inválido"})
                    if error_streak >= 5:
                        break
                    continue
                if not isinstance(request, dict):
                    error_streak += 1
                    await _send(writer, {"ok": False, "error": "se esperaba un objeto JSON"})
                    if error_streak >= 5:
                        break
                    continue
                try:
                    request, auth_scope = self.authenticate_with_scope(request)
                except EnvelopeError as exc:
                    error_streak += 1
                    await _send(writer, {"ok": False, "error": str(exc)})
                    if error_streak >= 5:
                        break
                    continue
                error_streak = 0
                command = request.get("cmd")
                if command in {"scan", "compare_sites"} or command in BLOCKING_COMMANDS:
                    response = await asyncio.to_thread(
                        self.dispatch, request, peer_uid, auth_scope
                    )
                else:
                    response = self.dispatch(request, peer_uid, auth_scope)
                await _send(writer, response)
                if command == "shutdown" and response.get("ok") and self._stop is not None:
                    self._stop.set()
                    break
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass


def run_daemon(config: DaemonConfig, scanner: Scanner) -> None:
    asyncio.run(Daemon(config, scanner).serve())


async def _send(writer: asyncio.StreamWriter, response: dict[str, Any]) -> None:
    writer.write(json.dumps(response, ensure_ascii=False).encode("utf-8") + b"\n")
    await writer.drain()


def _clamav_rule_ids(detail: str) -> list[str]:
    if " FOUND" in detail:
        signature = detail.rsplit(": ", 1)[-1].replace(" FOUND", "").strip()
        return [f"CLAMAV:{signature}"]
    return ["CLAMAV:detectado"]


def _path_uid(path: Path) -> int | None:
    try:
        return path.stat().st_uid
    except OSError:
        return None


def _uid_for_user(name: str) -> int | None:
    try:
        import pwd

        return pwd.getpwnam(name).pw_uid
    except (ImportError, KeyError):
        return None


def _file_sha256(path: Path) -> str | None:
    if path.is_symlink():
        return None
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        digest = hashlib.sha256()
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode):
                return None
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def _valid_sha256(value: str) -> bool:
    return len(value) == 64 and all(char in _HEX_DIGITS for char in value)


def _rss_kb() -> int | None:
    try:
        with open("/proc/self/status", encoding="ascii", errors="ignore") as handle:
            for line in handle:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except OSError:
        return None
    return None


def _valid_site_name(site: str) -> bool:
    return site.startswith("site") and site[4:].isdigit() and len(site) > 4


def _peer_uid(writer: asyncio.StreamWriter) -> int:
    sock = writer.get_extra_info("socket")
    if sock is None or not hasattr(socket, "SO_PEERCRED"):
        return -1
    try:
        raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", raw)
        return int(uid)
    except OSError:
        return -1
