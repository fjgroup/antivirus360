from __future__ import annotations

import argparse
import hashlib
import json
import socket
import sys
from pathlib import Path

from . import __version__
from .cms import (
    WordpressError,
    build_manifest_from_archive,
    detect_joomla,
    detect_laravel,
    detect_moodle,
    detect_wordpress,
    load_manifest,
    restore_wordpress,
    save_manifest,
    verify_joomla,
    verify_laravel,
    verify_moodle,
    verify_wordpress,
)
from .compare import compare_corpus, compare_paths, render_path_report, render_report
from .config import ScannerConfig
from .core import StateStore
from .daemon import DaemonConfig, run_daemon
from .db import (
    apply_findings,
    discover_databases,
    restore_snapshot_from_source,
    scan_database,
)
from .db.backend import PYMYSQL_AVAILABLE, PymysqlDatabase
from .models import ScanReport, Severity
from .paths import SitePathResolver, site_webroots
from .rules_check import check_rules, collect_files, render_report as render_rules_report
from .scanner.engine import Scanner, default_rules_dir
from .security import (
    DEFAULT_TOKENS_DIR,
    issue_site_token,
    list_site_tokens,
    load_secret,
    revoke_site_token,
    sign_envelope,
)
from .simulate import run_simulation
from .vault import DEFAULT_VAULT, Vault, VaultError, apply_removal
from .watchdog import Monitor


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="a360",
        description="Antivirus360: escáner de malware en modo solo lectura para ApisCP",
    )
    parser.add_argument("--version", action="version", version=f"antivirus360 {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="escanea archivos o directorios (no modifica nada)")
    scan.add_argument("paths", nargs="*", help="archivos o directorios a escanear")
    scan.add_argument(
        "--all-sites",
        action="store_true",
        help="escanea el webroot de todos los sitios ApisCP (shadow/var/www)",
    )
    scan.add_argument("--json", action="store_true", help="salida JSON")
    scan.add_argument("--output", type=Path, help="guardar el informe en un archivo")
    _add_engine_options(scan)
    scan.add_argument("--quiet", action="store_true", help="no mostrar progreso")

    capabilities = sub.add_parser("capabilities", help="muestra qué motores están disponibles")
    _add_engine_options(capabilities)

    resolve = sub.add_parser("resolve", help="muestra el mapeo BoxFS de una ruta")
    resolve.add_argument("path", help="ruta física (shadow/ o fst/)")
    resolve.add_argument(
        "--virtual-root", type=Path, default=Path("/home/virtual"), help="raíz de ApisCP BoxFS"
    )

    clean = sub.add_parser("clean", help="aplica la limpieza quirúrgica planificada (--apply para escribir)")
    clean.add_argument("paths", nargs="+", help="archivos o directorios a limpiar")
    _add_engine_options(clean)
    clean.add_argument("--apply", action="store_true", help="escribir los cambios (sin esto es simulación)")
    clean.add_argument("--vault", type=Path, default=DEFAULT_VAULT, help="raíz del Vault")
    clean.add_argument(
        "--min-confidence",
        choices=["medium", "high"],
        default="high",
        help="confianza mínima del plan AST",
    )
    clean.add_argument("--json", action="store_true", help="salida JSON")
    clean.add_argument("--quiet", action="store_true", help="no mostrar progreso")

    restore = sub.add_parser("restore", help="restaura un archivo desde el Vault")
    restore.add_argument("incident", help="ID del incidente")
    restore.add_argument("--vault", type=Path, default=DEFAULT_VAULT, help="raíz del Vault")
    restore.add_argument("--path", help="ruta esperada (verificación de seguridad)")
    restore.add_argument("--json", action="store_true")

    vault = sub.add_parser("vault", help="lista los incidentes guardados en el Vault")
    vault.add_argument("--vault", type=Path, default=DEFAULT_VAULT, help="raíz del Vault")
    vault.add_argument("--site", help="filtrar por sitio (siteXX)")
    vault.add_argument("--json", action="store_true")

    cms = sub.add_parser("cms", help="verifica la integridad de WordPress por checksums oficiales")
    cms.add_argument("path", help="raíz del sitio WordPress")
    cms.add_argument(
        "--cache-dir",
        type=Path,
        default=Path("/var/lib/antivirus360/checksums"),
        help="caché de manifiestos y paquetes oficiales",
    )
    cms.add_argument("--locale", help="locale del manifiesto (por defecto el de la instalación)")
    cms.add_argument("--offline", action="store_true", help="usar solo manifiestos en caché")
    cms.add_argument(
        "--restore", action="store_true", help="restaurar archivos core modificados/faltantes"
    )
    cms.add_argument("--package", type=Path, help="paquete oficial local (tar.gz/zip) para restaurar")
    cms.add_argument("--vault", type=Path, default=DEFAULT_VAULT, help="raíz del Vault")
    cms.add_argument(
        "--cms",
        choices=["auto", "wordpress", "joomla", "moodle", "laravel"],
        default="auto",
        help="tipo de CMS (por defecto se autodetecta)",
    )
    cms.add_argument("--manifest", type=Path, help="manifiesto JSON de hashes (Joomla/Moodle)")
    cms.add_argument("--json", action="store_true")

    manifest = sub.add_parser("manifest", help="genera un manifiesto de hashes desde un paquete oficial")
    manifest.add_argument("package", type=Path, help="paquete oficial (tar.gz/zip)")
    manifest.add_argument("--output", type=Path, required=True, help="manifiesto JSON de salida")
    manifest.add_argument("--strip-prefix", help="componente inicial a quitar (ej. wordpress, moodle)")

    db = sub.add_parser("db", help="escanea bases de datos de sitios y planifica la limpieza")
    db.add_argument("path", help="raíz del sitio (busca wp-config.php, configuration.php, config.php, .env)")
    db.add_argument("--table", action="append", default=None, help="tabla concreta (repetible)")
    db.add_argument("--max-rows", type=int, default=100_000, help="máximo de filas por tabla")
    db.add_argument("--apply", action="store_true", help="escribir la limpieza (con snapshot en el Vault)")
    db.add_argument("--vault", type=Path, default=DEFAULT_VAULT, help="raíz del Vault")
    db.add_argument("--json", action="store_true")

    watch = sub.add_parser("watch", help="vigila cambios en tiempo real con fanotify (Linux)")
    watch.add_argument("paths", nargs="+", help="rutas o montajes a vigilar")
    watch.add_argument("--debounce", type=float, default=0.15, help="agrupación de eventos (segundos)")
    watch.add_argument("--duration", type=float, default=None, help="detenerse tras N segundos")
    watch.add_argument(
        "--state-db",
        type=Path,
        default=Path("/var/lib/antivirus360/state.db"),
        help="base SQLite de caché e incidentes",
    )
    watch.add_argument("--no-scan", action="store_true", help="solo registrar eventos, sin escanear")
    _add_engine_options(watch)

    daemon = sub.add_parser("daemon", help="demonio antivirus360d sobre Unix Socket")
    daemon_sub = daemon.add_subparsers(dest="daemon_command")
    daemon_run = daemon_sub.add_parser("run", help="inicia el demonio en primer plano")
    daemon_run.add_argument(
        "--socket", type=Path, default=Path("/run/antivirus360/daemon.sock")
    )
    daemon_run.add_argument(
        "--socket-group",
        default="root",
        help="grupo dueño del socket (debe coincidir con el gid efectivo de PHP-FPM del panel)",
    )
    daemon_run.add_argument("--socket-mode", default="0660", help="permisos octales del socket")
    daemon_run.add_argument(
        "--state-db", type=Path, default=Path("/var/lib/antivirus360/state.db")
    )
    daemon_run.add_argument(
        "--retention-days",
        type=int,
        default=180,
        help="días que se conservan las comparaciones A360 vs ClamAV (0 = sin límite)",
    )
    daemon_run.add_argument(
        "--vault-retention-days",
        type=int,
        default=90,
        help="días que se conservan snapshots del Vault ya restaurados/aplicados (0 = sin límite)",
    )
    daemon_run.add_argument(
        "--waf-log",
        action="append",
        type=Path,
        default=None,
        help="log de ModSecurity/Snuffleupagus a leer (repetible; por defecto /var/log/httpd/error_log)",
    )
    daemon_run.add_argument(
        "--waf-auto-ban",
        action="store_true",
        help="banea en Fail2ban las IPs públicas de eventos graves (opt-in)",
    )
    daemon_run.add_argument(
        "--waf-poll-interval",
        type=float,
        default=60.0,
        help="intervalo en segundos para ingerir logs WAF si --waf-auto-ban está activo",
    )
    daemon_run.add_argument(
        "--rules-feed-manifest", default="", help="URL del manifest.json firmado del feed de reglas"
    )
    daemon_run.add_argument(
        "--rules-feed-archive", default="", help="URL del ZIP de reglas YARA del feed"
    )
    daemon_run.add_argument(
        "--rules-feed-clamav", default="", help="URL del ZIP de firmas ClamAV del feed"
    )
    daemon_run.add_argument(
        "--rules-feed-key", default="", help="fingerprint GPG esperado para el feed"
    )
    daemon_run.add_argument(
        "--rules-feed-dest",
        type=Path,
        default=Path("/etc/antivirus360/rules"),
        help="directorio de instalación del feed",
    )
    daemon_run.add_argument(
        "--update-repo",
        type=Path,
        default=Path("/root/a360"),
        help="checkout git desde el que el panel actualiza e reinstala",
    )
    daemon_run.add_argument(
        "--update-branch", default="main", help="rama que descarga la actualización"
    )
    daemon_run.add_argument(
        "--secret-file",
        type=Path,
        default=Path("/etc/antivirus360/panel.secret"),
        help="secreto root/CLI para firmar peticiones (si no existe ninguno, fail-closed)",
    )
    daemon_run.add_argument(
        "--panel-token-file",
        type=Path,
        default=Path("/etc/antivirus360/panel.token"),
        help="token HMAC separado para el panel ApisCP (sin privilegios root)",
    )
    daemon_run.add_argument(
        "--tokens-dir",
        type=Path,
        default=DEFAULT_TOKENS_DIR,
        help="directorio de tokens HMAC aislados por sitio (siteN.token)",
    )
    daemon_run.add_argument(
        "--notify-file",
        type=Path,
        default=Path("/etc/antivirus360/notify.json"),
        help="configuración del correo de avisos del administrador",
    )
    daemon_run.add_argument(
        "--watch",
        action="append",
        default=None,
        metavar="RUTA",
        help="vigilar en tiempo real (repetible)",
    )
    daemon_run.add_argument("--watch-debounce", type=float, default=0.15)
    daemon_run.add_argument(
        "--watch-remediate",
        action="store_true",
        help="aplica limpieza segura (AST de alta confianza o cuarentena) en tiempo real",
    )
    _add_engine_options(daemon_run)
    daemon_status = daemon_sub.add_parser("status", help="consulta el demonio en ejecución")
    daemon_status.add_argument(
        "--socket", type=Path, default=Path("/run/antivirus360/daemon.sock")
    )
    daemon_prune = daemon_sub.add_parser(
        "prune", help="purga comparaciones antiguas y caché huérfana"
    )
    daemon_prune.add_argument(
        "--socket", type=Path, default=Path("/run/antivirus360/daemon.sock")
    )
    daemon_scan_all = daemon_sub.add_parser(
        "scan-all", help="escanea todos los sitios vía demonio (registra incidentes)"
    )
    daemon_scan_all.add_argument(
        "--socket", type=Path, default=Path("/run/antivirus360/daemon.sock")
    )
    daemon_scan_all.add_argument("--virtual-root", type=Path, default=Path("/home/virtual"))
    daemon_analyze = daemon_sub.add_parser(
        "analyze", help="analiza todos los sitios con A360 y ClamAV vía demonio"
    )
    daemon_analyze.add_argument(
        "--socket", type=Path, default=Path("/run/antivirus360/daemon.sock")
    )

    shield = sub.add_parser(
        "webshield",
        help="proxy inverso opcional con desafío JavaScript Proof-of-Work (WebShield Nivel B)",
    )
    shield.add_argument(
        "--listen", default="127.0.0.1:8081", help="dirección donde escucha el proxy (host:puerto)"
    )
    shield.add_argument(
        "--backend", default="127.0.0.1:8080", help="servidor de origen al que reenvía (host:puerto)"
    )
    shield.add_argument(
        "--secret-file",
        type=Path,
        default=Path("/etc/antivirus360/shield.secret"),
        help="secreto para firmar desafíos y cookies",
    )
    shield.add_argument("--difficulty", type=int, default=4, help="ceros hexadecimales exigidos al PoW")
    shield.add_argument("--cookie-ttl", type=int, default=86400, help="validez de la cookie (segundos)")
    shield.add_argument("--challenge-ttl", type=int, default=300, help="validez del desafío (segundos)")
    shield.add_argument("--rate-limit", type=int, default=30, help="peticiones por ventana antes de desafiar")
    shield.add_argument("--rate-window", type=float, default=60.0, help="ventana de tasa (segundos)")
    shield.add_argument("--cookie-secure", action="store_true", help="marcar la cookie como Secure (HTTPS)")
    shield.add_argument(
        "--trust-proxy",
        action="store_true",
        help="usar CF-Connecting-IP/X-Forwarded-For como IP del cliente",
    )
    shield.add_argument(
        "--trusted-proxy",
        action="append",
        metavar="CIDR",
        help="red de proxies de confianza para --trust-proxy (repetible; por defecto loopback)",
    )
    shield.add_argument(
        "--max-connections", type=int, default=256, help="conexiones concurrentes máximas"
    )
    shield.add_argument(
        "--client-timeout", type=float, default=30.0, help="timeout de lectura del cliente (segundos)"
    )
    shield.add_argument(
        "--max-response-bytes",
        type=int,
        default=50 * 1024 * 1024,
        help="tamaño máximo de respuesta del backend",
    )
    shield.add_argument(
        "--reputation-file",
        action="append",
        metavar="RUTA",
        help="lista IP/CIDR de reputación (FireHOL, CrowdSec...; repetible)",
    )
    shield.add_argument(
        "--reputation-block",
        action="store_true",
        help="bloquea (403) las IPs reputadas en vez de exigirles el desafío",
    )

    rules_update = sub.add_parser(
        "rules-update", help="instala un feed firmado (GPG) de reglas YARA y firmas ClamAV"
    )
    rules_update.add_argument("--manifest", required=True, help="URL del manifest.json")
    rules_update.add_argument("--archive", required=True, help="URL del ZIP de reglas YARA")
    rules_update.add_argument("--clamav", default="", help="URL del ZIP de firmas ClamAV")
    rules_update.add_argument("--key", default="", help="fingerprint GPG esperado (opcional)")
    rules_update.add_argument(
        "--dest", type=Path, default=Path("/etc/antivirus360/rules"), help="directorio destino"
    )
    rules_update.add_argument(
        "--clamav-db-dir",
        type=Path,
        default=Path("/var/lib/clamav"),
        help="directorio de firmas ClamAV donde sincronizar el feed",
    )

    hostaudit = sub.add_parser(
        "hostaudit",
        help="audita cron, claves SSH, procesos de sitios y cola de correo (solo lectura)",
    )
    hostaudit.add_argument(
        "--virtual-root", type=Path, default=Path("/home/virtual"), help="raíz de sitios ApisCP"
    )
    hostaudit.add_argument(
        "--mail-threshold", type=int, default=50, help="mensajes en cola por sitio antes de alertar"
    )
    hostaudit.add_argument("--json", action="store_true")

    tokens = sub.add_parser(
        "tokens", help="gestiona tokens HMAC separados por sitio (siteN)"
    )
    tokens_sub = tokens.add_subparsers(dest="tokens_command")
    tokens_list = tokens_sub.add_parser("list", help="lista los tokens de sitio activos")
    tokens_list.add_argument("--tokens-dir", type=Path, default=DEFAULT_TOKENS_DIR)
    tokens_list.add_argument("--json", action="store_true")
    tokens_issue = tokens_sub.add_parser("issue", help="genera o rota un token exclusivo para un sitio")
    tokens_issue.add_argument("--site", required=True, help="identificador del sitio (ej. site1)")
    tokens_issue.add_argument("--tokens-dir", type=Path, default=DEFAULT_TOKENS_DIR)
    tokens_issue.add_argument("--json", action="store_true")
    tokens_revoke = tokens_sub.add_parser("revoke", help="revoca el token exclusivo de un sitio")
    tokens_revoke.add_argument("--site", required=True, help="identificador del sitio (ej. site1)")
    tokens_revoke.add_argument("--tokens-dir", type=Path, default=DEFAULT_TOKENS_DIR)
    tokens_revoke.add_argument("--json", action="store_true")

    simulate = sub.add_parser(
        "simulate", help="simula un sitio infectado y valida el comportamiento de Antivirus360"
    )
    simulate.add_argument("--workdir", type=Path, help="directorio de trabajo (por defecto temporal)")
    simulate.add_argument("--keep", action="store_true", help="conservar el directorio de trabajo")
    simulate.add_argument("--json", action="store_true")
    _add_engine_options(simulate)

    compare = sub.add_parser(
        "compare",
        help="compara Antivirus360 con ClamAV sobre una ruta real o un corpus etiquetado",
    )
    compare.add_argument(
        "target",
        nargs="?",
        type=Path,
        help="archivo o directorio real (por defecto /home/virtual); "
        "si contiene infected/ y clean/ se calculan métricas",
    )
    compare.add_argument("--clamscan", default="clamscan", help="binario de ClamAV")
    compare.add_argument(
        "--all-sites", action="store_true", help="compara los webroots de todos los sitios"
    )
    compare.add_argument(
        "--max-files", type=int, default=3000, help="límite de archivos a comparar"
    )
    compare.add_argument("--json", action="store_true")
    _add_engine_options(compare)

    rules_check = sub.add_parser(
        "rules-check",
        help="valida reglas YARA contra muestras infectadas y archivos limpios",
    )
    rules_check.add_argument(
        "--rules",
        action="append",
        default=None,
        metavar="RUTA",
        help="regla o directorio de reglas (repetible; por defecto rules/yara)",
    )
    rules_check.add_argument(
        "--sample",
        action="append",
        required=True,
        metavar="RUTA",
        help="muestra que la regla debe detectar (repetible)",
    )
    rules_check.add_argument(
        "--clean",
        action="append",
        default=None,
        metavar="RUTA",
        help="archivo o directorio limpio que no debe disparar (repetible)",
    )
    rules_check.add_argument("--json", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    if sys.platform == "win32":
        for stream in (sys.stdout, sys.stderr):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
            except Exception:
                pass
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "capabilities":
        with Scanner(_config_from_args(args, require_paths=False)) as scanner:
            print(json.dumps(scanner.capabilities(), indent=2, ensure_ascii=False))
        return 0
    if args.command == "resolve":
        resolved = SitePathResolver(args.virtual_root).resolve(args.path)
        print(
            json.dumps(
                {
                    "physical": str(resolved.physical),
                    "view": str(resolved.view),
                    "logical": resolved.logical,
                    "site": resolved.site,
                    "layer": resolved.layer,
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0
    if args.command == "clean":
        return _run_clean(args)
    if args.command == "restore":
        return _run_restore(args)
    if args.command == "vault":
        return _run_vault_list(args)
    if args.command == "cms":
        return _run_cms(args)
    if args.command == "manifest":
        return _run_manifest(args)
    if args.command == "db":
        return _run_db(args)
    if args.command == "hostaudit":
        return _run_hostaudit(args)
    if args.command == "tokens":
        return _run_tokens(args)
    if args.command == "rules-update":
        return _run_rules_update(args)
    if args.command == "watch":
        return _run_watch(args)
    if args.command == "daemon":
        return _run_daemon(args)
    if args.command == "webshield":
        return _run_webshield(args)
    if args.command == "simulate":
        return _run_simulate(args)
    if args.command == "compare":
        return _run_compare(args)
    if args.command == "rules-check":
        return _run_rules_check(args)
    if args.command != "scan":
        parser.print_help()
        return 2
    return _run_scan(args)


def _run_scan(args: argparse.Namespace) -> int:
    config = _config_from_args(args, require_paths=True)
    paths = list(args.paths)
    if args.all_sites:
        paths.extend(
            str(path)
            for path in sorted(Path(config.virtual_root).glob("site*/shadow/var/www"))
            if path.is_dir()
        )
    if not paths:
        print("a360: indica una ruta o usa --all-sites", file=sys.stderr)
        return 2
    reports: list[ScanReport] = []
    exit_code = 0
    try:
        with Scanner(config) as scanner:
            for raw_path in paths:
                path = Path(raw_path)
                if not path.exists():
                    print(f"a360: no existe: {path}", file=sys.stderr)
                    exit_code = 2
                    continue
                progress = None if args.quiet or args.json else _progress_printer()
                report = scanner.scan(path, progress=progress)
                reports.append(report)
                if report.errors:
                    exit_code = max(exit_code, 2)
                if report.findings_count:
                    exit_code = max(exit_code, 1)
    except FileNotFoundError as exc:
        print(f"a360: {exc}", file=sys.stderr)
        return 2

    if not reports:
        return exit_code or 2
    payload: object = (
        [report.to_dict() for report in reports]
        if len(reports) > 1
        else reports[0].to_dict()
    )
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        print(f"informe guardado en {args.output}")
    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        for report in reports:
            _print_human(report)
    return exit_code


def _config_from_args(args: argparse.Namespace, require_paths: bool) -> ScannerConfig:
    data: dict[str, object] = {}
    config_path = getattr(args, "config", None)
    if config_path:
        data = json.loads(config_path.read_text(encoding="utf-8"))
    config = ScannerConfig.from_dict(data)

    max_size = getattr(args, "max_size", None)
    if max_size is not None:
        config.max_file_size = int(max_size * 1024 * 1024)
    if getattr(args, "include_hidden", False):
        config.include_hidden = True
    if getattr(args, "follow_symlinks", False):
        config.follow_symlinks = True
    excludes = getattr(args, "exclude", None)
    if excludes:
        config.exclude_globs = tuple(excludes)
    virtual_root = getattr(args, "virtual_root", None)
    if virtual_root:
        config.virtual_root = virtual_root
    if getattr(args, "no_yara", False):
        config.enable_yara = False
    if getattr(args, "no_php_ast", False):
        config.enable_php_ast = False
    php_worker = getattr(args, "php_worker", None)
    if php_worker:
        config.php_worker = php_worker
    php_workers = getattr(args, "php_workers", None)
    if php_workers:
        config.php_workers = max(1, int(php_workers))
    php_binary = getattr(args, "php_binary", None)
    if php_binary:
        config.php_binary = php_binary
    php_timeout = getattr(args, "php_timeout", None)
    if php_timeout is not None:
        config.php_timeout = php_timeout
    rules_dir = getattr(args, "rules_dir", None)
    if rules_dir:
        config.rules_dir = rules_dir
    min_severity = getattr(args, "min_severity", None)
    if min_severity:
        config.min_severity = Severity.parse(min_severity)
    return config


def _progress_printer():
    state = {"count": 0}

    def progress(path: str) -> None:
        state["count"] += 1
        if state["count"] % 25 == 0:
            print(f"  ... {state['count']} archivos ({path})", file=sys.stderr)

    return progress


def _print_human(report: ScanReport) -> None:
    print(f"\nAntivirus360  raíz: {report.root}")
    print(
        f"  archivos escaneados: {report.files_scanned}  "
        f"omitidos: {report.files_skipped}  "
        f"bytes: {report.bytes_scanned}  "
        f"duración: {report.duration_seconds:.2f}s"
    )
    capabilities = report.capabilities
    yara_info = capabilities.get("yara", {}) if isinstance(capabilities, dict) else {}
    php_info = capabilities.get("php_ast", {}) if isinstance(capabilities, dict) else {}
    print(
        f"  motores: YARA={'sí' if yara_info.get('enabled') else 'no'}"
        f"({yara_info.get('reason') or 'ok'})  "
        f"PHP-AST={'sí' if php_info.get('available') else 'no'}"
        f"({php_info.get('reason') or 'ok'})"
    )

    for result in report.results:
        if not result.findings and not result.error:
            continue
        print(f"\n  [{result.max_severity.value.upper()}] {result.path}")
        print(f"    lógico: {result.logical_path}  acción: {result.recommended_action.value}")
        if result.error:
            print(f"    error: {result.error}")
        for finding in result.findings:
            location = f"línea {finding.line}: " if finding.line else ""
            print(f"    - {finding.rule_id} ({finding.severity.value}) {location}{finding.title}")
            if finding.snippet:
                print(f"      {finding.snippet}")
        removal = (result.ast or {}).get("removal") if result.ast else None
        if isinstance(removal, dict) and removal.get("ranges"):
            print(
                f"    plan quirúrgico: {len(removal['ranges'])} rango(s), "
                f"lint={'ok' if removal.get('lint_ok') else 'falla'}, "
                f"confianza={removal.get('confidence')}"
            )

    if report.errors:
        print("\n  errores:")
        for error in report.errors:
            print(f"    - {error}")

    if report.findings_count == 0:
        print("\n  Sin detecciones.")
    else:
        print(
            f"\n  Resumen: {report.findings_count} detección(es) en "
            f"{report.infected_files} archivo(s); severidad máxima: "
            f"{report.highest_severity().value}."
        )


def _add_engine_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--config", type=Path, help="configuración JSON")
    parser.add_argument("--max-size", type=float, metavar="MB", help="tamaño máximo por archivo")
    parser.add_argument("--include-hidden", action="store_true", help="incluir archivos ocultos")
    parser.add_argument("--follow-symlinks", action="store_true", help="seguir enlaces simbólicos")
    parser.add_argument("--exclude", action="append", default=None, metavar="GLOB", help="excluir rutas (repetible)")
    parser.add_argument("--virtual-root", type=Path, help="raíz de BoxFS (por defecto /home/virtual)")
    parser.add_argument("--no-yara", action="store_true", help="desactivar reglas YARA")
    parser.add_argument("--no-php-ast", action="store_true", help="desactivar el worker AST de PHP")
    parser.add_argument("--php-worker", type=Path, help="ruta a php-ast-worker/bin/worker.php")
    parser.add_argument("--php-binary", help="binario PHP (por defecto php)")
    parser.add_argument("--php-timeout", type=float, metavar="SEG", help="timeout del worker PHP")
    parser.add_argument(
        "--php-workers", type=int, metavar="N", help="workers PHP AST en paralelo (por defecto 1)"
    )
    parser.add_argument("--rules-dir", type=Path, help="directorio de reglas YARA")
    parser.add_argument(
        "--min-severity",
        choices=[severity.value for severity in Severity],
        help="severidad mínima",
    )


def _run_clean(args: argparse.Namespace) -> int:
    config = _config_from_args(args, require_paths=True)
    safe_root = config.virtual_root if getattr(args, "virtual_root", None) else None
    if safe_root is None and len(args.paths) == 1:
        single = Path(args.paths[0]).resolve(strict=False)
        if SitePathResolver(config.virtual_root).resolve(single).site:
            safe_root = config.virtual_root
        else:
            safe_root = single.parent
    vault = Vault(args.vault, safe_root=safe_root)
    resolver = SitePathResolver(config.virtual_root)
    planned: list[dict[str, object]] = []
    applied: list[dict[str, object]] = []
    exit_code = 0

    with Scanner(config) as scanner:
        for raw_path in args.paths:
            path = Path(raw_path)
            if not path.exists():
                print(f"a360: no existe: {path}", file=sys.stderr)
                return 2
            progress = None if args.quiet or args.json else _progress_printer()
            report = scanner.scan(path, progress=progress)
            if report.errors:
                exit_code = 2
            for result in report.results:
                removal = (result.ast or {}).get("removal")
                if not isinstance(removal, dict) or not removal.get("ranges"):
                    continue
                confidence = str(removal.get("confidence", "low"))
                if confidence == "low":
                    continue
                if args.min_confidence == "high" and confidence != "high":
                    continue
                if removal.get("lint_ok") is not True:
                    continue
                ranges = removal["ranges"]
                rule_ids = sorted(
                    {str(rule) for item in ranges for rule in item.get("rule_ids", [])}
                )
                record: dict[str, object] = {
                    "path": result.path,
                    "logical_path": result.logical_path,
                    "confidence": confidence,
                    "ranges": len(ranges),
                    "rule_ids": rule_ids,
                }
                if removal.get("would_empty") is True:
                    record["reason"] = "el archivo quedaría vacío; requiere cuarentena"
                    planned.append(record)
                    continue
                if not args.apply:
                    planned.append(record)
                    continue
                site = resolver.resolve(result.path).site
                try:
                    entry = apply_removal(
                        result.path,
                        ranges,
                        vault,
                        site=site,
                        rule_ids=rule_ids,
                        logical_path=result.logical_path,
                        expected_sha256=result.sha256,
                    )
                except (OSError, VaultError) as exc:
                    record["error"] = str(exc)
                    planned.append(record)
                    exit_code = 2
                    continue
                record["incident_id"] = entry.incident_id
                applied.append(record)

    payload = {"apply": bool(args.apply), "planned": planned, "applied": applied}
    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        if not planned and not applied:
            print("Nada que limpiar con la confianza mínima solicitada.")
        for record in planned:
            suffix = f"  error: {record['error']}" if "error" in record else ""
            print(f"[simulación] {record['path']}  reglas={record['rule_ids']}{suffix}")
        for record in applied:
            print(
                f"[limpiado]   {record['path']}  incidente={record['incident_id']}"
                f"  reglas={record['rule_ids']}"
            )
        if planned and not args.apply:
            print("Nada escrito: vuelve a ejecutar con --apply para aplicar la limpieza.")

    if exit_code == 0 and (planned or applied):
        exit_code = 1
    return exit_code


def _run_restore(args: argparse.Namespace) -> int:
    vault = Vault(args.vault)
    try:
        entry = vault.load(args.incident)
        if entry.metadata.get("kind") == "db_row":
            restored = restore_snapshot_from_source(vault, args.incident)
            label = f"{restored['table']}.{restored['column']} {restored['keys']}"
            if args.json:
                print(json.dumps({"incident": args.incident, "restored": restored}, indent=2, ensure_ascii=False))
            else:
                print(f"Restaurado {label} desde el incidente {args.incident}")
            return 0
        raw_target = str(entry.metadata.get("path", ""))
        safe_root: Path | None = None
        if raw_target.startswith("/home/virtual/"):
            safe_root = Path("/home/virtual")
        elif args.path:
            safe_root = Path(args.path).resolve(strict=False).parent
        scoped_vault = Vault(args.vault, safe_root=safe_root)
        target = scoped_vault.restore(args.incident, expected_path=args.path)
    except (VaultError, OSError, RuntimeError) as exc:
        print(f"a360: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps({"incident": args.incident, "restored": str(target)}, indent=2))
    else:
        print(f"Restaurado {target} desde el incidente {args.incident}")
    return 0


def _run_vault_list(args: argparse.Namespace) -> int:
    entries = Vault(args.vault).list(args.site)
    rows = [
        {
            "incident_id": entry.incident_id,
            "site": entry.site,
            "path": entry.metadata.get("path"),
            "action": entry.metadata.get("action"),
            "created_at": entry.metadata.get("created_at"),
            "applied_at": entry.metadata.get("applied_at"),
            "restored_at": entry.metadata.get("restored_at"),
            "kind": entry.metadata.get("kind"),
        }
        for entry in entries
    ]
    if args.json:
        print(json.dumps(rows, indent=2, ensure_ascii=False))
    elif not rows:
        print("El Vault está vacío.")
    else:
        for row in rows:
            print(f"{row['incident_id']}  {row['site']}  {row['action']}  {row['path']}")
    return 0


def _run_cms(args: argparse.Namespace) -> int:
    path = Path(args.path)
    cms_type = args.cms
    if cms_type == "auto":
        if detect_wordpress(path) is not None:
            cms_type = "wordpress"
        elif detect_joomla(path) is not None:
            cms_type = "joomla"
        elif detect_moodle(path) is not None:
            cms_type = "moodle"
        elif detect_laravel(path) is not None:
            cms_type = "laravel"
        else:
            print(f"a360: no se detectó un CMS soportado en {path}", file=sys.stderr)
            return 2
    if cms_type == "wordpress":
        return _run_cms_wordpress(args)
    if cms_type == "laravel":
        return _run_cms_laravel(args)
    return _run_cms_tree(args, cms_type)


def _run_cms_tree(args: argparse.Namespace, cms_type: str) -> int:
    path = Path(args.path)
    if cms_type == "joomla":
        installation = detect_joomla(path)
        version = getattr(installation, "version", "")
    else:
        installation = detect_moodle(path)
        version = getattr(installation, "release", "")
    if installation is None:
        print(f"a360: no se detectó {cms_type} en {path}", file=sys.stderr)
        return 2
    if not args.manifest:
        print(
            f"a360: {cms_type} requiere --manifest "
            "(genera uno con 'a360 manifest <paquete> --output <json>')",
            file=sys.stderr,
        )
        return 2

    manifest = load_manifest(args.manifest)
    report = verify_joomla(path, manifest) if cms_type == "joomla" else verify_moodle(path, manifest)
    payload = {
        "cms": cms_type,
        "version": version,
        "root": str(path),
        "report": report.to_dict(),
    }
    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"{cms_type} {version} en {path}")
        print(
            f"  modificados: {len(report.modified)}  faltantes: {len(report.missing)}"
            f"  extraños: {len(report.extra)}"
        )
        for label, items in (
            ("modificado", report.modified),
            ("faltante", report.missing),
            ("extraño", report.extra),
        ):
            for item in items[:20]:
                print(f"    - [{label}] {item}")
            if len(items) > 20:
                print(f"    ... y {len(items) - 20} más")
    return 1 if report.issues else 0


def _run_cms_laravel(args: argparse.Namespace) -> int:
    path = Path(args.path)
    installation = detect_laravel(path)
    if installation is None:
        print(f"a360: no se detectó Laravel en {path}", file=sys.stderr)
        return 2
    report = verify_laravel(path)
    payload = {
        "cms": "laravel",
        "root": str(path),
        "framework": installation.framework_version,
        "report": report.to_dict(),
    }
    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"Laravel ({installation.framework_version}) en {path}")
        if report.error:
            print(f"  error: {report.error}")
        print(
            f"  paquetes faltantes: {len(report.missing)}  extra: {len(report.extra)}"
            f"  versiones distintas: {len(report.version_mismatch)}"
        )
        for name in report.missing[:20]:
            print(f"    - [faltante] {name}")
        for name in report.extra[:20]:
            print(f"    - [extra] {name}")
        for item in report.version_mismatch[:20]:
            print(f"    - [versión] {item['package']}: lock={item['locked']} instalado={item['installed']}")
    if report.error:
        return 2
    return 1 if report.issues else 0


def _run_manifest(args: argparse.Namespace) -> int:
    try:
        manifest = build_manifest_from_archive(args.package, strip_prefix=args.strip_prefix)
    except Exception as exc:
        print(f"a360: no se pudo leer el paquete: {exc}", file=sys.stderr)
        return 2
    if not manifest:
        print("a360: el paquete no contiene archivos", file=sys.stderr)
        return 2
    save_manifest(args.output, manifest)
    print(f"{len(manifest)} archivos escritos en {args.output}")
    return 0


def _run_compare(args: argparse.Namespace) -> int:
    config = _config_from_args(args, require_paths=False)
    if getattr(args, "all_sites", False):
        targets = [path for _, path in site_webroots(config.virtual_root)]
        if not targets:
            print("a360: no hay sitios bajo /home/virtual", file=sys.stderr)
            return 2
    else:
        targets = [args.target or Path("/home/virtual")]
    results = []
    for target in targets:
        labeled = (target / "infected").is_dir() and (target / "clean").is_dir()
        try:
            if labeled:
                report = compare_corpus(target, config, clamscan=args.clamscan)
            else:
                report = compare_paths(
                    target,
                    config,
                    clamscan=args.clamscan,
                    max_files=max(1, args.max_files),
                )
        except FileNotFoundError as exc:
            print(f"a360: {exc}", file=sys.stderr)
            return 2
        results.append((labeled, report))
    if args.json:
        payload = [report for _, report in results]
        print(
            json.dumps(
                payload[0] if len(payload) == 1 else payload,
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        for index, (labeled, report) in enumerate(results):
            if index:
                print()
            print(render_report(report) if labeled else render_path_report(report))
    code = 0
    for labeled, report in results:
        if labeled:
            if not report["parity"]:
                code = 1
        elif report["summary"]["only_a360"] or report["summary"]["only_clamav"]:
            code = 1
    return code


def _default_rule_files() -> list[Path]:
    rules_dir = default_rules_dir()
    if rules_dir is None:
        return []
    return collect_files([rules_dir])


def _run_rules_check(args: argparse.Namespace) -> int:
    rule_files = collect_files([Path(path) for path in (args.rules or [])])
    if not rule_files:
        rule_files = _default_rule_files()
    report = check_rules(
        rule_files,
        [Path(path) for path in args.sample],
        [Path(path) for path in (args.clean or [])],
    )
    if args.json:
        print(
            json.dumps(
                {
                    "ok": report.ok,
                    "error": report.error,
                    "rule_files": [str(path) for path in report.rule_files],
                    "samples": [
                        {"path": str(item.path), "rules": item.rules, "error": item.error}
                        for item in report.samples
                    ],
                    "clean": [
                        {"path": str(item.path), "rules": item.rules, "error": item.error}
                        for item in report.clean
                    ],
                    "missed": [str(item.path) for item in report.missed],
                    "false_positives": [str(item.path) for item in report.false_positives],
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        print(render_rules_report(report))
    if report.error:
        return 2
    return 0 if report.ok else 1


def _run_simulate(args: argparse.Namespace) -> int:
    config = _config_from_args(args, require_paths=True)
    payload = run_simulation(config, workdir=args.workdir, keep=args.keep)
    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print("Antivirus360 - simulación de ataque (código sintético, nunca se ejecuta)")
        print(f"  workspace: {payload['workspace']}")
        for check in payload["checks"]:
            mark = "PASS" if check["ok"] else "FAIL"
            detail = f"  ({check['detail']})" if check["detail"] else ""
            print(f"  [{mark}] {check['name']}{detail}")
        print(f"\n  {payload['counts']['ok']}/{payload['counts']['total']} verificaciones OK")
    return 0 if payload["passed"] else 1


def _run_daemon(args: argparse.Namespace) -> int:
    if args.daemon_command == "status":
        return _daemon_status(args.socket)
    if args.daemon_command == "prune":
        return _daemon_prune(args.socket)
    if args.daemon_command == "scan-all":
        return _daemon_scan_all(args.socket, args.virtual_root)
    if args.daemon_command == "analyze":
        return _daemon_analyze(args.socket)
    if args.daemon_command != "run":
        print(
            "a360: usa 'daemon run', 'daemon status', 'daemon scan-all' o 'daemon analyze'",
            file=sys.stderr,
        )
        return 2
    if sys.platform != "linux":
        print("a360: el demonio Unix Socket solo está soportado en Linux", file=sys.stderr)
        return 2
    config = _config_from_args(args, require_paths=True)
    if getattr(args, "php_workers", None) is None and config.php_workers < 2:
        config.php_workers = 2
    try:
        socket_mode = int(args.socket_mode, 8)
    except ValueError:
        print("a360: --socket-mode debe ser octal (ej. 0660)", file=sys.stderr)
        return 2
    scanner = Scanner(config)
    daemon_config = DaemonConfig(
        socket_path=args.socket,
        state_db=args.state_db,
        socket_mode=socket_mode,
        socket_group=args.socket_group,
        watch_paths=tuple(Path(path) for path in (args.watch or [])),
        watch_debounce=args.watch_debounce,
        watch_remediate=args.watch_remediate,
        retention_days=args.retention_days,
        vault_retention_days=args.vault_retention_days,
        secret_file=args.secret_file,
        panel_token_file=args.panel_token_file,
        tokens_dir=args.tokens_dir,
        notify_file=args.notify_file,
        waf_logs=tuple(args.waf_log) if args.waf_log else DaemonConfig.waf_logs,
        waf_auto_ban=args.waf_auto_ban,
        waf_poll_interval=args.waf_poll_interval,
        rules_feed_manifest=args.rules_feed_manifest,
        rules_feed_archive=args.rules_feed_archive,
        rules_feed_clamav=args.rules_feed_clamav,
        rules_feed_key=args.rules_feed_key,
        rules_feed_dest=args.rules_feed_dest,
        update_repo=args.update_repo,
        update_branch=args.update_branch,
    )
    try:
        run_daemon(daemon_config, scanner)
    except OSError as exc:
        print(f"a360: {exc}", file=sys.stderr)
        return 2
    finally:
        scanner.close()
    return 0


def _daemon_status(socket_path: Path) -> int:
    try:
        response = _daemon_request(socket_path, {"cmd": "status"})
    except (OSError, ValueError) as exc:
        print(f"a360: no se pudo conectar al demonio: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(response, indent=2, ensure_ascii=False))
    return 0 if response.get("ok") else 2


def _daemon_prune(socket_path: Path) -> int:
    try:
        response = _daemon_request(socket_path, {"cmd": "prune"}, timeout=120)
    except (OSError, ValueError) as exc:
        print(f"a360: no se pudo conectar al demonio: {exc}", file=sys.stderr)
        return 2
    if not response.get("ok"):
        print(f"a360: {response.get('error', 'error del demonio')}", file=sys.stderr)
        return 2
    data = response.get("data", {})
    print(
        f"Purga completada: {data.get('comparisons', 0)} comparación(es) antiguas, "
        f"{data.get('cache', 0)} entrada(s) de caché huérfana(s)."
    )
    return 0


def _daemon_analyze(socket_path: Path) -> int:
    try:
        response = _daemon_request(socket_path, {"cmd": "compare_sites"}, timeout=3600)
    except (OSError, ValueError) as exc:
        print(f"a360: no se pudo conectar al demonio: {exc}", file=sys.stderr)
        return 2
    if not response.get("ok"):
        print(f"a360: {response.get('error', 'error del demonio')}", file=sys.stderr)
        return 2
    data = response.get("data", {})
    print(
        f"Análisis: {data.get('files', 0)} archivo(s); "
        f"A360 {data.get('a360_hits', 0)}, ClamAV {data.get('clamav_hits', 0)} "
        f"(ambos {data.get('both', 0)})"
    )
    return 1 if data.get("only_a360") or data.get("only_clamav") else 0


def _daemon_scan_all(socket_path: Path, virtual_root: Path) -> int:
    code = 0
    for site, webroot in site_webroots(virtual_root):
        try:
            response = _daemon_request(
                socket_path, {"cmd": "scan", "path": str(webroot)}, timeout=3600
            )
        except (OSError, ValueError) as exc:
            print(f"a360: {site}: {exc}", file=sys.stderr)
            code = 2
            continue
        if not response.get("ok"):
            print(f"a360: {site}: {response.get('error', 'error del demonio')}", file=sys.stderr)
            code = 2
            continue
        data = response.get("data", {})
        print(
            f"{site}: {data.get('files_scanned', 0)} archivo(s), "
            f"{data.get('findings_count', 0)} detección(es)"
        )
        if data.get("findings_count"):
            code = 1
    return code


def _daemon_request(
    socket_path: Path, request: dict[str, object], timeout: float = 5.0
) -> dict[str, object]:
    secret = load_secret()
    payload = sign_envelope(dict(request), secret) if secret else request
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(timeout)
        client.connect(str(socket_path))
        client.sendall(json.dumps(payload).encode("utf-8") + b"\n")
        chunks: list[bytes] = []
        while True:
            chunk = client.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
            if chunk.endswith(b"\n"):
                break
    payload = b"".join(chunks).decode("utf-8", "replace").strip()
    if not payload:
        raise ValueError("respuesta vacía del demonio")
    return json.loads(payload)


def _run_webshield(args: argparse.Namespace) -> int:
    from .webshield import ShieldConfig, ShieldError, parse_host_port, run_proxy

    try:
        secret = args.secret_file.read_text(encoding="utf-8").strip()
    except OSError as exc:
        print(f"a360: no se pudo leer el secreto de WebShield ({args.secret_file}): {exc}", file=sys.stderr)
        return 2
    try:
        listen_host, listen_port = parse_host_port(args.listen, default_port=8081)
        backend_host, backend_port = parse_host_port(args.backend, default_port=8080)
        config = ShieldConfig(
            secret=secret,
            listen_host=listen_host,
            listen_port=listen_port,
            backend_host=backend_host,
            backend_port=backend_port,
            difficulty=args.difficulty,
            cookie_ttl=args.cookie_ttl,
            challenge_ttl=args.challenge_ttl,
            rate_limit=args.rate_limit,
            rate_window=args.rate_window,
            cookie_secure=args.cookie_secure,
            trust_proxy=args.trust_proxy,
            trusted_proxies=tuple(args.trusted_proxy or ("127.0.0.1", "::1")),
            max_connections=args.max_connections,
            client_timeout=args.client_timeout,
            max_response_bytes=args.max_response_bytes,
            reputation_files=tuple(args.reputation_file or ()),
            reputation_block=args.reputation_block,
        )
        run_proxy(config)
    except (ShieldError, OSError, ValueError) as exc:
        print(f"a360: WebShield: {exc}", file=sys.stderr)
        return 2
    return 0


def _run_rules_update(args: argparse.Namespace) -> int:
    from .feed import FeedError, sync_clamav_signatures, update_from_urls

    try:
        result = update_from_urls(
            args.manifest,
            args.archive,
            args.dest,
            key=args.key,
            clamav_url=args.clamav,
        )
    except FeedError as exc:
        print(f"a360: {exc}", file=sys.stderr)
        return 2
    clamav_dir = args.dest / "clamav"
    if clamav_dir.is_dir() and args.clamav_db_dir is not None:
        result["clamav_sync"] = sync_clamav_signatures(clamav_dir, args.clamav_db_dir)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


def _run_hostaudit(args: argparse.Namespace) -> int:
    from .hostaudit import run_host_audit

    report = run_host_audit(
        args.virtual_root, mail_threshold=max(1, int(args.mail_threshold))
    )
    payload = report.to_dict()
    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 1 if payload["issues"] else 0
    print(f"hallazgos: {payload['issues']}")
    for finding in payload["findings"][:50]:
        print(
            f"  - [{finding['severity']}] {finding['rule_id']} {finding['detail']}"
        )
    keys = payload["inventory"].get("authorized_keys") or []
    print(f"claves SSH inventariadas: {len(keys)}")
    for site, count in (payload["inventory"].get("mail_queue") or {}).items():
        print(f"  correo en cola {site}: {count}")
    return 1 if payload["issues"] else 0


def _run_tokens(args: argparse.Namespace) -> int:
    action = getattr(args, "tokens_command", None)
    tokens_dir = args.tokens_dir
    if action == "list":
        entries = list_site_tokens(tokens_dir)
        if args.json:
            print(json.dumps(entries, indent=2, ensure_ascii=False))
            return 0
        if not entries:
            print("No hay tokens por sitio emitidos.")
            return 0
        for item in entries:
            print(f"{item['site']}  huella={item['fingerprint']}  archivo={item['path']}")
        return 0
    if action == "issue":
        try:
            token, path = issue_site_token(args.site, tokens_dir)
        except ValueError as exc:
            print(f"a360: {exc}", file=sys.stderr)
            return 2
        payload = {"site": args.site, "path": str(path), "token": token}
        if args.json:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            print(f"Token emitido para {args.site} en {path}: {token}")
        return 0
    if action == "revoke":
        try:
            removed = revoke_site_token(args.site, tokens_dir)
        except ValueError as exc:
            print(f"a360: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps({"site": args.site, "revoked": removed}, indent=2, ensure_ascii=False))
        elif removed:
            print(f"Token revocado para {args.site}.")
        else:
            print(f"No existía token para {args.site}.")
        return 0 if removed else 1
    print("a360: usa 'tokens list', 'tokens issue --site siteN' o 'tokens revoke --site siteN'", file=sys.stderr)
    return 2


def _run_watch(args: argparse.Namespace) -> int:
    if sys.platform != "linux":
        print("a360: el watchdog fanotify solo está disponible en Linux", file=sys.stderr)
        return 2
    config = _config_from_args(args, require_paths=True)
    store = StateStore(args.state_db)
    scanner = None if args.no_scan else Scanner(config)
    counts = {"clean": 0, "infected": 0, "cached": 0}

    def callback(path: Path) -> None:
        try:
            data = path.read_bytes()
            stat = path.stat()
        except OSError:
            return
        digest = hashlib.sha256(data).hexdigest()
        cached = store.get_cached(str(path), digest, __version__)
        if cached:
            counts["cached"] += 1
            print(f"[cache] {path} ({cached['verdict']})", flush=True)
            return
        result = scanner.scan_file(path) if scanner else None
        findings = result.findings if result else []
        verdict = "infected" if findings else "clean"
        counts[verdict] += 1
        store.put_cache(
            str(path), digest, stat.st_size, stat.st_mtime_ns, __version__, verdict, len(findings)
        )
        if findings and result:
            site = SitePathResolver().resolve(path).site
            store.record_incident(
                path=str(path),
                action=result.recommended_action.value,
                severity=result.max_severity.value,
                rule_ids=[finding.rule_id for finding in findings],
                site=site,
            )
            print(f"[ALERTA] {path}: {len(findings)} detección(es)", flush=True)
            for finding in findings[:5]:
                print(f"    - {finding.rule_id} línea {finding.line}: {finding.title}", flush=True)
        else:
            print(f"[ok] {path}", flush=True)

    monitor = Monitor([Path(path) for path in args.paths], callback, debounce=args.debounce)
    try:
        monitor.run(duration=args.duration)
    except OSError as exc:
        print(f"a360: {exc}", file=sys.stderr)
        return 2
    finally:
        if scanner is not None:
            scanner.close()
        store.close()
    print(f"eventos: {monitor.stats}  resultados: {counts}", flush=True)
    return 0


def _run_db(args: argparse.Namespace) -> int:
    credentials = discover_databases(args.path)
    if not credentials:
        print(f"a360: no se encontraron credenciales de base de datos en {args.path}", file=sys.stderr)
        return 2
    if not PYMYSQL_AVAILABLE:
        print("a360: pymysql no está instalado (pip install pymysql)", file=sys.stderr)
        return 2

    payload: list[dict[str, object]] = []
    exit_code = 0
    vault = Vault(args.vault)
    for credential in credentials:
        site = SitePathResolver().resolve(credential.source).site
        try:
            database = PymysqlDatabase(credential)
        except Exception as exc:
            print(f"a360: no se pudo conectar a {credential.database}: {exc}", file=sys.stderr)
            exit_code = 2
            continue
        try:
            findings = scan_database(database, tables=args.table, max_rows=args.max_rows)
            result = (
                apply_findings(
                    database,
                    findings,
                    vault,
                    site=site,
                    dry_run=not args.apply,
                    source=str(credential.source),
                )
                if findings
                else {"applied": [], "skipped": []}
            )
        except Exception as exc:
            print(f"a360: error escaneando {credential.database}: {exc}", file=sys.stderr)
            exit_code = 2
            continue
        finally:
            database.close()
        payload.append(
            {
                "credential": credential.to_dict(),
                "findings": [finding.to_dict() for finding in findings],
                "result": result,
            }
        )
        if findings:
            exit_code = max(exit_code, 1)

    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        for item in payload:
            credential = item["credential"]
            assert isinstance(credential, dict)
            findings = item["findings"]
            result = item["result"]
            assert isinstance(findings, list) and isinstance(result, dict)
            print(
                f"\n{credential['cms']}  {credential['database']}@{credential['host']}"
                f"  ({credential['source']})"
            )
            print(f"  detecciones: {len(findings)}")
            for finding in findings[:20]:
                assert isinstance(finding, dict)
                print(
                    f"    - [{finding['severity']}] {finding['table']}.{finding['column']}"
                    f"  {finding['rule_ids']}  {finding['paths']}"
                )
            applied = result.get("applied") or []
            skipped = result.get("skipped") or []
            if applied:
                dry = bool(applied[0].get("dry_run"))
                print(f"  acciones: {len(applied)} (dry_run={dry})")
            if skipped:
                print(f"  omitidos: {len(skipped)}")
            if findings and not args.apply:
                print("  Nada escrito: usa --apply para limpiar (con snapshot en el Vault).")
    return exit_code


def _run_cms_wordpress(args: argparse.Namespace) -> int:
    try:
        report = verify_wordpress(
            args.path,
            cache_dir=args.cache_dir,
            locale=args.locale,
            offline=args.offline,
        )
    except WordpressError as exc:
        print(f"a360: {exc}", file=sys.stderr)
        return 2

    payload: dict[str, object] = {"verify": report.to_dict()}
    exit_code = 2 if report.error else (1 if report.issues else 0)

    if args.restore and not report.error:
        resolved_site = SitePathResolver().resolve(args.path)
        safe_root = Path("/home/virtual") if resolved_site.site else report.installation.root
        try:
            result = restore_wordpress(
                report,
                report.modified + report.missing,
                cache_dir=args.cache_dir,
                vault=Vault(args.vault, safe_root=safe_root),
                package_path=args.package,
                site=resolved_site.site,
                dry_run=False,
            )
        except (WordpressError, OSError) as exc:
            print(f"a360: {exc}", file=sys.stderr)
            return 2
        payload["restore"] = result
        if result["restored"]:
            exit_code = max(exit_code, 1)

    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return exit_code

    installation = report.installation
    print(f"WordPress {installation.version} ({installation.locale}) en {installation.root}")
    print(f"  manifiesto: {report.manifest_source}")
    if report.error:
        print(f"  error: {report.error}")
    print(
        f"  modificados: {len(report.modified)}  faltantes: {len(report.missing)}"
        f"  extraños: {len(report.extra)}"
    )
    for label, items in (
        ("modificado", report.modified),
        ("faltante", report.missing),
        ("extraño", report.extra),
    ):
        for item in items[:20]:
            print(f"    - [{label}] {item.path}")
        if len(items) > 20:
            print(f"    ... y {len(items) - 20} más")
    if "restore" in payload:
        result = payload["restore"]
        assert isinstance(result, dict)
        print(f"  restaurados: {len(result['restored'])}  omitidos: {len(result['skipped'])}")
        for path in result["restored"]:
            print(f"    + {path}")
    return exit_code


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
