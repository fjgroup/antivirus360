from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .config import ScannerConfig
from .models import ScanReport, Severity
from .scanner.engine import Scanner


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="a360",
        description="Antivirus360: escáner de malware en modo solo lectura para ApisCP",
    )
    parser.add_argument("--version", action="version", version=f"antivirus360 {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="escanea archivos o directorios (no modifica nada)")
    scan.add_argument("paths", nargs="+", help="archivos o directorios a escanear")
    scan.add_argument("--json", action="store_true", help="salida JSON")
    scan.add_argument("--output", type=Path, help="guardar el informe en un archivo")
    scan.add_argument("--config", type=Path, help="configuración JSON")
    scan.add_argument("--max-size", type=float, metavar="MB", help="tamaño máximo por archivo")
    scan.add_argument("--include-hidden", action="store_true", help="incluir archivos ocultos")
    scan.add_argument("--follow-symlinks", action="store_true", help="seguir enlaces simbólicos")
    scan.add_argument("--exclude", action="append", default=None, metavar="GLOB", help="excluir rutas (repetible)")
    scan.add_argument("--no-yara", action="store_true", help="desactivar reglas YARA")
    scan.add_argument("--no-php-ast", action="store_true", help="desactivar el worker AST de PHP")
    scan.add_argument("--php-worker", type=Path, help="ruta a php-ast-worker/bin/worker.php")
    scan.add_argument("--php-binary", help="binario PHP (por defecto php)")
    scan.add_argument("--php-timeout", type=float, metavar="SEG", help="timeout del worker PHP")
    scan.add_argument("--rules-dir", type=Path, help="directorio de reglas YARA")
    scan.add_argument(
        "--min-severity",
        choices=[severity.value for severity in Severity],
        help="severidad mínima para mostrar",
    )
    scan.add_argument("--quiet", action="store_true", help="no mostrar progreso")

    sub.add_parser("capabilities", help="muestra qué motores están disponibles")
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
    if args.command != "scan":
        parser.print_help()
        return 2
    return _run_scan(args)


def _run_scan(args: argparse.Namespace) -> int:
    config = _config_from_args(args, require_paths=True)
    reports: list[ScanReport] = []
    exit_code = 0
    try:
        with Scanner(config) as scanner:
            for raw_path in args.paths:
                path = Path(raw_path)
                if not path.exists():
                    print(f"a360: no existe: {path}", file=sys.stderr)
                    return 2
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
    if getattr(args, "no_yara", False):
        config.enable_yara = False
    if getattr(args, "no_php_ast", False):
        config.enable_php_ast = False
    php_worker = getattr(args, "php_worker", None)
    if php_worker:
        config.php_worker = php_worker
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
        print("\n  Sin hallazgos.")
    else:
        print(
            f"\n  Resumen: {report.findings_count} hallazgo(s) en "
            f"{report.infected_files} archivo(s); severidad máxima: "
            f"{report.highest_severity().value}."
        )


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
