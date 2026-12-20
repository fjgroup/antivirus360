"""Side-by-side comparison of Antivirus360 and ClamAV on a labeled corpus.

Corpus layout:
    corpus/infected/...   files that are really malicious
    corpus/clean/...      files that are really clean
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import ScannerConfig
from .scanner import FileFilter, Scanner


@dataclass
class Metrics:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0

    @property
    def recall(self) -> float:
        total = self.tp + self.fn
        return self.tp / total if total else 0.0

    @property
    def precision(self) -> float:
        total = self.tp + self.fp
        return self.tp / total if total else 0.0

    @property
    def fp_rate(self) -> float:
        total = self.fp + self.tn
        return self.fp / total if total else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "tn": self.tn,
            "recall": round(self.recall, 3),
            "precision": round(self.precision, 3),
            "fp_rate": round(self.fp_rate, 4),
        }


@dataclass
class Row:
    label: str
    path: str
    antivirus360: bool
    clamav: bool
    our_rules: list[str] = field(default_factory=list)
    clamav_detail: str = ""
    sha256: str = ""
    action: str = "review"
    severity: str = "high"


def compare_corpus(
    corpus: str | Path,
    config: ScannerConfig,
    *,
    clamscan: str = "clamscan",
    timeout: float = 120.0,
) -> dict[str, Any]:
    root = Path(corpus)
    infected = root / "infected"
    clean = root / "clean"
    if not infected.is_dir() or not clean.is_dir():
        raise FileNotFoundError(
            f"el corpus debe tener {infected} y {clean}"
        )

    ours = Metrics()
    clam = Metrics()
    rows: list[Row] = []

    with Scanner(config) as scanner:
        for label, directory, really_infected in (
            ("infectado", infected, True),
            ("limpio", clean, False),
        ):
            for path in sorted(p for p in directory.rglob("*") if not p.is_symlink() and p.is_file()):
                decision = scanner.scan_file(path)
                our_hit = bool(decision.findings)
                clam_hit, clam_detail = _clamav_scan(path, clamscan, timeout)
                rows.append(
                    Row(
                        label=label,
                        path=str(path.relative_to(root)),
                        antivirus360=our_hit,
                        clamav=clam_hit,
                        our_rules=sorted({finding.rule_id for finding in decision.findings}),
                        clamav_detail=clam_detail,
                        sha256=decision.sha256,
                        action=decision.recommended_action.value,
                        severity=decision.max_severity.value,
                    )
                )
                _score(ours, really_infected, our_hit)
                _score(clam, really_infected, clam_hit)

    return {
        "corpus": str(root),
        "rows": [
            {
                "label": row.label,
                "path": row.path,
                "antivirus360": row.antivirus360,
                "clamav": row.clamav,
                "our_rules": row.our_rules,
                "clamav_detail": row.clamav_detail,
                "sha256": row.sha256,
            }
            for row in rows
        ],
        "metrics": {"antivirus360": ours.to_dict(), "clamav": clam.to_dict()},
        "parity": ours.recall >= clam.recall and ours.fp_rate <= max(clam.fp_rate, 0.001),
    }


def compare_paths(
    target: str | Path,
    config: ScannerConfig,
    *,
    clamscan: str = "clamscan",
    timeout: float = 120.0,
    max_files: int = 3000,
    finding_filter: Callable[[Any], list[Any]] | None = None,
) -> dict[str, Any]:
    """Compara A360 y ClamAV sobre archivos reales, sin exigir etiquetas."""
    root = Path(target)
    if not root.exists():
        raise FileNotFoundError(f"no existe: {root}")
    rows: list[Row] = []
    truncated = False
    with Scanner(config) as scanner:
        for path in _iter_files(root, config):
            if len(rows) >= max_files:
                truncated = True
                break
            decision = scanner.scan_file(path)
            findings = decision.findings if finding_filter is None else finding_filter(decision)
            clam_hit, clam_detail = _clamav_scan(path, clamscan, timeout)
            rows.append(
                Row(
                    label="",
                    path=str(path),
                    antivirus360=bool(findings),
                    clamav=clam_hit,
                    our_rules=sorted({finding.rule_id for finding in findings}),
                    clamav_detail=clam_detail,
                    sha256=decision.sha256,
                    action=decision.recommended_action.value,
                    severity=decision.max_severity.value,
                )
            )
    both = sum(1 for row in rows if row.antivirus360 and row.clamav)
    only_a360 = sum(1 for row in rows if row.antivirus360 and not row.clamav)
    only_clamav = sum(1 for row in rows if not row.antivirus360 and row.clamav)
    neither = len(rows) - both - only_a360 - only_clamav
    return {
        "target": str(root),
        "rows": [
            {
                "label": row.label,
                "path": row.path,
                "antivirus360": row.antivirus360,
                "clamav": row.clamav,
                "our_rules": row.our_rules,
                "clamav_detail": row.clamav_detail,
                "sha256": row.sha256,
                "action": row.action,
                "severity": row.severity,
            }
            for row in rows
        ],
        "summary": {
            "files": len(rows),
            "both": both,
            "only_a360": only_a360,
            "only_clamav": only_clamav,
            "neither": neither,
            "a360_hits": both + only_a360,
            "clamav_hits": both + only_clamav,
        },
        "truncated": truncated,
    }


def _iter_files(root: Path, config: ScannerConfig) -> Iterator[Path]:
    file_filter = FileFilter(config.max_file_size)
    if root.is_symlink():
        return
    if root.is_file():
        yield root
        return
    excluded = {name.lower() for name in config.excluded_dirs}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [
            name
            for name in dirnames
            if name.lower() not in excluded and not (Path(dirpath) / name).is_symlink()
        ]
        for name in filenames:
            path = Path(dirpath) / name
            if path.is_symlink():
                continue
            if file_filter.decide(path).scan:
                yield path


def render_path_report(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [f"Ruta: {report['target']}", ""]
    header = f"{'archivo':<60} {'Antivirus360':<14} {'ClamAV':<14}"
    lines.append(header)
    lines.append("-" * len(header))
    for row in report["rows"]:
        if not row["antivirus360"] and not row["clamav"]:
            continue
        ours = "DETECTA" if row["antivirus360"] else "no"
        clam = "DETECTA" if row["clamav"] else "no"
        path = row["path"]
        if len(path) > 58:
            path = "..." + path[-55:]
        lines.append(f"{path:<60} {ours:<14} {clam:<14}")
        if row["antivirus360"] and not row["clamav"]:
            lines.append(f"{'':<60} solo nuestro: {', '.join(row['our_rules'])}")
        elif row["clamav"] and not row["antivirus360"]:
            lines.append(f"{'':<60} solo ClamAV: {row['clamav_detail'][:60]}")
    lines.append("")
    suffix = " (límite alcanzado)" if report["truncated"] else ""
    lines.append(f"Archivos analizados : {summary['files']}{suffix}")
    lines.append(f"Ambos detectan      : {summary['both']}")
    lines.append(f"Solo Antivirus360   : {summary['only_a360']}")
    lines.append(f"Solo ClamAV         : {summary['only_clamav']}")
    lines.append(f"Ninguno             : {summary['neither']}")
    lines.append("")
    lines.append(
        "Sin etiquetas no hay precisión: revisa los 'solo ClamAV' antes de aprenderlos."
    )
    return "\n".join(lines)


def render_report(report: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append(f"Corpus: {report['corpus']}")
    lines.append("")
    header = f"{'etiqueta':<10} {'archivo':<48} {'Antivirus360':<14} {'ClamAV':<14}"
    lines.append(header)
    lines.append("-" * len(header))
    for row in report["rows"]:
        ours = "DETECTA" if row["antivirus360"] else "no"
        clam = "DETECTA" if row["clamav"] else "no"
        path = row["path"]
        if len(path) > 46:
            path = "..." + path[-43:]
        lines.append(f"{row['label']:<10} {path:<48} {ours:<14} {clam:<14}")
        if row["antivirus360"] and not row["clamav"]:
            lines.append(f"{'':<10} {'':<48} solo nuestro: {', '.join(row['our_rules'])}")
        elif row["clamav"] and not row["antivirus360"]:
            lines.append(f"{'':<10} {'':<48} solo ClamAV: {row['clamav_detail'][:60]}")
    lines.append("")
    metric_header = f"{'métrica':<24} {'Antivirus360':>14} {'ClamAV':>14}"
    lines.append(metric_header)
    lines.append("-" * len(metric_header))
    ours = report["metrics"]["antivirus360"]
    clam = report["metrics"]["clamav"]
    labels = {
        "tp": "aciertos (TP)",
        "fp": "alarmas falsas (FP)",
        "fn": "no detectados (FN)",
        "tn": "correctos (TN)",
        "recall": "cobertura (recall)",
        "precision": "precisión",
        "fp_rate": "tasa FP",
    }
    for key, label in labels.items():
        if key in {"recall", "precision", "fp_rate"}:
            ours_value = f"{ours[key]:.1%}"
            clam_value = f"{clam[key]:.1%}"
        else:
            ours_value = str(ours[key])
            clam_value = str(clam[key])
        lines.append(f"{label:<24} {ours_value:>14} {clam_value:>14}")
    lines.append("")
    lines.append("Recall    = de todo lo infectado, cuánto detecta (sube si no se le escapa nada).")
    lines.append("Precision = de lo que marca, cuánto es realmente malicioso (baja con falsos positivos).")
    lines.append("FP rate   = proporción de archivos limpios marcados por error (baja es mejor).")
    lines.append("")
    lines.append(
        "Paridad: " + ("SÍ (criterio cumplido)" if report["parity"] else "NO (revisar diferencias)")
    )
    return "\n".join(lines)


def _score(metrics: Metrics, really_infected: bool, detected: bool) -> None:
    if really_infected and detected:
        metrics.tp += 1
    elif really_infected:
        metrics.fn += 1
    elif detected:
        metrics.fp += 1
    else:
        metrics.tn += 1


def _parse_clamav_found(output: str) -> list[tuple[str, str]]:
    """Extrae pares ``(ruta, línea)`` solo de líneas reales de detección de ClamAV."""
    hits: list[tuple[str, str]] = []
    for raw in output.splitlines():
        line = raw.strip()
        if not line.endswith(" FOUND"):
            continue
        location, sep, _detail = line.rpartition(": ")
        if sep:
            hits.append((location.strip(), line))
    return hits


def _clamav_scan(path: Path, clamscan: str, timeout: float) -> tuple[bool, str]:
    args = [clamscan, "--no-summary", "--stdout"]
    # clamd no puede leer rutas bajo directorios privados (p. ej. /var/lib/antivirus360):
    # con --stream el cliente envía el contenido por el socket.
    if Path(clamscan).name.startswith("clamdscan"):
        args.append("--stream")
    args.extend(["--", str(path)])
    try:
        process = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"ClamAV no disponible: {exc}"
    output = (process.stdout or "") + "\n" + (process.stderr or "")
    hits = _parse_clamav_found(output)
    detected = process.returncode == 1 or bool(hits)
    detail = hits[0][1] if hits else ""
    return detected, detail


CLAMAV_BATCH = 200


def _clamav_scan_many(
    paths: list[Path], clamscan: str, timeout: float
) -> dict[str, tuple[bool, str]]:
    """Escanea varios archivos con un solo proceso de ClamAV por lote.

    Lanzar un proceso por archivo durante un escaneo completo cuesta mucho más
    que el propio análisis; se trocea para no exceder el límite de argumentos.
    """
    results: dict[str, tuple[bool, str]] = {str(path): (False, "") for path in paths}
    stream = Path(clamscan).name.startswith("clamdscan")
    for start in range(0, len(paths), CLAMAV_BATCH):
        chunk = paths[start : start + CLAMAV_BATCH]
        args = [clamscan, "--no-summary", "--stdout"]
        if stream:
            args.append("--stream")
        args.append("--")
        args.extend(str(path) for path in chunk)
        try:
            process = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        except (OSError, subprocess.TimeoutExpired) as exc:
            for path in chunk:
                results[str(path)] = (False, f"ClamAV no disponible: {exc}")
            continue
        output = (process.stdout or "") + "\n" + (process.stderr or "")
        for key, line in _parse_clamav_found(output):
            if key in results:
                results[key] = (True, line)
    return results
