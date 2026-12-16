"""Compuerta de calidad para reglas YARA.

Una regla comunitaria debe cumplir tres condiciones antes de publicarse:

1. compila;
2. detecta al menos una muestra infectada declarada;
3. no dispara sobre los archivos limpios de referencia.

El objetivo es evitar que una regla genérica rompa sitios de clientes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

try:  # dependencia opcional
    import yara  # type: ignore

    YARA_AVAILABLE = True
except Exception:  # pragma: no cover - depende del host
    yara = None  # type: ignore
    YARA_AVAILABLE = False


@dataclass
class FileMatches:
    path: Path
    rules: list[str] = field(default_factory=list)
    error: str = ""

    @property
    def matched(self) -> bool:
        return bool(self.rules)


@dataclass
class RuleCheckReport:
    rule_files: list[Path]
    samples: list[FileMatches]
    clean: list[FileMatches]
    error: str = ""

    @property
    def missed(self) -> list[FileMatches]:
        return [sample for sample in self.samples if not sample.matched]

    @property
    def false_positives(self) -> list[FileMatches]:
        return [item for item in self.clean if item.matched]

    @property
    def match_errors(self) -> list[FileMatches]:
        return [item for item in [*self.samples, *self.clean] if item.error]

    @property
    def ok(self) -> bool:
        return (
            not self.error
            and bool(self.samples)
            and not self.missed
            and not self.false_positives
            and not self.match_errors
        )


def collect_files(paths: Iterable[Path]) -> list[Path]:
    """Expande directorios a archivos, sin duplicados y en orden estable."""
    collected: list[Path] = []
    for path in paths:
        if path.is_dir():
            collected.extend(sorted(item for item in path.rglob("*") if item.is_file()))
        elif path.is_file():
            collected.append(path)
    seen: set[Path] = set()
    unique: list[Path] = []
    for path in collected:
        key = path.resolve()
        if key not in seen:
            seen.add(key)
            unique.append(path)
    return unique


def compile_rules(rule_files: list[Path]) -> object:
    if not YARA_AVAILABLE:
        raise RuntimeError("yara-python no está instalado")
    if not rule_files:
        raise ValueError("no hay archivos de reglas")
    filepaths = {
        f"rule_{index}_{path.stem}": str(path) for index, path in enumerate(rule_files)
    }
    return yara.compile(filepaths=filepaths)


def check_rules(
    rule_files: Iterable[Path],
    samples: Iterable[Path],
    clean: Iterable[Path] = (),
    timeout: int = 10,
) -> RuleCheckReport:
    """Valida reglas contra muestras infectadas y archivos limpios."""
    rules_list = collect_files(rule_files)
    sample_list = collect_files(samples)
    clean_list = collect_files(clean)
    if not YARA_AVAILABLE:
        return RuleCheckReport(
            rules_list, [], [], error="yara-python no está instalado"
        )
    if not rules_list:
        return RuleCheckReport([], [], [], error="no se indicó ninguna regla")
    if not sample_list:
        return RuleCheckReport(
            rules_list, [], [], error="no se indicó ninguna muestra infectada"
        )
    try:
        rules = compile_rules(rules_list)
    except Exception as exc:  # yara.Error
        return RuleCheckReport(
            rules_list, [], [], error=f"error compilando reglas: {exc}"
        )

    def run(paths: list[Path]) -> list[FileMatches]:
        results: list[FileMatches] = []
        for path in paths:
            try:
                names = [match.rule for match in rules.match(filepath=str(path), timeout=timeout)]
                results.append(FileMatches(path, names))
            except Exception as exc:
                results.append(FileMatches(path, [], error=str(exc)))
        return results

    return RuleCheckReport(rules_list, run(sample_list), run(clean_list))


def render_report(report: RuleCheckReport) -> str:
    lines = [f"Reglas: {len(report.rule_files)} archivo(s)"]
    for path in report.rule_files:
        lines.append(f"  - {path}")

    lines.append("Muestras infectadas:")
    if not report.samples:
        lines.append("  (ninguna)")
    for item in report.samples:
        if item.error:
            lines.append(f"  [ERROR]    {item.path}: {item.error}")
        elif item.matched:
            lines.append(f"  [OK]       {item.path} -> {', '.join(item.rules)}")
        else:
            lines.append(f"  [FALLO]    {item.path}: sin detección")

    lines.append("Archivos limpios:")
    if not report.clean:
        lines.append("  (ninguno)")
    for item in report.clean:
        if item.error:
            lines.append(f"  [ERROR]    {item.path}: {item.error}")
        elif item.matched:
            lines.append(f"  [FALSO +]  {item.path} -> {', '.join(item.rules)}")
        else:
            lines.append(f"  [OK]       {item.path}: sin coincidencias")

    if report.error:
        lines.append(f"Resultado: ERROR — {report.error}")
    elif report.ok:
        lines.append("Resultado: OK")
    else:
        lines.append("Resultado: FALLO")
    return "\n".join(lines)
