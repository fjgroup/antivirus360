from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Any

from ..models import Finding, Remediation, Severity

try:  # optional dependency
    import yara  # type: ignore

    YARA_AVAILABLE = True
except Exception:  # pragma: no cover - depends on the host
    yara = None  # type: ignore
    YARA_AVAILABLE = False


class YaraEngine:
    """Thin wrapper around yara-python with a graceful fallback."""

    def __init__(self, rules_dir: Path | Iterable[Path] | None = None) -> None:
        self.available = YARA_AVAILABLE
        self.reason = "" if self.available else "yara-python no está instalado"
        self.rule_count = 0
        self._rules: Any = None
        if self.available and rules_dir is not None:
            self._compile(rules_dir)

    def _compile(self, rules_dir: Path | Iterable[Path]) -> None:
        dirs = [rules_dir] if isinstance(rules_dir, (str, Path)) else list(rules_dir)
        files: list[Path] = []
        seen_files: set[Path] = set()
        seen_dirs: set[Path] = set()
        checked_dirs: list[Path] = []
        for raw_dir in dirs:
            directory = Path(raw_dir)
            resolved_dir = directory.resolve(strict=False)
            if resolved_dir in seen_dirs:
                continue
            seen_dirs.add(resolved_dir)
            checked_dirs.append(directory)
            if not directory.is_dir():
                continue
            for path in sorted([*directory.rglob("*.yar"), *directory.rglob("*.yara")]):
                resolved_file = path.resolve(strict=False)
                if resolved_file in seen_files or not path.is_file():
                    continue
                seen_files.add(resolved_file)
                files.append(path)
        if not files:
            joined = ", ".join(str(item) for item in checked_dirs) or "(ninguno)"
            self.reason = f"sin reglas YARA en {joined}"
            return
        filepaths = {f"rule_{index}_{path.stem}": str(path) for index, path in enumerate(files)}
        try:
            self._rules = yara.compile(filepaths=filepaths)
            self.rule_count = len(files)
        except Exception as exc:  # yara.Error
            self.reason = f"error compilando reglas YARA: {exc}"
            self._rules = None

    @property
    def enabled(self) -> bool:
        return self._rules is not None

    def scan(self, data: bytes) -> list[Finding]:
        if not self._rules:
            return []
        try:
            matches = self._rules.match(data=data, timeout=10)
        except Exception:
            return []
        findings: list[Finding] = []
        for match in matches:
            meta = dict(match.meta or {})
            severity = Severity.parse(str(meta.get("severity", "high")))
            remediation = _remediation(meta.get("remediation", "review"))
            line = None
            preview = ""
            if match.strings:
                first = match.strings[0]
                instances = getattr(first, "instances", [])
                offset = int(instances[0].offset) if instances else int(getattr(first, "offset", 0))
                line = data.count(b"\n", 0, offset) + 1
                if instances:
                    try:
                        preview = instances[0].matched_data[:80].decode("utf-8", "replace")
                    except Exception:
                        preview = ""
            findings.append(
                Finding(
                    rule_id=f"YARA:{match.rule}",
                    title=str(meta.get("description", match.rule)),
                    severity=severity,
                    remediation=remediation,
                    line=line,
                    snippet=preview,
                    detail="familia=" + str(meta.get("family", "desconocida")),
                    source="yara",
                )
            )
        return findings


def _remediation(value: object) -> Remediation:
    try:
        return Remediation(str(value).lower())
    except ValueError:
        return Remediation.REVIEW
