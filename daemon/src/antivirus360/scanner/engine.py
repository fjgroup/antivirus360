from __future__ import annotations

import fnmatch
import hashlib
import os
import stat as stat_module
import time
from pathlib import Path
from typing import Any, Callable, Iterator

from .. import __version__
from ..config import ScannerConfig
from ..models import FileResult, Finding, Remediation, ScanReport, Severity, utcnow
from ..paths import SitePathResolver
from .filters import FileFilter
from .heuristics import scan_text
from .php_ast import PhpAstPool, PhpAstWorker, PhpWorkerError
from .yara_engine import YaraEngine

ProgressCallback = Callable[[str], None]


class Scanner:
    """Read-only scanner: detects, classifies and plans; never writes to the scanned tree."""

    def __init__(self, config: ScannerConfig | None = None) -> None:
        self.config = config or ScannerConfig()
        self.resolver = SitePathResolver(self.config.virtual_root)
        self.file_filter = FileFilter(self.config.max_file_size)
        self.yara: YaraEngine | None = None
        if self.config.enable_yara:
            self.yara = YaraEngine(self._effective_rules_dirs())
        self._php: PhpAstWorker | PhpAstPool | None = None
        self._php_error: str | None = None
        if self.config.enable_php_ast:
            if self.config.php_worker is None:
                self._php_error = "no se configuró php_worker"
            elif self.config.php_workers > 1:
                self._php = PhpAstPool(
                    self.config.php_worker,
                    size=self.config.php_workers,
                    php_binary=self.config.php_binary,
                    timeout=self.config.php_timeout,
                    max_requests=self.config.php_max_requests,
                )
            else:
                self._php = PhpAstWorker(
                    self.config.php_worker,
                    php_binary=self.config.php_binary,
                    timeout=self.config.php_timeout,
                    max_requests=self.config.php_max_requests,
                )
        # Caché opcional (StateStore): permite saltar archivos limpios ya
        # analizados con la misma versión de reglas y configuración.
        self.cache: Any | None = None
        self.rules_version = self._compute_rules_version()

    def _effective_rules_dirs(self) -> tuple[Path, ...]:
        raw: list[Path] = []
        if self.config.rules_dir is not None:
            raw.append(Path(self.config.rules_dir))
        else:
            raw.extend(default_rules_dirs())
        raw.extend(Path(extra) for extra in self.config.extra_rules_dirs)
        deduped: list[Path] = []
        seen: set[Path] = set()
        for item in raw:
            resolved = item.resolve(strict=False)
            if resolved in seen:
                continue
            seen.add(resolved)
            deduped.append(item)
        return tuple(deduped)

    def _compute_rules_version(self) -> str:
        digest = hashlib.sha256()
        digest.update(__version__.encode("utf-8"))
        digest.update(b"php_ast=" + (b"1" if self._php is not None else b"0"))
        digest.update(f"min_severity={self.config.min_severity}".encode("utf-8"))
        digest.update(b"follow_symlinks=" + (b"1" if self.config.follow_symlinks else b"0"))
        for rules_dir in self._effective_rules_dirs():
            if not rules_dir.is_dir():
                continue
            for rule_file in sorted(rules_dir.rglob("*")):
                if not rule_file.is_file():
                    continue
                digest.update(rule_file.name.encode("utf-8"))
                try:
                    digest.update(rule_file.read_bytes())
                except OSError:
                    pass
        for value in sorted(self.config.hash_blacklist):
            digest.update(value.encode("ascii"))
        return digest.hexdigest()[:16]

    # -- lifecycle ---------------------------------------------------------
    def __enter__(self) -> "Scanner":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def close(self) -> None:
        if self._php is not None:
            self._php.close()

    def reload_rules(self) -> dict[str, object]:
        """Recompila YARA y refresca ``rules_version`` tras un feed firmado."""
        if self.config.enable_yara:
            self.yara = YaraEngine(self._effective_rules_dirs())
        self.rules_version = self._compute_rules_version()
        return self.capabilities()

    def capabilities(self) -> dict[str, object]:
        yara_info: dict[str, object] = {"available": False, "enabled": False, "reason": "deshabilitado"}
        if self.yara is not None:
            yara_info = {
                "available": self.yara.available,
                "enabled": self.yara.enabled,
                "reason": self.yara.reason,
                "rule_files": self.yara.rule_count,
            }
        php_reason = self._php_error or ""
        return {
            "yara": yara_info,
            "php_ast": {
                "available": self._php is not None,
                "worker": str(self.config.php_worker) if self.config.php_worker else None,
                "reason": php_reason,
            },
            "read_only": True,
        }

    # -- scanning ----------------------------------------------------------
    def scan(self, root: str | Path, progress: ProgressCallback | None = None) -> ScanReport:
        root_path = Path(root)
        report = ScanReport(root=str(root_path))
        report.capabilities = self.capabilities()
        started = time.monotonic()
        try:
            for path in self._iter_files(root_path):
                decision = self.file_filter.decide(path)
                if not decision.scan:
                    report.files_skipped += 1
                    continue
                if progress is not None:
                    progress(str(path))
                result = self._scan_file(path, decision.kind)
                report.files_scanned += 1
                report.bytes_scanned += result.size
                if result.error:
                    report.errors.append(f"{result.path}: {result.error}")
                report.results.append(result)
        finally:
            report.finished_at = utcnow()
            report.duration_seconds = time.monotonic() - started
        return report

    def scan_file(self, path: str | Path) -> FileResult:
        candidate = Path(path)
        if candidate.is_symlink() and not self.config.follow_symlinks:
            return FileResult(
                path=str(candidate),
                logical_path=str(candidate),
                size=0,
                sha256="",
                error="enlace simbólico omitido",
            )
        # Un hash aprendido manda sobre el filtro de extensiones: si el tamaño
        # coincide con una muestra conocida, se lee y compara antes de descartar.
        if self.config.hash_blacklist and self.config.hash_blacklist_sizes:
            try:
                stat_res = candidate.stat() if self.config.follow_symlinks else candidate.lstat()
                size = stat_res.st_size
            except OSError:
                size = -1
            if 0 < size <= self.config.max_file_size and size in self.config.hash_blacklist_sizes:
                try:
                    _st, data = _read_file_limited(
                        candidate,
                        self.config.max_file_size + 1,
                        follow_symlinks=self.config.follow_symlinks,
                    )
                except OSError:
                    data = b""
                if len(data) <= self.config.max_file_size:
                    digest = hashlib.sha256(data).hexdigest()
                    if digest in self.config.hash_blacklist:
                        return FileResult(
                            path=str(candidate),
                            logical_path=self.resolver.resolve(candidate).logical,
                            size=len(data),
                            sha256=digest,
                            kind="other",
                            findings=[_hash_finding()],
                        )
        decision = self.file_filter.decide(candidate)
        if not decision.scan:
            return FileResult(
                path=str(candidate),
                logical_path=str(candidate),
                size=0,
                sha256="",
                error=decision.reason,
            )
        return self._scan_file(candidate, decision.kind)

    def _scan_file(self, path: Path, kind: str) -> FileResult:
        resolved = self.resolver.resolve(path)
        try:
            stat, data = _read_file_limited(
                path,
                self.config.max_file_size + 1,
                follow_symlinks=self.config.follow_symlinks,
            )
            size = stat.st_size
        except OSError as exc:
            return FileResult(
                path=str(path),
                logical_path=resolved.logical,
                size=0,
                sha256="",
                kind=kind,
                error=f"no se pudo leer: {exc}",
            )

        digest = hashlib.sha256(data).hexdigest()
        if self.cache is not None:
            cached = self.cache.get_cached(str(path), digest, self.rules_version)
            if cached is not None and cached.get("verdict") == "clean":
                return FileResult(
                    path=str(path),
                    logical_path=resolved.logical,
                    size=size,
                    sha256=digest,
                    kind=kind,
                    findings=[],
                    ast=None,
                    recommended_action=_recommended_action([], None, kind),
                )
        findings: list[Finding] = []
        ast: dict[str, object] | None = None

        if digest in self.config.hash_blacklist:
            findings.append(_hash_finding())

        if self.yara is not None:
            findings.extend(self.yara.scan(data))

        text = data.decode("utf-8", "replace")
        findings.extend(scan_text(text, kind))

        # Only real PHP files contain an open tag; .inc/.tpl may be C headers or HTML.
        has_php_tag = b"<?php" in data.lower() or b"<?=" in data
        if kind == "php" and has_php_tag and self._php is not None:
            try:
                ast = self._php.analyze(data, path=str(path))
                findings.extend(_ast_findings(ast))
            except PhpWorkerError as exc:
                ast = {"error": str(exc)}
        elif kind == "php" and self._php_error:
            ast = {"error": self._php_error}

        findings = _dedupe(findings)
        action = _recommended_action(findings, ast, kind)
        if self.config.min_severity.rank > Severity.INFO.rank:
            findings = [
                finding
                for finding in findings
                if finding.severity.rank >= self.config.min_severity.rank
            ]
        if self.cache is not None:
            verdict = "clean" if not findings else "infected"
            try:
                self.cache.put_cache(
                    str(path),
                    digest,
                    size,
                    stat.st_mtime_ns,
                    self.rules_version,
                    verdict,
                    len(findings),
                )
            except (AttributeError, TypeError, ValueError):
                pass
        return FileResult(
            path=str(path),
            logical_path=resolved.logical,
            size=size,
            sha256=digest,
            kind=kind,
            findings=findings,
            ast=ast,
            recommended_action=action,
        )

    # -- traversal ---------------------------------------------------------
    def _iter_files(self, root: Path) -> Iterator[Path]:
        if root.is_file():
            if root.is_symlink() and not self.config.follow_symlinks:
                return
            yield root
            return
        if not root.is_dir():
            raise FileNotFoundError(f"no existe: {root}")
        excluded = {name.lower() for name in self.config.excluded_dirs}
        for dirpath, dirnames, filenames in os.walk(
            root, followlinks=self.config.follow_symlinks
        ):
            current = Path(dirpath)
            kept_dirs: list[str] = []
            for name in sorted(dirnames):
                child = current / name
                if name.lower() in excluded:
                    continue
                if not self.config.include_hidden and name.startswith("."):
                    continue
                if child.is_symlink() and not self.config.follow_symlinks:
                    continue
                if self._excluded_by_glob(child.relative_to(root)):
                    continue
                kept_dirs.append(name)
            dirnames[:] = kept_dirs
            for name in sorted(filenames):
                path = current / name
                if not self.config.include_hidden and name.startswith(".") and name not in {".htaccess", ".user.ini"}:
                    continue
                if path.is_symlink() and not self.config.follow_symlinks:
                    continue
                if self._excluded_by_glob(path.relative_to(root)):
                    continue
                yield path

    def _excluded_by_glob(self, relative: Path) -> bool:
        posix = relative.as_posix()
        return any(
            fnmatch.fnmatch(posix, pattern) or fnmatch.fnmatch(relative.name, pattern)
            for pattern in self.config.exclude_globs
        )


def _hash_finding() -> Finding:
    return Finding(
        rule_id="A360-HASH-BLACKLIST",
        title="Hash conocido como malicioso",
        severity=Severity.CRITICAL,
        remediation=Remediation.REVIEW,
        detail="Marcado desde el panel (Aprender) tras revisión manual.",
        source="learning",
    )


def default_rules_dirs() -> tuple[Path, ...]:
    """Devuelve directorios de reglas YARA (incluidas + feed firmado), sin duplicados."""
    candidates: list[Path] = []
    env = os.environ.get("A360_RULES_DIR")
    if env:
        for raw in env.split(os.pathsep):
            if raw.strip():
                candidates.append(Path(raw.strip()))
    for parent in Path(__file__).resolve().parents:
        candidate = parent / "rules"
        if candidate.is_dir():
            candidates.append(candidate)
            break
    candidates.append(Path("/etc/antivirus360/rules"))

    resolved_dirs: list[Path] = []
    seen: set[Path] = set()
    for candidate in candidates:
        target: Path | None = None
        if (candidate / "yara").is_dir():
            target = candidate / "yara"
        elif candidate.name == "yara" and candidate.is_dir():
            target = candidate
        if target is None:
            continue
        resolved = target.resolve(strict=False)
        if resolved in seen:
            continue
        seen.add(resolved)
        resolved_dirs.append(target)
    return tuple(resolved_dirs)


def default_rules_dir() -> Path | None:
    dirs = default_rules_dirs()
    return dirs[0] if dirs else None


def _ast_findings(ast: dict[str, object]) -> list[Finding]:
    findings: list[Finding] = []
    raw = ast.get("findings")
    if not isinstance(raw, list):
        return findings
    for item in raw:
        if not isinstance(item, dict):
            continue
        findings.append(
            Finding(
                rule_id=str(item.get("rule_id", "A360-AST-UNKNOWN")),
                title=str(item.get("title", "Detección AST")),
                severity=Severity.parse(str(item.get("severity", "medium"))),
                remediation=_remediation(item.get("remediation")),
                line=_int_or_none(item.get("line")),
                snippet=str(item.get("snippet", ""))[:200],
                detail=str(item.get("detail", "")),
                source="ast",
            )
        )
    return findings


def _remediation(value: object) -> Remediation:
    try:
        return Remediation(str(value).lower())
    except ValueError:
        return Remediation.REVIEW


def _int_or_none(value: object) -> int | None:
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def _recommended_action(
    findings: list[Finding], ast: dict[str, object] | None, kind: str
) -> Remediation:
    action = Remediation.NONE
    for finding in findings:
        if finding.remediation.rank > action.rank:
            action = finding.remediation
    if kind == "php_disguised":
        return Remediation.QUARANTINE
    removal = (ast or {}).get("removal")
    if isinstance(removal, dict):
        ranges = removal.get("ranges")
        lint_ok = removal.get("lint_ok")
        confidence = str(removal.get("confidence", "low"))
        if ranges and lint_ok is True and confidence in {"high", "medium"}:
            if Remediation.SURGICAL.rank > action.rank:
                action = Remediation.SURGICAL
        if removal.get("would_empty") is True and confidence == "high":
            action = Remediation.QUARANTINE
    return action


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, int | None, str]] = set()
    unique: list[Finding] = []
    for finding in findings:
        key = (finding.rule_id, finding.line, finding.source)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique


def _read_file_limited(
    path: Path, max_bytes: int, *, follow_symlinks: bool = False
) -> tuple[os.stat_result, bytes]:
    if not follow_symlinks and hasattr(os, "O_NOFOLLOW"):
        flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_BINARY", 0)
        fd = os.open(path, flags)
        try:
            st = os.fstat(fd)
            if not stat_module.S_ISREG(st.st_mode):
                raise OSError(f"no es un archivo regular: {path}")
            with os.fdopen(os.dup(fd), "rb") as handle:
                return st, handle.read(max_bytes)
        finally:
            os.close(fd)
    st = path.stat() if follow_symlinks else path.lstat()
    if not stat_module.S_ISREG(st.st_mode):
        raise OSError(f"no es un archivo regular: {path}")
    with path.open("rb") as handle:
        return st, handle.read(max_bytes)
