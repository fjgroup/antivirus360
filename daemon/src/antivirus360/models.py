from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    @classmethod
    def parse(cls, value: str) -> "Severity":
        try:
            return cls(str(value).lower())
        except ValueError:
            return cls.INFO


_SEVERITY_RANK = {
    severity: index
    for index, severity in enumerate(
        [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    )
}


class Remediation(str, Enum):
    NONE = "none"
    REVIEW = "review"
    SURGICAL = "surgical"
    RESTORE_CMS = "restore_cms"
    QUARANTINE = "quarantine"

    @property
    def rank(self) -> int:
        return _REMEDIATION_RANK[self]


_REMEDIATION_RANK = {
    remediation: index
    for index, remediation in enumerate(
        [
            Remediation.NONE,
            Remediation.REVIEW,
            Remediation.SURGICAL,
            Remediation.RESTORE_CMS,
            Remediation.QUARANTINE,
        ]
    )
}


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    remediation: Remediation = Remediation.REVIEW
    line: int | None = None
    snippet: str = ""
    detail: str = ""
    source: str = "heuristic"

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "remediation": self.remediation.value,
            "line": self.line,
            "snippet": self.snippet,
            "detail": self.detail,
            "source": self.source,
        }


@dataclass
class FileResult:
    path: str
    logical_path: str
    size: int
    sha256: str
    kind: str = "other"
    findings: list[Finding] = field(default_factory=list)
    ast: dict[str, Any] | None = None
    recommended_action: Remediation = Remediation.NONE
    error: str | None = None

    @property
    def max_severity(self) -> Severity:
        if not self.findings:
            return Severity.INFO
        return max((finding.severity for finding in self.findings), key=lambda s: s.rank)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "logical_path": self.logical_path,
            "size": self.size,
            "sha256": self.sha256,
            "kind": self.kind,
            "max_severity": self.max_severity.value,
            "recommended_action": self.recommended_action.value,
            "findings": [finding.to_dict() for finding in self.findings],
            "ast": self.ast,
            "error": self.error,
        }


@dataclass
class ScanReport:
    root: str
    started_at: str = field(default_factory=utcnow)
    finished_at: str | None = None
    duration_seconds: float = 0.0
    files_scanned: int = 0
    files_skipped: int = 0
    bytes_scanned: int = 0
    results: list[FileResult] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    capabilities: dict[str, Any] = field(default_factory=dict)

    @property
    def findings_count(self) -> int:
        return sum(len(result.findings) for result in self.results)

    @property
    def infected_files(self) -> int:
        return sum(1 for result in self.results if result.findings)

    def highest_severity(self) -> Severity:
        if not self.results:
            return Severity.INFO
        return max((result.max_severity for result in self.results), key=lambda s: s.rank)

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": self.root,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_seconds": round(self.duration_seconds, 3),
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "bytes_scanned": self.bytes_scanned,
            "findings_count": self.findings_count,
            "infected_files": self.infected_files,
            "highest_severity": self.highest_severity().value,
            "capabilities": self.capabilities,
            "errors": self.errors,
            "results": [result.to_dict() for result in self.results if result.findings or result.error],
        }
