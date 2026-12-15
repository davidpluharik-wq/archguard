"""Data structures for archive audits and findings."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

SEVERITY_ERROR = "error"
SEVERITY_WARNING = "warning"

SEVERITY_ORDER = {SEVERITY_ERROR: 0, SEVERITY_WARNING: 1}

DEFAULT_MAX_ENTRIES = 10000
DEFAULT_MAX_UNCOMPRESSED = 1024 * 1024 * 1024
DEFAULT_MAX_RATIO = 100.0


@dataclass
class Limits:
    """Resource thresholds used for archive-level (zip bomb style) checks."""

    max_entries: int = DEFAULT_MAX_ENTRIES
    max_uncompressed: int = DEFAULT_MAX_UNCOMPRESSED
    max_ratio: float = DEFAULT_MAX_RATIO

    def __post_init__(self) -> None:
        if self.max_entries <= 0:
            raise ValueError("max_entries must be positive")
        if self.max_uncompressed <= 0:
            raise ValueError("max_uncompressed must be positive")
        if self.max_ratio <= 0:
            raise ValueError("max_ratio must be positive")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "max_entries": self.max_entries,
            "max_uncompressed": self.max_uncompressed,
            "max_ratio": self.max_ratio,
        }


@dataclass
class Finding:
    """One diagnostic produced by an audit."""

    code: str
    severity: str
    message: str
    entry: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "entry": self.entry,
            "message": self.message,
        }


@dataclass
class AuditResult:
    """Everything learned while auditing one archive."""

    archive: str
    format: str
    entries: int
    total_uncompressed: int
    compressed_size: int
    findings: List[Finding] = field(default_factory=list)
    limits: Limits = field(default_factory=Limits)

    def summary(self) -> Dict[str, Any]:
        return summarize_findings(self.findings)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "archive": self.archive,
            "format": self.format,
            "entries": self.entries,
            "total_uncompressed": self.total_uncompressed,
            "compressed_size": self.compressed_size,
            "limits": self.limits.to_dict(),
            "findings": [finding.to_dict() for finding in self.findings],
            "summary": self.summary(),
        }


def summarize_findings(findings: List[Finding]) -> Dict[str, Any]:
    counts = {SEVERITY_ERROR: 0, SEVERITY_WARNING: 0}
    by_code: Dict[str, int] = {}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
        by_code[finding.code] = by_code.get(finding.code, 0) + 1
    return {
        "total": len(findings),
        "errors": counts[SEVERITY_ERROR],
        "warnings": counts[SEVERITY_WARNING],
        "by_code": dict(sorted(by_code.items())),
    }


def finding_fails(findings: List[Finding]) -> bool:
    """Any finding (error or warning) fails an audit."""

    return any(finding.severity in (SEVERITY_ERROR, SEVERITY_WARNING) for finding in findings)
