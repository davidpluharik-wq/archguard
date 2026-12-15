"""Human-readable rendering for archive findings."""

from __future__ import annotations

from typing import List, Optional

from archguard.model import Finding, summarize_findings
from archguard.paths import quote_name


def plural(count: int, singular: str, plural_form: Optional[str] = None) -> str:
    if count == 1:
        return "{} {}".format(count, singular)
    return "{} {}".format(count, plural_form or singular + "s")


def render_findings(findings: List[Finding], summary: Optional[dict] = None) -> str:
    if not findings:
        return "no findings\n"
    lines: List[str] = []
    for finding in findings:
        label = quote_name(finding.entry) if finding.entry is not None else "archive"
        lines.append(
            "{}: {} [{}] {}".format(label, finding.severity, finding.code, finding.message)
        )
    info = summary if summary is not None else summarize_findings(findings)
    lines.append(
        "{}: {}, {}".format(
            plural(info["total"], "finding"),
            plural(info["errors"], "error"),
            plural(info["warnings"], "warning"),
        )
    )
    return "\n".join(lines) + "\n"
