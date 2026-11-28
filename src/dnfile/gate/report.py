# -*- coding: utf-8 -*-
"""
Render gate reports as human-readable text or machine-readable JSON.
"""

import json
from dataclasses import asdict
from typing import List

from .evaluate import GateReport, Finding


def _render_findings(lines: List[str], title: str, findings: List[Finding]) -> None:
    lines.append("{} ({})".format(title, len(findings)))
    lines.append("-" * len(lines[-1]))
    if not findings:
        lines.append("  (none)")
        lines.append("")
        return
    for finding in findings:
        lines.append("[{}] {}".format(finding.kind.upper(), finding.subject))
        lines.append("  field         : {}".format(finding.field))
        lines.append("  evidence      : {}".format(finding.evidence))
        lines.append("  rule          : {}".format(finding.rule))
        lines.append("  introduced-by : {}".format(", ".join(finding.introduced_by)))
        if finding.allow_reason:
            lines.append("  allow-reason  : {}".format(finding.allow_reason))
        for note in finding.notes:
            lines.append("  note          : {}".format(note))
    lines.append("")


def render_text(report: GateReport) -> str:
    """Render a human-readable, explainable acceptance report."""
    lines: List[str] = []
    verdict = "PASS" if report.ok else "FAIL"
    lines.append("RELEASE GATE REPORT  [{}]".format(verdict))
    lines.append("=" * len(lines[-1]))
    lines.append("package : {}".format(report.package_root))
    lines.append("policy  : {}".format(report.profile))
    lines.append("")

    _render_findings(lines, "CONFIRMED VIOLATIONS", report.violations)
    _render_findings(lines, "MISSING INFORMATION", report.missing_info)
    _render_findings(lines, "ALLOWED BY POLICY", report.allowed)

    lines.append("CLEAN ASSEMBLIES ({})".format(len(report.clean)))
    lines.append("-" * len(lines[-1]))
    if report.clean:
        for subject in report.clean:
            lines.append("  {}".format(subject))
    else:
        lines.append("  (none)")
    lines.append("")

    if report.skipped:
        lines.append("SKIPPED FILES ({})".format(len(report.skipped)))
        lines.append("-" * len(lines[-1]))
        for path, reason in report.skipped:
            lines.append("  {}: {}".format(path, reason))
        lines.append("")

    return "\n".join(lines)


def to_json(report: GateReport) -> str:
    """Render the report as JSON for machine consumers."""
    return json.dumps(asdict(report), indent=2, sort_keys=True)
