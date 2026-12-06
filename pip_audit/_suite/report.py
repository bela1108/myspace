"""
Rendering for suite-matrix adjudication reports and sign-off records.

Two machine-readable artifacts are produced:

* the full report (JSON or Markdown) with per-suite boundaries, findings,
  merged vulnerability summary and the aggregate gate;
* a compact sign-off record that states exactly which combinations are
  approved by the waiver and which remain blocked.

The merged vulnerability summary groups descriptions; it never rewrites the
per-suite eligibility decisions.
"""

from __future__ import annotations

import json
from typing import Any

from .model import (
    REPORT_SCHEMA,
    SIGNOFF_SCHEMA,
    SuiteFinding,
    SuiteMatrixReport,
    SuiteResult,
    WaiverDocument,
)

_CODE = chr(96)


def code(text: str) -> str:
    """Wrap text in Markdown code spans without embedding literal backticks."""
    return f"{_CODE}{text}{_CODE}"


def _waiver_to_dict(waiver: WaiverDocument | None) -> dict[str, Any] | None:
    if waiver is None:
        return None
    return {
        "waiver_id": waiver.waiver_id,
        "title": waiver.title,
        "signer": waiver.signer,
        "signed_at": waiver.signed_at.isoformat() if waiver.signed_at else None,
        "signature": waiver.signature,
        "path": str(waiver.path) if waiver.path is not None else None,
        "scopes": [
            {
                "scope_index": scope.source_index,
                "suite_id": scope.suite_id,
                "combination": list(scope.combination) if scope.combination else None,
                "vuln_ids": list(scope.vuln_ids),
                "reason": scope.reason,
                "expires_at": scope.expires_at.isoformat() if scope.expires_at else None,
            }
            for scope in waiver.scopes
        ],
    }


def _finding_to_dict(result: SuiteResult, finding: SuiteFinding) -> dict[str, Any]:
    """Serialize one suite finding for the JSON report."""
    vulnerability = finding.vulnerability
    return {
        "suite_id": finding.suite_id,
        "package": {
            "name": finding.dependency.name,
            "canonical_name": finding.dependency.canonical_name,
            "version": str(finding.dependency.version),
        },
        "use": finding.use.to_dict() if finding.use is not None else None,
        "vulnerability": {
            "id": vulnerability.id,
            "aliases": sorted(vulnerability.aliases),
            "description": vulnerability.description,
            "fix_versions": [str(version) for version in vulnerability.fix_versions],
        },
        "disposition": finding.disposition.value,
        "waiver_id": finding.waiver_id,
        "waiver_reason": finding.waiver_reason,
    }


def report_to_dict(report: SuiteMatrixReport) -> dict[str, Any]:
    """Convert a report into a JSON-serializable mapping."""
    return {
        "schema": REPORT_SCHEMA,
        "name": report.name,
        "generated_at": report.generated_at.isoformat(),
        "matrix": {
            "path": str(report.matrix_path),
            "project_dir": str(report.project_dir) if report.project_dir else None,
            "exclusive_groups": [group.to_dict() for group in report.exclusive_groups],
            "suites": [
                {
                    "suite_id": result.suite.suite_id,
                    "label": result.suite.label,
                    "combination": list(result.suite.extras),
                    "environment_path": str(result.suite.environment_path),
                    "decision": result.decision.value,
                    "release_eligible": result.release_eligible,
                    "environment_status": result.suite.build_environment.to_dict()["status"],
                    "blockers": list(result.blockers),
                }
                for result in report.suites
            ],
        },
        "waiver": _waiver_to_dict(report.waiver),
        "suites": [
            {
                "suite_id": result.suite.suite_id,
                "label": result.suite.label,
                "combination": list(result.suite.extras),
                "decision": result.decision.value,
                "release_eligible": result.release_eligible,
                "blockers": list(result.blockers),
                "boundary": result.boundary.to_dict(),
                "environment": result.suite.build_environment.to_dict(),
                "findings": [_finding_to_dict(result, finding) for finding in result.findings],
            }
            for result in report.suites
        ],
        "vulnerability_summary": [item.to_dict() for item in report.vulnerabilities],
        "gate": report.gate.to_dict(),
        "options": {"allow_unrecognized_environment": report.allow_unrecognized_environment},
    }


def render_json(report: SuiteMatrixReport) -> str:
    """Render the full report as pretty JSON."""
    return json.dumps(report_to_dict(report), indent=2, ensure_ascii=False) + "\n"


def build_signoff(report: SuiteMatrixReport) -> dict[str, Any]:
    """
    Build the compact adjudication output for the release sign-off.

    This is the artifact the release publisher should read: it states the
    exact combinations the approval covers, one decision per combination.
    """
    combinations = []
    for result in report.suites:
        waived_ids = sorted(
            {
                finding.vulnerability.id
                for finding in result.findings
                if finding.disposition.value == "waived"
            }
        )
        open_ids = sorted(
            {
                finding.vulnerability.id
                for finding in result.findings
                if finding.disposition.value == "open"
            }
        )
        combinations.append(
            {
                "suite_id": result.suite.suite_id,
                "label": result.suite.label,
                "combination": list(result.suite.extras),
                "decision": result.decision.value,
                "release_eligible": result.release_eligible,
                "environment_status": result.suite.build_environment.to_dict()["status"],
                "waiver_id": report.waiver.waiver_id if report.waiver else None,
                "waived_vulnerability_ids": waived_ids,
                "open_vulnerability_ids": open_ids,
                "blockers": list(result.blockers),
            }
        )
    return {
        "schema": SIGNOFF_SCHEMA,
        "generated_at": report.generated_at.isoformat(),
        "matrix": report.name,
        "waiver_id": report.waiver.waiver_id if report.waiver else None,
        "gate": report.gate.to_dict(),
        "combinations": combinations,
        "note": (
            "Eligibility is scoped to the listed combinations only; a waiver for "
            "one combination does not cover another combination."
        ),
    }


def render_signoff_json(report: SuiteMatrixReport) -> str:
    """Render the sign-off record as pretty JSON."""
    return json.dumps(build_signoff(report), indent=2, ensure_ascii=False) + "\n"


def _md_cell(value: Any) -> str:
    text_value = "" if value is None else str(value)
    return text_value.replace("|", "\\|").replace("\n", " ")


def render_markdown(report: SuiteMatrixReport) -> str:
    """Render the report as a reviewable Markdown document with suite sections."""
    lines: list[str] = []
    gate = report.gate
    lines.append("# Suite Matrix Adjudication Report")
    lines.append("")
    lines.append(f"- Matrix: {code(report.name)}")
    lines.append(f"- Generated at: {report.generated_at.isoformat()}")
    waiver_id = report.waiver.waiver_id if report.waiver else "none"
    lines.append(f"- Waiver: {code(waiver_id)}")
    lines.append(
        f"- Gate: **{gate.status.value.upper()}** "
        f"(approved: {', '.join(code(s) for s in gate.approved_suite_ids) or 'none'}; "
        f"blocked: {', '.join(code(s) for s in gate.blocked_suite_ids) or 'none'})"
    )
    lines.append("")
    lines.append(
        "Suite boundaries are preserved across directory dependencies, environment "
        "resolution and approval output. Vulnerability descriptions are merged across "
        "suites below; release eligibility stays per combination."
    )
    lines.append("")

    lines.append("## Build Environments")
    lines.append("")
    lines.append("| Suite | Builder | Implementation | Python | Platform | Status | Reasons |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    for result in report.suites:
        env = result.suite.build_environment
        lines.append(
            "| {suite} | {builder} | {impl} | {pyver} | {platform} | {status} | {reasons} |".format(
                suite=code(result.suite.suite_id),
                builder=_md_cell(env.builder),
                impl=_md_cell(env.implementation),
                pyver=_md_cell(env.python_version),
                platform=_md_cell(env.platform),
                status=env.recognized and "recognized" or "**unrecognized**",
                reasons=_md_cell("; ".join(env.recognition_reasons)),
            )
        )
    lines.append("")

    lines.append("## Per-Combination Adjudication")
    lines.append("")
    for result in report.suites:
        suite = result.suite
        decision_label = "PASS - release eligible" if result.release_eligible else "FAIL - blocked"
        lines.append(f"### {code(suite.suite_id)} — {decision_label}")
        lines.append("")
        lines.append(f"- Label: {suite.label}")
        lines.append(f"- Extra combination: {', '.join(code(extra) for extra in suite.extras)}")
        dir_ref = result.boundary.directory_dependency.reference or "n/a"
        env_ref = result.boundary.environment_resolution.reference or "n/a"
        appr = result.boundary.approval.detail
        appr_ref = result.boundary.approval.reference or "no waiver"
        targeting_for_boundary = appr.get("scopes_targeting_suite", [])
        if result.boundary.approval.kind == "waiver-scope" and not targeting_for_boundary:
            appr_ref = f"{appr_ref} (no scope targets this combination)"
        lines.append(f"- Boundary: {code(dir_ref)} -> {code(env_ref)} -> {code(appr_ref)}")
        targeting = appr.get("scopes_targeting_suite", [])
        if targeting:
            for scope in targeting:
                vuln_filter = ", ".join(scope["vuln_ids"]) or "all vulnerabilities"
                lines.append(
                    f"- Approval scope #{scope['scope_index']} from {code(str(appr.get('waiver_id')))}: "
                    f"covers {vuln_filter}; active={scope['active']}"
                )
        else:
            lines.append("- Approval scope: none targets this combination")
        lines.append("")
        if result.findings:
            lines.append("| Package | Independent use | Vulnerability | Disposition | Waiver |")
            lines.append("| --- | --- | --- | --- | --- |")
            for finding in result.findings:
                use = finding.use
                use_text = (
                    f"{use.role or 'use'} (extra={use.extra or '?'})" if use is not None else "-"
                )
                waiver_text = finding.waiver_id or "-"
                lines.append(
                    f"| {code(finding.dependency.canonical_name)}@{finding.dependency.version} | {_md_cell(use_text)} | {code(finding.vulnerability.id)} | {finding.disposition.value} | {_md_cell(waiver_text)} |"
                )
            lines.append("")
        else:
            lines.append("No vulnerability findings for this combination.")
            lines.append("")
        if result.blockers:
            lines.append("Blockers:")
            lines.extend(f"- {blocker}" for blocker in result.blockers)
            lines.append("")

    lines.append("## Merged Vulnerability Summary")
    lines.append("")
    if not report.vulnerabilities:
        lines.append("No vulnerabilities across any suite.")
        lines.append("")
    for merged in report.vulnerabilities:
        alias_text = ", ".join(code(alias) for alias in merged.aliases) or "none"
        lines.append(f"### {code(merged.id)} (aliases: {alias_text})")
        lines.append("")
        lines.append(f"Merged description: {merged.description}")
        fix_text = ", ".join(merged.fix_versions) or "none"
        lines.append(f"Fix versions: {fix_text}")
        lines.append("")
        lines.append("Per-combination eligibility (not merged):")
        lines.extend(
            (
                f"- {code(occurrence.suite_id)}: {occurrence.package}@{occurrence.version} "
                f"role={occurrence.role or '-'} extra={occurrence.extra or '-'} -> "
                f"**{occurrence.disposition.value}**"
                + (f" via {code(occurrence.waiver_id)}" if occurrence.waiver_id else "")
            )
            for occurrence in merged.occurrences
        )
        for suite_id, eligibility in merged.eligibility.items():
            lines.append(f"- Eligibility map {code(suite_id)}: {eligibility}")
        lines.append("")

    if report.waiver is not None:
        lines.append("## Signed Waiver")
        lines.append("")
        lines.append(f"- ID: {code(report.waiver.waiver_id)}")
        if report.waiver.title:
            lines.append(f"- Title: {report.waiver.title}")
        if report.waiver.signer:
            lines.append(f"- Signer: {report.waiver.signer}")
        if report.waiver.signed_at:
            lines.append(f"- Signed at: {report.waiver.signed_at.isoformat()}")
        if report.waiver.signature:
            lines.append(f"- Signature marker: {report.waiver.signature}")
        lines.append("")

    lines.append("## Gate Reasons")
    lines.append("")
    if gate.reasons:
        lines.extend(f"- {reason}" for reason in gate.reasons)
    else:
        lines.append("All declared combinations pass their adjudication.")
    lines.append("")
    return "\n".join(lines)
