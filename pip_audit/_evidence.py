"""
Offline reconciliation of pip-audit JSON reports with provider evidence.

The remediation workflow sometimes holds two pip-audit JSON reports that
disagree about a registered vulnerability. This module joins vulnerability
identifiers to the per-package provider evidence embedded in each report and
classifies why a risk present in one report is absent from the other:

- error / partial_failure: the provider request failed at run time;
- no_record: the provider had no record of the package or version;
- empty: the provider answered successfully with no vulnerabilities;
- out_of_scope: the read was blocked by the configured policy scope;
- unknown: the report predates provider evidence (an older pip-audit) or the
  relevant part cannot be inferred.

The module can be used as a library or run directly with
python -m pip_audit._evidence report_a.json report_b.json [--json].
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from packaging.utils import canonicalize_name

from pip_audit._service.evidence import EvidenceReport, EvidenceStatus

CONCLUSION_BY_STATUS: dict[EvidenceStatus, tuple[str, str]] = {
    EvidenceStatus.ERROR: (
        "request_failed",
        "the provider query failed at the time; the missing risk is consistent "
        "with a request error or partial failure, not with a clean provider result",
    ),
    EvidenceStatus.NO_RECORD: (
        "no_record",
        "the provider has no record of this package/version (查无数据)",
    ),
    EvidenceStatus.EMPTY: (
        "empty",
        "the provider query succeeded and returned no vulnerabilities (查到为空)",
    ),
    EvidenceStatus.OUT_OF_SCOPE: (
        "out_of_scope",
        "the target is outside the configured policy read scope and was not "
        "actually checked (超出政策读取范围)",
    ),
    EvidenceStatus.UNKNOWN: (
        "unknown",
        "provider evidence is missing or the report was produced by an older "
        "pip-audit version; the outcome cannot be inferred and is marked unknown",
    ),
    EvidenceStatus.FOUND: (
        "found_but_id_absent",
        "the evidence records findings for this package, but the registered ID "
        "(or alias) is not present; check identifier/alias reconciliation",
    ),
}

CONCLUSION_PACKAGE_ABSENT = (
    "package_not_in_report",
    "the package is not listed in the missing report at all; no provider evidence can be joined",
)


def load_json_report(path: str | Path) -> dict[str, Any]:
    """Load and parse a pip-audit JSON report from a path."""
    with Path(path).open("r", encoding="utf-8") as handle:
        payload = json.load(handle)
    if not isinstance(payload, dict):
        raise ValueError(f"expected a JSON object in {path}")
    return payload


def legacy_evidence(payload: dict[str, Any], provider: str = "legacy-report") -> EvidenceReport:
    """
    Synthesize UNKNOWN evidence for a JSON report that has no evidence block.

    Older pip-audit versions only emitted dependencies and vulnerabilities, so
    the provider outcome cannot be inferred; every dependency is marked
    unknown rather than silently treated as a clean empty result.
    """
    report = EvidenceReport(provider=provider)
    dependencies = payload.get("dependencies", [])
    if isinstance(dependencies, list):
        for dep in dependencies:
            if not isinstance(dep, dict) or not dep.get("name"):
                continue
            report.record(
                provider=provider,
                package=str(dep["name"]),
                version=dep.get("version"),
                status=EvidenceStatus.UNKNOWN,
                reason="report has no provider evidence block; outcome cannot be inferred",
            )
    return report


def extract_evidence(payload: dict[str, Any]) -> EvidenceReport:
    """Return the embedded evidence report, or legacy UNKNOWN evidence."""
    block = payload.get("evidence")
    if isinstance(block, dict):
        return EvidenceReport.from_dict(block)
    return legacy_evidence(payload)


def vulnerability_index(payload: dict[str, Any]) -> dict[str, set[str]]:
    """
    Map canonical package names to the vulnerability IDs and aliases appearing
    in a JSON report.
    """
    index: dict[str, set[str]] = {}
    dependencies = payload.get("dependencies", [])
    if not isinstance(dependencies, list):
        return index
    for dep in dependencies:
        if not isinstance(dep, dict) or not dep.get("name"):
            continue
        package = canonicalize_name(str(dep["name"]))
        ids = index.setdefault(package, set())
        vulns = dep.get("vulns", [])
        if not isinstance(vulns, list):
            continue
        for vuln in vulns:
            if not isinstance(vuln, dict):
                continue
            if vuln.get("id"):
                ids.add(str(vuln["id"]))
            aliases = vuln.get("aliases", [])
            if isinstance(aliases, list):
                ids.update(str(alias) for alias in aliases)
    return index


def package_versions(payload: dict[str, Any]) -> dict[str, str | None]:
    """Map canonical package names to their reported version string."""
    versions: dict[str, str | None] = {}
    dependencies = payload.get("dependencies", [])
    if isinstance(dependencies, list):
        for dep in dependencies:
            if isinstance(dep, dict) and dep.get("name"):
                versions[canonicalize_name(str(dep["name"]))] = dep.get("version")
    return versions


def vulnerability_id_map(index: dict[str, set[str]]) -> dict[str, set[str]]:
    """Invert a package-to-IDs index into a vulnerability-ID-to-packages map."""
    id_map: dict[str, set[str]] = {}
    for package, ids in index.items():
        for vuln_id in ids:
            id_map.setdefault(vuln_id, set()).add(package)
    return id_map


@dataclass(frozen=True)
class ReconciliationFinding:
    """A single registered risk whose presence differs between the reports."""

    vuln_id: str
    package: str | None
    present_in: list[str]
    missing_from: list[str]
    evidence_status: str | None
    conclusion: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize the finding to a JSON-friendly dictionary."""
        return {
            "vuln_id": self.vuln_id,
            "package": self.package,
            "present_in": self.present_in,
            "missing_from": self.missing_from,
            "evidence_status": self.evidence_status,
            "conclusion": self.conclusion,
            "detail": self.detail,
        }


@dataclass
class Reconciliation:
    """The result of reconciling two pip-audit JSON reports."""

    labels: tuple[str, str]
    overall_status: dict[str, str] = field(default_factory=dict)
    evidence_counts: dict[str, dict[str, int]] = field(default_factory=dict)
    legacy: dict[str, bool] = field(default_factory=dict)
    findings: list[ReconciliationFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the reconciliation to a JSON-friendly dictionary."""
        return {
            "reports": {
                self.labels[0]: {
                    "overall_status": self.overall_status.get(self.labels[0]),
                    "evidence_counts": self.evidence_counts.get(self.labels[0], {}),
                    "legacy_without_evidence": self.legacy.get(self.labels[0], False),
                },
                self.labels[1]: {
                    "overall_status": self.overall_status.get(self.labels[1]),
                    "evidence_counts": self.evidence_counts.get(self.labels[1], {}),
                    "legacy_without_evidence": self.legacy.get(self.labels[1], False),
                },
            },
            "findings": [finding.to_dict() for finding in self.findings],
        }

    def format_text(self) -> str:
        """Render a human-readable offline reconciliation summary."""
        lines: list[str] = ["Provider evidence reconciliation", "=" * 34]
        for label in self.labels:
            counts = self.evidence_counts.get(label, {})
            counts_text = ", ".join(
                f"{status}={count}" for status, count in sorted(counts.items()) if count
            )
            legacy = (
                " (legacy report, evidence inferred as unknown)" if self.legacy.get(label) else ""
            )
            lines.append(
                f"- {label}: overall={self.overall_status.get(label)} [{counts_text}]{legacy}"
            )
        if not self.findings:
            lines.append("No vulnerability ID discrepancies between the two reports.")
            return "\n".join(lines)
        lines.append("")
        lines.append(f"{len(self.findings)} discrepancy(ies):")
        for finding in self.findings:
            lines.append(
                f"* {finding.vuln_id} (package={finding.package or '?'}) "
                f"present in {', '.join(finding.present_in)}; "
                f"missing from {', '.join(finding.missing_from)}"
            )
            lines.append(f"    evidence_status={finding.evidence_status or 'none'}")
            lines.append(f"    conclusion={finding.conclusion}")
            lines.append(f"    {finding.detail}")
        return "\n".join(lines)


def reconcile(
    payload_a: dict[str, Any],
    payload_b: dict[str, Any],
    label_a: str = "report-a",
    label_b: str = "report-b",
) -> Reconciliation:
    """
    Compare two parsed pip-audit JSON reports and classify risk disappearances.
    """
    labels = (label_a, label_b)
    payloads = (payload_a, payload_b)
    evidence_reports = [extract_evidence(payload) for payload in payloads]
    indexes = [vulnerability_index(payload) for payload in payloads]
    versions = [package_versions(payload) for payload in payloads]
    id_maps = [vulnerability_id_map(index) for index in indexes]

    reconciliation = Reconciliation(labels=labels)
    for label, report, payload in zip(labels, evidence_reports, payloads):
        reconciliation.overall_status[label] = report.overall_status().value
        reconciliation.evidence_counts[label] = report.counts()
        reconciliation.legacy[label] = not isinstance(payload.get("evidence"), dict)

    all_ids: set[str] = set()
    for id_map in id_maps:
        all_ids.update(id_map.keys())

    for vuln_id in sorted(all_ids):
        presence = [vuln_id in id_map for id_map in id_maps]
        if presence[0] == presence[1]:
            continue

        present_positions = [i for i, present in enumerate(presence) if present]
        missing_positions = [i for i, present in enumerate(presence) if not present]
        present_in = [labels[i] for i in present_positions]

        # Locate the package carrying the registered risk in a report where it
        # is present, then join that package to evidence in each missing report.
        package: str | None = None
        for position in present_positions:
            carriers = sorted(id_maps[position].get(vuln_id, set()))
            if carriers:
                package = carriers[0]
                break
            if package is not None:
                break

        for missing_position in missing_positions:
            missing_label = labels[missing_position]
            evidence_status: str | None = None
            conclusion_code = CONCLUSION_PACKAGE_ABSENT[0]
            detail = CONCLUSION_PACKAGE_ABSENT[1]
            if package is not None:
                version = versions[missing_position].get(package)
                record = evidence_reports[missing_position].get(package, version)
                if record is not None:
                    evidence_status = record.status.value
                    conclusion_code, detail = CONCLUSION_BY_STATUS[record.status]
                    if record.reason:
                        detail = f"{detail} (provider reason: {record.reason})"
                elif package in versions[missing_position]:
                    evidence_status = EvidenceStatus.UNKNOWN.value
                    conclusion_code, detail = CONCLUSION_BY_STATUS[EvidenceStatus.UNKNOWN]

            reconciliation.findings.append(
                ReconciliationFinding(
                    vuln_id=vuln_id,
                    package=package,
                    present_in=present_in,
                    missing_from=[missing_label],
                    evidence_status=evidence_status,
                    conclusion=conclusion_code,
                    detail=detail,
                )
            )

    return reconciliation


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint: reconcile two pip-audit JSON report files."""
    parser = argparse.ArgumentParser(
        prog="python -m pip_audit._evidence",
        description=(
            "Reconcile two pip-audit JSON reports using their provider evidence "
            "to explain missing registered vulnerabilities."
        ),
    )
    parser.add_argument("report_a", type=Path, help="first pip-audit JSON report")
    parser.add_argument("report_b", type=Path, help="second pip-audit JSON report")
    parser.add_argument("--label-a", default="report-a", help="label for the first report")
    parser.add_argument("--label-b", default="report-b", help="label for the second report")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    args = parser.parse_args(argv)

    try:
        payload_a = load_json_report(args.report_a)
        payload_b = load_json_report(args.report_b)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"error: could not load reports: {exc}", file=sys.stderr)
        return 2

    result = reconcile(payload_a, payload_b, args.label_a, args.label_b)
    if args.json:
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    else:
        print(result.format_text())
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
