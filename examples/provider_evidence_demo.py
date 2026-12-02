"""
Offline provider-evidence walkthrough with a two-package fake provider.

This script simulates the remediation scenario end to end without network
access. The fake provider handles exactly two pinned packages:

* demo-alpha 1.0.0: queried successfully with no advisories (EMPTY);
* demo-beta 1.0.0: carries the registered risk PYSEC-DEMO-2026-0001.

Run 1 puts the fake provider in its failure phase: the beta request fails with
a simulated HTTP 503 (ERROR evidence), so the audit continues as a partial
failure and the registered risk is absent from report 1. Run 2 switches the
provider to its recovered phase: beta returns the registered risk (FOUND).

The script also writes a legacy-style report without an evidence block (as
produced by older pip-audit) and reconciles it against the recovered report to
show UNKNOWN handling, plus direct probes for OUT_OF_SCOPE (policy guard) and
NO_RECORD (provider has no record). All artifacts are written to an output
directory (a temporary directory by default).

Run with the repository virtualenv:
    .venv/bin/python examples/provider_evidence_demo.py
"""

from __future__ import annotations

import argparse
import json

# Ensure the demo imports the pip_audit package from this checkout, even when
# the virtualenv's console environment points at another seed source.
import sys
import tempfile
from pathlib import Path
from typing import cast

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from packaging.version import Version

from pip_audit._audit import Auditor
from pip_audit._dependency_source.interface import DependencySource
from pip_audit._evidence import reconcile
from pip_audit._format.json import JsonFormat
from pip_audit._service.evidence import EvidenceReport, EvidenceStatus, ReadScopePolicy
from pip_audit._service.interface import (
    Dependency,
    ResolvedDependency,
    ServiceError,
    VulnerabilityResult,
    VulnerabilityService,
)

ALPHA = ResolvedDependency(name="demo-alpha", version=Version("1.0.0"))
BETA = ResolvedDependency(name="demo-beta", version=Version("1.0.0"))
REGISTERED_RISK = "PYSEC-DEMO-2026-0001"
FAKE_ENDPOINT = "https://fake-provider.invalid/v1/query"


class ListSource(DependencySource):
    """A dependency source that yields a fixed list of resolved packages."""

    def __init__(self, deps: list[Dependency]) -> None:
        self._deps = list(deps)

    def collect(self):
        yield from self._deps

    def fix(self, _fix_version) -> None:
        raise NotImplementedError("the demo source does not apply fixes")


class FakeProviderOutage(ServiceError):
    """Raised by the fake provider while it is in its failure phase."""


class TwoPackageFakeProvider(VulnerabilityService):
    """
    A scripted fake vulnerability provider that handles only demo-alpha and
    demo-beta.

    Phases:
    * outage: beta's request fails (simulated 503); alpha stays empty;
    * recovered: beta returns the registered risk; alpha stays empty;
    * no_record: alpha answers as if the provider has no record of it.
    """

    provider_name = "two-package-fake"

    def __init__(
        self,
        phase: str = "recovered",
        scope_policy: ReadScopePolicy | None = None,
    ) -> None:
        self.phase = phase
        self.scope_policy = scope_policy
        self.calls: list[tuple[str, str]] = []

    def query(self, spec: Dependency) -> tuple[Dependency, list[VulnerabilityResult]]:
        if spec.is_skipped():
            self._record_query_evidence(
                spec, EvidenceStatus.UNKNOWN, reason=f"skipped before query: {spec.skip_reason}"
            )
            return spec, []
        spec = cast(ResolvedDependency, spec)
        self.calls.append((spec.canonical_name, str(spec.version)))

        request_body = json.dumps(
            {
                "package": {"name": spec.canonical_name, "ecosystem": "PyPI"},
                "version": str(spec.version),
            }
        )

        if self.scope_policy is not None:
            violation = self.scope_policy.violation_reason(spec, ecosystem="pypi")
            if violation is not None:
                self._record_query_evidence(
                    spec,
                    EvidenceStatus.OUT_OF_SCOPE,
                    method="POST",
                    url=FAKE_ENDPOINT,
                    body=request_body,
                    reason=violation,
                )
                return spec, []

        if spec.canonical_name == "demo-alpha":
            if self.phase == "no_record":
                self._record_query_evidence(
                    spec,
                    EvidenceStatus.NO_RECORD,
                    method="POST",
                    url=FAKE_ENDPOINT,
                    body=request_body,
                    http_status=404,
                    reason="fake provider has no record of demo-alpha",
                )
                return spec, []
            self._record_query_evidence(
                spec,
                EvidenceStatus.EMPTY,
                method="POST",
                url=FAKE_ENDPOINT,
                body=request_body,
                http_status=200,
                reason="fake provider returned no advisories for demo-alpha",
                vuln_count=0,
            )
            return spec, []

        if spec.canonical_name == "demo-beta":
            if self.phase == "outage":
                self._record_query_evidence(
                    spec,
                    EvidenceStatus.ERROR,
                    method="POST",
                    url=FAKE_ENDPOINT,
                    body=request_body,
                    http_status=503,
                    reason="simulated provider outage (HTTP 503)",
                )
                raise FakeProviderOutage("simulated provider outage for demo-beta")

            risk = VulnerabilityResult.create(
                ids=[REGISTERED_RISK, "CVE-DEMO-2026-0001"],
                description="Demo registered risk used by the offline evidence walkthrough",
                fix_versions=[Version("1.0.1")],
                published=None,
            )
            self._record_query_evidence(
                spec,
                EvidenceStatus.FOUND,
                method="POST",
                url=FAKE_ENDPOINT,
                body=request_body,
                http_status=200,
                vuln_count=1,
                detail={"raw_vuln_count": 1},
            )
            return spec, [risk]

        # The fake provider intentionally handles only the two demo packages.
        self._record_query_evidence(
            spec,
            EvidenceStatus.NO_RECORD,
            method="POST",
            url=FAKE_ENDPOINT,
            body=request_body,
            http_status=404,
            reason=f"fake provider does not handle package {spec.canonical_name}",
        )
        return spec, []


def run_audit(phase: str, output_dir: Path, filename: str) -> tuple[dict, EvidenceReport, Path]:
    """Run one audited pass against the fake provider and write its JSON report."""
    provider = TwoPackageFakeProvider(phase=phase)
    report = EvidenceReport(provider=provider.provider_name, capture_failures=True)
    provider.evidence_report = report

    auditor = Auditor(provider, evidence=report)
    result = dict(auditor.audit(ListSource([ALPHA, BETA])))

    formatter = JsonFormat(output_desc=True, output_aliases=True, evidence=report)
    rendered = formatter.format(result, [])
    report_path = output_dir / filename
    report_path.write_text(rendered + "\n", encoding="utf-8")
    return json.loads(rendered), report, report_path


def write_legacy_report(output_dir: Path) -> tuple[dict, Path]:
    """Write an old-format report without an evidence block."""
    legacy_payload = {
        "dependencies": [
            {"name": ALPHA.canonical_name, "version": str(ALPHA.version), "vulns": []},
            {"name": BETA.canonical_name, "version": str(BETA.version), "vulns": []},
        ],
        "fixes": [],
    }
    legacy_path = output_dir / "report-legacy-old-pip-audit.json"
    legacy_path.write_text(
        json.dumps(legacy_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return legacy_payload, legacy_path


def probe_statuses() -> dict[str, EvidenceStatus]:
    """Exercise OUT_OF_SCOPE and NO_RECORD probes with the same two packages."""
    scope_provider = TwoPackageFakeProvider(
        phase="recovered",
        scope_policy=ReadScopePolicy(allowed_packages=frozenset({"demo-beta"})),
    )
    scope_report = EvidenceReport(provider=scope_provider.provider_name)
    scope_provider.evidence_report = scope_report
    scope_provider.query(ALPHA)
    scope_evidence = scope_report.for_dep(ALPHA)
    assert scope_evidence is not None
    assert scope_evidence.status is EvidenceStatus.OUT_OF_SCOPE

    no_record_provider = TwoPackageFakeProvider(phase="no_record")
    no_record_report = EvidenceReport(provider=no_record_provider.provider_name)
    no_record_provider.evidence_report = no_record_report
    no_record_provider.query(ALPHA)
    no_record_evidence = no_record_report.for_dep(ALPHA)
    assert no_record_evidence is not None
    assert no_record_evidence.status is EvidenceStatus.NO_RECORD

    return {
        "out_of_scope": scope_evidence.status,
        "no_record": no_record_evidence.status,
    }


def main(argv: list[str] | None = None) -> int:
    """Run the failure-to-recovery simulation and print the reconciliation."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="directory for generated reports (defaults to a temp directory)",
    )
    args = parser.parse_args(argv)

    output_dir = args.output_dir or Path(tempfile.mkdtemp(prefix="pip-audit-evidence-demo-"))
    output_dir.mkdir(parents=True, exist_ok=True)

    failed_payload, failed_report, failed_path = run_audit(
        phase="outage", output_dir=output_dir, filename="report-1-failed.json"
    )
    recovered_payload, recovered_report, recovered_path = run_audit(
        phase="recovered", output_dir=output_dir, filename="report-2-recovered.json"
    )
    legacy_payload, legacy_path = write_legacy_report(output_dir)
    probes = probe_statuses()

    reconciliation_failure = reconcile(
        failed_payload,
        recovered_payload,
        label_a="report-1-failed",
        label_b="report-2-recovered",
    )
    reconciliation_legacy = reconcile(
        recovered_payload,
        legacy_payload,
        label_a="report-2-recovered",
        label_b="report-legacy-old",
    )

    (output_dir / "reconciliation-failed-vs-recovered.json").write_text(
        json.dumps(reconciliation_failure.to_dict(), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    (output_dir / "reconciliation-recovered-vs-legacy.json").write_text(
        json.dumps(reconciliation_legacy.to_dict(), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    print("pip-audit provider-evidence demo (two-package fake provider, no network)")
    print("=" * 72)
    print(f"Output directory: {output_dir}")
    print()
    print(
        f"Run 1 (outage): overall={failed_report.overall_status().value} "
        f"counts={failed_report.counts()}"
    )
    for record in failed_report.records:
        print(f"  - {record.package} {record.version}: {record.status.value} ({record.reason})")
    print(f"  report: {failed_path}")
    print()
    print(
        f"Run 2 (recovered): overall={recovered_report.overall_status().value} "
        f"counts={recovered_report.counts()}"
    )
    for record in recovered_report.records:
        print(
            f"  - {record.package} {record.version}: {record.status.value} "
            f"vuln_count={record.vuln_count}"
        )
    print(f"  report: {recovered_path}")
    print()
    print("Taxonomy probes with the same two packages:")
    for name, status in probes.items():
        print(f"  - {name}: {status.value}")
    print(f"  legacy report (no evidence block): {legacy_path}")
    print()
    print("Reconciliation: failed run vs recovered run")
    print("-" * 72)
    print(reconciliation_failure.format_text())
    print()
    print("Reconciliation: recovered run vs legacy old-version report")
    print("-" * 72)
    print(reconciliation_legacy.format_text())
    print()
    print("Offline checker CLI:")
    print(
        "  .venv/bin/python -m pip_audit._evidence "
        f"{failed_path} {recovered_path} --label-a failed --label-b recovered"
    )
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
