"""
Core auditing APIs.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator
from dataclasses import dataclass

from pip_audit._dependency_source import DependencySource
from pip_audit._service import Dependency, VulnerabilityResult, VulnerabilityService
from pip_audit._service.evidence import EvidenceReport, EvidenceStatus

logger = logging.getLogger(__name__)


def _add_unique_vulnerability(
    unique_vulns: list[VulnerabilityResult],
    seen_aliases: set[str],
    vuln: VulnerabilityResult,
) -> None:
    """
    Add a vulnerability result, merging it with an existing alias match.
    """

    if seen_aliases.intersection(vuln.aliases | {vuln.id}):
        idx, previous = next((i, p) for (i, p) in enumerate(unique_vulns) if p.alias_of(vuln))
        unique_vulns[idx] = previous.merge_aliases(vuln)
        return

    seen_aliases.update(vuln.aliases | {vuln.id})
    unique_vulns.append(vuln)


@dataclass(frozen=True)
class AuditOptions:
    """
    Settings the control the behavior of an `Auditor` instance.
    """

    dry_run: bool = False


class Auditor:
    """
    The core class of the `pip-audit` API.

    For a given dependency source and vulnerability service, supply a mapping of dependencies to
    known vulnerabilities.
    """

    def __init__(
        self,
        service: VulnerabilityService,
        options: AuditOptions = AuditOptions(),
        evidence: EvidenceReport | None = None,
    ):
        """
        Create a new auditor. Auditors start with no dependencies to audit;
        each `audit` step is fed a `DependencySource`.

        The behavior of the auditor can be optionally tweaked with the `options`
        parameter.

        `evidence` is the provider evidence report that the audit populates. If
        omitted, a fresh report for the given service is created; adapters may
        share the same report via their `evidence_report` attribute.
        """
        self._service = service
        self._options = options
        if evidence is None:
            evidence = EvidenceReport(
                provider=getattr(service, "provider_name", type(service).__name__)
            )
        self._evidence = evidence

    @property
    def evidence(self) -> EvidenceReport:
        """The provider evidence report collected by this auditor."""
        return self._evidence

    def _record_aggregated_evidence(
        self, dep: Dependency, unique_vulns: list[VulnerabilityResult]
    ) -> None:
        """
        Ensure every audited dependency has an evidence record.

        Evidence-aware adapters already record a detailed outcome (including
        no_record, out_of_scope and error). This fills the gap for services
        that do not record evidence themselves, classifying a successful
        result as found or empty and a skipped dependency as unknown.
        """
        if self._evidence.for_dep(dep) is not None:
            return
        provider = getattr(self._service, "provider_name", type(self._service).__name__)
        version = getattr(dep, "version", None)
        if dep.is_skipped():
            skip_reason = getattr(dep, "skip_reason", None) or "dependency skipped"
            self._evidence.record(
                provider=provider,
                package=dep.canonical_name,
                status=EvidenceStatus.UNKNOWN,
                reason=f"dependency skipped before query: {skip_reason}",
            )
            return

        self._evidence.record(
            provider=provider,
            package=dep.canonical_name,
            version=str(version) if version is not None else None,
            status=EvidenceStatus.FOUND if unique_vulns else EvidenceStatus.EMPTY,
            vuln_count=len(unique_vulns),
            reason=None if unique_vulns else "service returned no vulnerabilities",
        )

    def audit(
        self, source: DependencySource
    ) -> Iterator[tuple[Dependency, list[VulnerabilityResult]]]:
        """
        Perform the auditing step, collecting dependencies from `source`.

        Individual vulnerability results are uniqued based on their `aliases` sets:
        any two results for the same dependency that share an alias are collapsed
        into a single result with a union of all aliases.

        `PYSEC`-identified results are given priority over other results.
        """
        specs = source.collect()

        if self._options.dry_run:
            # Drain the iterator in dry-run mode.
            logger.info(f"Dry run: would have audited {len(list(specs))} packages")
            yield from ()
        else:
            for dep, vulns in self._service.query_all(specs):
                unique_vulns: list[VulnerabilityResult] = []
                seen_aliases: set[str] = set()

                # First pass, add all PYSEC vulnerabilities and track their
                # alias sets.
                for v in vulns:
                    if not v.id.startswith("PYSEC"):
                        continue

                    _add_unique_vulnerability(unique_vulns, seen_aliases, v)

                # Second pass: add any non-PYSEC vulnerabilities.
                for v in vulns:
                    # If we've already seen this vulnerability by another name,
                    # don't add it. Instead, find the previous result and update
                    # its alias set.
                    _add_unique_vulnerability(unique_vulns, seen_aliases, v)

                self._record_aggregated_evidence(dep, unique_vulns)

                yield dep, unique_vulns
