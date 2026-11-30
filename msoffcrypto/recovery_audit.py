from __future__ import annotations

from dataclasses import dataclass
from datetime import MAXYEAR, date, datetime
from typing import Mapping, Sequence


class RecoveryAuditError(ValueError):
    """Raised when protection metadata or a recovery roster cannot be audited."""


@dataclass(frozen=True)
class Protector:
    """Publicly visible recovery metadata for one Office key encryptor."""

    protector_id: str
    protector_type: str = "certificate"
    maintenance_owner_id: str | None = None


@dataclass(frozen=True)
class ProtectionDescription:
    """Offline container description containing only public protection metadata."""

    container_id: str
    protectors: Sequence[Protector]

    def audit(
        self,
        roster: Sequence[RecoveryRosterEntry],
        *,
        start_year: int | None = None,
    ) -> RecoveryCoverageReport:
        return audit_recovery_coverage(self, roster, start_year=start_year)


@dataclass(frozen=True)
class RecoveryRosterEntry:
    """One independently maintained recovery responsibility in an external roster."""

    subject_id: str
    protector_id: str
    maintains_protector: bool
    capability_valid_from: date | str
    capability_valid_to: date | str


@dataclass(frozen=True)
class RecoveryConditionResult:
    protector_present: bool
    maintenance_responsible: bool
    capability_verifiable: bool
    independent_subject: bool

    @property
    def satisfied(self) -> bool:
        return (
            self.protector_present
            and self.maintenance_responsible
            and self.capability_verifiable
            and self.independent_subject
        )


@dataclass(frozen=True)
class ProtectorCoverage:
    protector_id: str
    subject_id: str | None
    first_failure_year: int | None
    conditions_by_year: Mapping[int, RecoveryConditionResult]


@dataclass(frozen=True)
class RecoveryCoverageReport:
    container_id: str
    start_year: int
    first_interruption_year: int | None
    protector_coverage: Sequence[ProtectorCoverage]

    def is_covered_in(self, year: int) -> bool:
        return all(
            year >= self.start_year
            and (coverage.first_failure_year is None or year < coverage.first_failure_year)
            for coverage in self.protector_coverage
        )


def _coerce_date(value: date | str) -> date:
    if isinstance(value, date):
        return value
    if not isinstance(value, str):
        raise RecoveryAuditError("Capability dates must be date values or YYYY-MM-DD strings")
    try:
        return datetime.strptime(value, "%Y-%m-%d").date()
    except ValueError as exc:
        raise RecoveryAuditError("Capability dates must use YYYY-MM-DD") from exc


def _end_of_year(year: int) -> date:
    return date(year, 12, 31)


def _first_failure_year(
    start_year: int,
    valid_from: date,
    valid_to: date,
    maintenance_responsible: bool,
) -> int:
    last_candidate_year = min(MAXYEAR, max(start_year, valid_from.year, valid_to.year))
    for year in range(start_year, last_candidate_year + 1):
        year_end = _end_of_year(year)
        capability_verifiable = valid_from <= year_end and valid_to >= year_end
        if not maintenance_responsible or not capability_verifiable:
            return year
    return last_candidate_year + 1


def audit_recovery_coverage(
    description: ProtectionDescription,
    roster: Sequence[RecoveryRosterEntry],
    *,
    start_year: int | None = None,
) -> RecoveryCoverageReport:
    """Find the first calendar year in which no recovery protector remains covered."""

    protectors = tuple(description.protectors)
    recovery_protectors = tuple(
        protector for protector in protectors if protector.protector_type == "certificate"
    )
    if not recovery_protectors:
        raise RecoveryAuditError("Protection description has no recovery protector")

    protector_ids = [protector.protector_id for protector in recovery_protectors]
    if any(not protector_id for protector_id in protector_ids):
        raise RecoveryAuditError("Recovery protector identifiers must not be empty")
    if len(set(protector_ids)) != len(protector_ids):
        raise RecoveryAuditError("Recovery protector identifiers must be unique")

    entries = tuple(roster)
    if any(not entry.subject_id for entry in entries):
        raise RecoveryAuditError("Recovery subject identifiers must not be empty")
    if any(not isinstance(entry.maintains_protector, bool) for entry in entries):
        raise RecoveryAuditError("Maintenance responsibility must be a boolean value")

    entries_by_protector: dict[str, RecoveryRosterEntry] = {}
    for entry in entries:
        if entry.protector_id in entries_by_protector:
            raise RecoveryAuditError(
                f"Protector {entry.protector_id} has multiple roster entries"
            )
        entries_by_protector[entry.protector_id] = entry

    audit_start_year = start_year if start_year is not None else date.today().year
    if not isinstance(audit_start_year, int) or audit_start_year < 1:
        raise RecoveryAuditError("Audit start year must be a positive integer")
    subject_ids = [entry.subject_id for entry in entries]
    shared_subject_ids = {
        subject_id for subject_id in subject_ids if subject_ids.count(subject_id) > 1
    }
    coverage = []

    for protector in recovery_protectors:
        entry = entries_by_protector.get(protector.protector_id)
        if entry is None:
            result = RecoveryConditionResult(
                protector_present=True,
                maintenance_responsible=False,
                capability_verifiable=False,
                independent_subject=False,
            )
            coverage.append(
                ProtectorCoverage(
                    protector_id=protector.protector_id,
                    subject_id=None,
                    first_failure_year=audit_start_year,
                    conditions_by_year={audit_start_year: result},
                )
            )
            continue

        valid_from = _coerce_date(entry.capability_valid_from)
        valid_to = _coerce_date(entry.capability_valid_to)
        if valid_from > valid_to:
            raise RecoveryAuditError("Capability validity start must not exceed end")

        expected_owner = protector.maintenance_owner_id or entry.subject_id
        independent_subject = (
            entry.subject_id == expected_owner
            and entry.subject_id not in shared_subject_ids
        )
        maintenance_responsible = bool(entry.maintains_protector) and independent_subject
        first_failure_year = _first_failure_year(
            audit_start_year,
            valid_from,
            valid_to,
            maintenance_responsible,
        )
        last_evaluated_year = first_failure_year
        if last_evaluated_year > MAXYEAR:
            last_evaluated_year = MAXYEAR
        conditions = {}
        for year in range(audit_start_year, last_evaluated_year + 1):
            year_end = _end_of_year(year)
            conditions[year] = RecoveryConditionResult(
                protector_present=True,
                maintenance_responsible=maintenance_responsible,
                capability_verifiable=valid_from <= year_end and valid_to >= year_end,
                independent_subject=independent_subject,
            )
        coverage.append(
            ProtectorCoverage(
                protector_id=protector.protector_id,
                subject_id=entry.subject_id,
                first_failure_year=first_failure_year,
                conditions_by_year=conditions,
            )
        )

    first_interruption_year = min(item.first_failure_year for item in coverage)
    return RecoveryCoverageReport(
        container_id=description.container_id,
        start_year=audit_start_year,
        first_interruption_year=first_interruption_year,
        protector_coverage=tuple(coverage),
    )
