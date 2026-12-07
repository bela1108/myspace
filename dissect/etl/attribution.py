from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any
from uuid import UUID


class EvidenceKind(Enum):
    LOADED = "loaded"
    FILE = "file"
    REGISTRY_DESCRIPTION = "registry_description"
    MANIFEST_OR_ARCHIVE_REGISTRATION = "manifest_or_archive_registration"
    TRUSTED_INSTALLATION_LEDGER = "trusted_installation_ledger"
    PROVIDER_IDENTITY_MATCH = "provider_identity_match"
    DISPLAY_NAME_MATCH = "display_name_match"


class EvidenceState(Enum):
    PRESENT = "present"
    ABSENT = "absent"
    UNKNOWN = "unknown"


class TrustBoundary(Enum):
    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"
    UNKNOWN = "unknown"


class AttributionStatus(Enum):
    ATTRIBUTED = "attributed"
    UNATTRIBUTED = "unattributed"
    AMBIGUOUS = "ambiguous"


@dataclass(frozen=True, slots=True)
class Evidence:
    kind: EvidenceKind
    state: EvidenceState
    source: str | None = None
    trust_boundary: TrustBoundary = TrustBoundary.UNKNOWN
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class DriverCandidate:
    display_name: str
    provider_guid: UUID | str
    version: str
    loaded: EvidenceState | Evidence | None = None
    file: EvidenceState | Evidence | None = None
    registry_description: EvidenceState | Evidence | None = None
    manifest_registration: EvidenceState | Evidence | None = None
    archive_registration: EvidenceState | Evidence | None = None
    installation_ledger: dict[str, Any] | None = None
    evidence: dict[str, Any] = field(default_factory=dict)
    collection_segments: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class UnresolvedCandidate:
    candidate: DriverCandidate
    missing_evidence: tuple[EvidenceKind, ...]
    reasons: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class AttributionResult:
    provider_guid: UUID
    display_name: str
    status: AttributionStatus
    evidence: dict[EvidenceKind, Evidence]
    attributed_candidate: DriverCandidate | None = None
    attributed_version: str | None = None
    unresolved_candidates: tuple[UnresolvedCandidate, ...] = ()
    qualifying_candidates: tuple[UnresolvedCandidate, ...] = ()


def attribute_driver_activity(
    provider_guid: UUID | str,
    display_name: str,
    candidates: list[DriverCandidate],
) -> AttributionResult:
    target_provider_guid = _coerce_guid(provider_guid)
    unresolved: list[UnresolvedCandidate] = []
    attributable: list[UnresolvedCandidate] = []

    for candidate in candidates:
        evaluation = _evaluate_candidate(candidate, target_provider_guid, display_name)
        if evaluation.missing_evidence:
            unresolved.append(evaluation)
        else:
            attributable.append(evaluation)

    if len(attributable) == 1:
        candidate = attributable[0].candidate
        evidence = _evidence_for(candidate, target_provider_guid, display_name)
        return AttributionResult(
            provider_guid=target_provider_guid,
            display_name=display_name,
            status=AttributionStatus.ATTRIBUTED,
            evidence=evidence,
            attributed_candidate=candidate,
            attributed_version=candidate.version,
            unresolved_candidates=tuple(unresolved),
            qualifying_candidates=tuple(attributable),
        )

    status = AttributionStatus.AMBIGUOUS if len(attributable) > 1 else AttributionStatus.UNATTRIBUTED
    return AttributionResult(
        provider_guid=target_provider_guid,
        display_name=display_name,
        status=status,
        evidence=_combined_evidence(attributable, unresolved, target_provider_guid, display_name),
        unresolved_candidates=tuple(unresolved),
        qualifying_candidates=tuple(attributable),
    )


def _evaluate_candidate(
    candidate: DriverCandidate,
    provider_guid: UUID,
    display_name: str,
) -> UnresolvedCandidate:
    evidence = _evidence_for(candidate, provider_guid, display_name)
    missing = tuple(kind for kind, item in evidence.items() if item.state is not EvidenceState.PRESENT)
    reasons = tuple(_reason_for(kind) for kind in missing)
    return UnresolvedCandidate(candidate=candidate, missing_evidence=missing, reasons=reasons)


def _evidence_for(
    candidate: DriverCandidate,
    provider_guid: UUID,
    display_name: str,
) -> dict[EvidenceKind, Evidence]:
    return {
        EvidenceKind.LOADED: _candidate_evidence(candidate, EvidenceKind.LOADED),
        EvidenceKind.FILE: _candidate_evidence(candidate, EvidenceKind.FILE),
        EvidenceKind.REGISTRY_DESCRIPTION: _candidate_evidence(candidate, EvidenceKind.REGISTRY_DESCRIPTION),
        EvidenceKind.MANIFEST_OR_ARCHIVE_REGISTRATION: _registration_evidence(candidate),
        EvidenceKind.TRUSTED_INSTALLATION_LEDGER: _ledger_evidence(candidate),
        EvidenceKind.PROVIDER_IDENTITY_MATCH: _identity_evidence(candidate, provider_guid),
        EvidenceKind.DISPLAY_NAME_MATCH: _display_name_evidence(candidate, display_name),
    }


def _candidate_evidence(candidate: DriverCandidate, kind: EvidenceKind) -> Evidence:
    named_value = {
        EvidenceKind.LOADED: candidate.loaded,
        EvidenceKind.FILE: candidate.file,
        EvidenceKind.REGISTRY_DESCRIPTION: candidate.registry_description,
        EvidenceKind.MANIFEST_OR_ARCHIVE_REGISTRATION: candidate.manifest_registration,
    }.get(kind)
    value = named_value if named_value is not None else _lookup_evidence(candidate, kind.value)
    if isinstance(value, Evidence):
        return value
    if isinstance(value, EvidenceState):
        return Evidence(kind=kind, state=value)
    if value is None:
        return Evidence(kind=kind, state=EvidenceState.UNKNOWN)
    if isinstance(value, dict):
        return Evidence(
            kind=kind,
            state=_coerce_state(value.get("state"), EvidenceState.PRESENT),
            source=value.get("source"),
            trust_boundary=_coerce_trust_boundary(value.get("trust_boundary")),
            details=dict(value.get("details", {})),
        )
    if isinstance(value, str):
        return Evidence(kind=kind, state=EvidenceState(value))
    return Evidence(
        kind=kind,
        state=EvidenceState.PRESENT if value else EvidenceState.ABSENT,
        details={"value": value},
    )


def _registration_evidence(candidate: DriverCandidate) -> Evidence:
    manifest = _candidate_evidence(candidate, EvidenceKind.MANIFEST_OR_ARCHIVE_REGISTRATION)
    if candidate.archive_registration is None:
        return manifest

    archive = candidate.archive_registration
    if isinstance(archive, Evidence):
        archive_evidence = archive
    elif isinstance(archive, EvidenceState):
        archive_evidence = Evidence(
            kind=EvidenceKind.MANIFEST_OR_ARCHIVE_REGISTRATION,
            state=archive,
            source="archive",
        )
    else:
        archive_evidence = Evidence(
            kind=EvidenceKind.MANIFEST_OR_ARCHIVE_REGISTRATION,
            state=_coerce_state(archive, EvidenceState.PRESENT),
            source="archive",
        )

    states = {manifest.state, archive_evidence.state}
    if EvidenceState.PRESENT in states:
        state = EvidenceState.PRESENT
    elif EvidenceState.UNKNOWN in states:
        state = EvidenceState.UNKNOWN
    else:
        state = EvidenceState.ABSENT
    return Evidence(kind=EvidenceKind.MANIFEST_OR_ARCHIVE_REGISTRATION, state=state)


def _ledger_evidence(candidate: DriverCandidate) -> Evidence:
    value = candidate.installation_ledger
    if value is None:
        value = _lookup_evidence(candidate, EvidenceKind.TRUSTED_INSTALLATION_LEDGER.value)

    if isinstance(value, Evidence):
        return value
    if isinstance(value, EvidenceState):
        return Evidence(kind=EvidenceKind.TRUSTED_INSTALLATION_LEDGER, state=value)
    if not isinstance(value, dict):
        return Evidence(kind=EvidenceKind.TRUSTED_INSTALLATION_LEDGER, state=EvidenceState.UNKNOWN)

    trust_boundary = _coerce_trust_boundary(value.get("trust_boundary"))
    ledger_version = value.get("version")
    state = (
        EvidenceState.PRESENT
        if trust_boundary is TrustBoundary.TRUSTED and ledger_version == candidate.version
        else EvidenceState.ABSENT
    )
    return Evidence(
        kind=EvidenceKind.TRUSTED_INSTALLATION_LEDGER,
        state=state,
        source=value.get("source"),
        trust_boundary=trust_boundary,
        details={key: item for key, item in value.items() if key not in {"trust_boundary", "source"}},
    )


def _identity_evidence(candidate: DriverCandidate, provider_guid: UUID) -> Evidence:
    state = EvidenceState.PRESENT if _coerce_guid(candidate.provider_guid) == provider_guid else EvidenceState.ABSENT
    return Evidence(kind=EvidenceKind.PROVIDER_IDENTITY_MATCH, state=state)


def _display_name_evidence(candidate: DriverCandidate, display_name: str) -> Evidence:
    state = EvidenceState.PRESENT if candidate.display_name == display_name else EvidenceState.ABSENT
    return Evidence(kind=EvidenceKind.DISPLAY_NAME_MATCH, state=state)


def _combined_evidence(
    attributable: list[UnresolvedCandidate],
    unresolved: list[UnresolvedCandidate],
    provider_guid: UUID,
    display_name: str,
) -> dict[EvidenceKind, Evidence]:
    evaluations = [*attributable, *unresolved]
    if not evaluations:
        return {kind: Evidence(kind=kind, state=EvidenceState.UNKNOWN) for kind in EvidenceKind}

    combined = _evidence_for(evaluations[0].candidate, provider_guid, display_name)
    for evaluation in evaluations[1:]:
        candidate_evidence = _evidence_for(evaluation.candidate, provider_guid, display_name)
        for kind, evidence in candidate_evidence.items():
            if evidence.state is EvidenceState.PRESENT or combined[kind].state is not EvidenceState.PRESENT:
                combined[kind] = evidence
    return combined


def _lookup_evidence(candidate: DriverCandidate, key: str) -> Any:
    if key in candidate.evidence:
        return candidate.evidence[key]
    try:
        kind = EvidenceKind(key)
    except ValueError:
        return None
    return candidate.evidence.get(kind.name.lower())


def _coerce_guid(value: UUID | str) -> UUID:
    return value if isinstance(value, UUID) else UUID(str(value))


def _coerce_state(value: Any, default: EvidenceState) -> EvidenceState:
    if isinstance(value, EvidenceState):
        return value
    if value is None:
        return default
    return EvidenceState(str(value))


def _coerce_trust_boundary(value: Any) -> TrustBoundary:
    if isinstance(value, TrustBoundary):
        return value
    if value is None:
        return TrustBoundary.UNKNOWN
    return TrustBoundary(str(value))


def _reason_for(kind: EvidenceKind) -> str:
    reasons = {
        EvidenceKind.LOADED: "missing required load witness",
        EvidenceKind.FILE: "missing file existence evidence",
        EvidenceKind.REGISTRY_DESCRIPTION: "missing registry description evidence",
        EvidenceKind.MANIFEST_OR_ARCHIVE_REGISTRATION: "missing manifest or archive registration evidence",
        EvidenceKind.TRUSTED_INSTALLATION_LEDGER: "missing trusted installation ledger entry",
        EvidenceKind.PROVIDER_IDENTITY_MATCH: "provider identity does not match",
        EvidenceKind.DISPLAY_NAME_MATCH: "display name does not match",
    }
    return reasons[kind]
