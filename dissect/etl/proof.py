from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Iterable


class ProofStage(str, Enum):
    """Stages that can be proven directly by an ETL event."""

    CHECK_COMPLETED = "check_completed"
    APPROVAL_QUEUED = "approval_queued"
    RECEIPT_WRITTEN = "receipt_written"


class ProofReason(str, Enum):
    """Independent reasons a proof record is incomplete."""

    NO_PROOF = "no_proof"
    APPROVAL_NOT_QUEUED = "approval_not_queued"
    RECEIPT_NOT_WRITTEN = "receipt_not_written"
    STATUS_UNAVAILABLE = "status_unavailable"


DEFAULT_TARGET_FIELDS = (
    "target_id",
    "record_id",
    "object_id",
    "correlation_id",
    "CorrelationId",
    "TargetId",
    "RecordId",
    "ObjectId",
)

DEFAULT_STATUS_FIELDS = (
    "status",
    "state",
    "Status",
    "State",
)

DEFAULT_DESCRIPTION_FIELDS = (
    "description",
    "message",
    "event",
    "name",
    "Description",
    "Message",
    "Event",
    "Name",
)

STAGE_TERMS = {
    ProofStage.CHECK_COMPLETED: (
        "check completed",
        "validation completed",
        "check complete",
        "validation complete",
    ),
    ProofStage.APPROVAL_QUEUED: (
        "approval queued",
        "approve queued",
        "approval pending",
        "approval queue",
    ),
    ProofStage.RECEIPT_WRITTEN: (
        "approval receipt written",
        "receipt written",
        "receipt persisted",
        "receipt write confirmed",
    ),
}

TERM_STAGES = tuple((term, stage) for stage, terms in STAGE_TERMS.items() for term in terms)


@dataclass(frozen=True, slots=True)
class EventEvidence:
    """A single event that proves one stage for one target."""

    event: Any
    stage: ProofStage
    target: str
    description: str
    status: str | None = None


@dataclass(frozen=True, slots=True)
class Proof:
    """The offline evidence collected for one target."""

    target: str
    check_completed: EventEvidence | None = None
    approval_queued: EventEvidence | None = None
    receipt_written: EventEvidence | None = None
    reasons: tuple[ProofReason, ...] = field(default_factory=tuple)

    @property
    def is_approved(self) -> bool:
        return self.receipt_written is not None

    @property
    def is_complete(self) -> bool:
        return (
            self.check_completed is not None
            and self.approval_queued is not None
            and self.receipt_written is not None
        )


@dataclass(frozen=True, slots=True)
class ProofSearchResult:
    """Proof records returned by an offline ETL event search."""

    proofs: tuple[Proof, ...]

    def approved_targets(self) -> tuple[str, ...]:
        return tuple(proof.target for proof in self.proofs if proof.is_approved)

    def incomplete_proofs(self) -> tuple[Proof, ...]:
        return tuple(proof for proof in self.proofs if not proof.is_approved)


def search_offline_proofs(
    events: Iterable[Any],
    *,
    target_fields: Iterable[str] = DEFAULT_TARGET_FIELDS,
    status_fields: Iterable[str] = DEFAULT_STATUS_FIELDS,
    description_fields: Iterable[str] = DEFAULT_DESCRIPTION_FIELDS,
) -> ProofSearchResult:
    """Build proof records from ETL events without consulting an external service."""
    target_field_names = tuple(target_fields)
    status_field_names = tuple(status_fields)
    description_field_names = tuple(description_fields)
    collected: dict[str, dict[ProofStage, EventEvidence]] = {}

    for event in events:
        evidence = _read_evidence(event, target_field_names, status_field_names, description_field_names)
        if evidence is None:
            continue

        stage_evidence = collected.setdefault(evidence.target, {})
        stage_evidence.setdefault(evidence.stage, evidence)

    proofs = tuple(
        _build_proof(target, stage_evidence)
        for target, stage_evidence in sorted(collected.items(), key=lambda item: item[0])
    )
    return ProofSearchResult(proofs)


def retrieve_offline_proofs(
    events: Iterable[Any],
    *,
    target_fields: Iterable[str] = DEFAULT_TARGET_FIELDS,
    status_fields: Iterable[str] = DEFAULT_STATUS_FIELDS,
    description_fields: Iterable[str] = DEFAULT_DESCRIPTION_FIELDS,
) -> ProofSearchResult:
    """Retrieve offline proof records from ETL events."""
    return search_offline_proofs(
        events,
        target_fields=target_fields,
        status_fields=status_fields,
        description_fields=description_fields,
    )


def _read_evidence(
    event: Any,
    target_fields: tuple[str, ...],
    status_fields: tuple[str, ...],
    description_fields: tuple[str, ...],
) -> EventEvidence | None:
    target = _first_present_value(event, target_fields)
    if target is None:
        return None

    target_text = _normalized_text(target)
    if not target_text:
        return None

    description = _first_present_value(event, description_fields)
    description_text = _normalized_text(description)
    stage = _stage_from_description(description_text)
    if stage is None:
        return None

    status = _first_present_value(event, status_fields)
    status_text = _normalized_text(status)

    return EventEvidence(
        event=event,
        stage=stage,
        target=target_text,
        description=description_text,
        status=status_text or None,
    )


def _first_present_value(event: Any, fields: tuple[str, ...]) -> Any:
    values = _event_values(event)
    for name in fields:
        if name in values:
            value = values[name]
            if value is not None:
                return value

    return None


def _event_values(event: Any) -> dict[str, Any]:
    if isinstance(event, Mapping):
        return dict(event)

    event_values = getattr(event, "event_values", None)
    values = {}
    if callable(event_values):
        event_value_data = event_values()
        if isinstance(event_value_data, dict):
            values = event_value_data

    event_attributes = getattr(event, "__dict__", None)
    if isinstance(event_attributes, dict):
        return {**event_attributes, **values}
    return values


def _stage_from_description(description: str) -> ProofStage | None:
    for term, stage in TERM_STAGES:
        if term in description:
            return stage
    return None


def _build_proof(target: str, stage_evidence: dict[ProofStage, EventEvidence]) -> Proof:
    reasons: list[ProofReason] = []

    check_completed = stage_evidence.get(ProofStage.CHECK_COMPLETED)
    approval_queued = stage_evidence.get(ProofStage.APPROVAL_QUEUED)
    receipt_written = stage_evidence.get(ProofStage.RECEIPT_WRITTEN)

    if check_completed is None:
        reasons.append(ProofReason.NO_PROOF)
    if approval_queued is None:
        reasons.append(ProofReason.APPROVAL_NOT_QUEUED)
    elif approval_queued.status is None:
        reasons.append(ProofReason.STATUS_UNAVAILABLE)
    if receipt_written is None:
        reasons.append(ProofReason.RECEIPT_NOT_WRITTEN)

    return Proof(
        target=target,
        check_completed=check_completed,
        approval_queued=approval_queued,
        receipt_written=receipt_written,
        reasons=tuple(reasons),
    )


def _normalized_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        value = value.decode(errors="ignore")
    return str(value).casefold().strip()
