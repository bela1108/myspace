from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date, datetime
from enum import Enum
from typing import Any, Iterable, Mapping, Sequence

from dateutil import parser
from django.utils import timezone


class IdentityResolutionStatus(str, Enum):
    """Outcome of resolving the actor referenced by a historical log entry."""
    RESOLVED = "resolved"
    AMBIGUOUS = "ambiguous"
    CONFLICTING = "conflicting"
    UNRESOLVED = "unresolved"


class EvidencePriority(int, Enum):
    """Ordered evidence strength; smaller values are stronger evidence."""
    IDENTITY_REVISION = 10
    IDENTIFIER_REVISION = 15
    ACTOR_FOREIGN_KEY = 20
    ACTOR_EMAIL = 30
    LOG_METADATA_EMAIL = 40
    LOG_METADATA_EMPLOYEE_ID = 50
    LOG_METADATA_NAME = 60


@dataclass(frozen=True)
class IdentityRevision:
    """A business-provided, time-bounded mapping for an employee identity."""
    user_id: Any | None = None
    employee_id: str | None = None
    display_name: str | None = None
    email: str | None = None
    valid_from: datetime | None = None
    valid_to: datetime | None = None
    notes: str | None = None

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> "IdentityRevision":
        return cls(
            user_id=data.get("user_id", data.get("actor_id", data.get("id"))),
            employee_id=_string_or_none(
                data.get(
                    "employee_id",
                    data.get("employee_number", data.get("staff_id")),
                )
            ),
            display_name=_string_or_none(
                data.get("display_name", data.get("name", data.get("full_name")))
            ),
            email=_string_or_none(data.get("email", data.get("actor_email"))),
            valid_from=_parse_optional_datetime(
                data.get("valid_from", data.get("start_at", data.get("effective_from")))
            ),
            valid_to=_parse_optional_datetime(
                data.get("valid_to", data.get("end_at", data.get("effective_to")))
            ),
            notes=_string_or_none(data.get("notes", data.get("note"))),
        )


@dataclass(frozen=True)
class IdentityEvidence:
    """A single read-only fact used to support or challenge a candidate."""
    evidence_type: str
    priority: int
    source: str
    value: str | None = None
    details: str | None = None


@dataclass
class IdentityCandidate:
    """A possible actor with all evidence that points to that user id."""
    user_id: Any
    display_name: str | None = None
    employee_id: str | None = None
    email: str | None = None
    evidence: list[IdentityEvidence] = field(default_factory=list)

    @property
    def score(self) -> int:
        return min(item.priority for item in self.evidence)


@dataclass(frozen=True)
class ActorIdentityResolution:
    """Candidates and audit evidence for one log entry and investigation date."""
    log_entry: Any
    query_at: datetime
    identifier: str | None
    status: IdentityResolutionStatus
    confidence: str
    identity: IdentityCandidate | None
    candidates: tuple[IdentityCandidate, ...]
    evidence: tuple[IdentityEvidence, ...]
    conflicts: tuple[IdentityEvidence, ...]
    reason: str


def resolve_log_entry_actor(
    log_entry: Any,
    revisions: Sequence[IdentityRevision | Mapping[str, Any]],
    query_at: datetime | date | str,
    identifier: str | None = None,
) -> ActorIdentityResolution:
    """Resolve a log entry's actor using historical identity revisions."""
    return ActorIdentityResolver(
        revisions=_coerce_revisions(revisions),
        query_at=_parse_datetime(query_at),
        identifier=_string_or_none(identifier),
    ).resolve(log_entry)


resolve_actor_identity = resolve_log_entry_actor


class ActorIdentityResolver:
    """Apply time-bounded identity revisions to the evidence in a log entry."""
    def __init__(
        self,
        revisions: Sequence[IdentityRevision],
        query_at: datetime,
        identifier: str | None = None,
    ) -> None:
        self.revisions = revisions
        self.query_at = query_at
        self.identifier = identifier
        self.candidates: dict[Any, IdentityCandidate] = {}
        self.evidence: list[IdentityEvidence] = []

    def resolve(self, log_entry: Any) -> ActorIdentityResolution:
        log_evidence = _get_log_evidence(log_entry, self.identifier)
        self.evidence.extend(log_evidence)

        if self.identifier:
            for revision in self.revisions:
                if self._is_active(revision) and self._matches_identifier(revision):
                    self._add_identifier_revision_evidence(revision)

        for evidence in log_evidence:
            self._add_log_evidence(evidence)

        candidates = self._sorted_candidates()
        status, reason, confidence = self._status(candidates)
        identity = (
            candidates[0]
            if status
            not in (
                IdentityResolutionStatus.UNRESOLVED,
                IdentityResolutionStatus.AMBIGUOUS,
            )
            else None
        )
        conflicts = (
            tuple(
                item
                for candidate in candidates[1:]
                for item in candidate.evidence
            )
            if len(candidates) > 1
            else ()
        )

        return ActorIdentityResolution(
            log_entry=log_entry,
            query_at=self.query_at,
            identifier=self.identifier,
            status=status,
            confidence=confidence,
            identity=identity,
            candidates=tuple(candidates),
            evidence=tuple(self.evidence),
            conflicts=conflicts,
            reason=reason,
        )

    def _is_active(self, revision: IdentityRevision) -> bool:
        if revision.valid_from is not None and revision.valid_from > self.query_at:
            return False
        if revision.valid_to is not None and revision.valid_to <= self.query_at:
            return False
        return True

    def _matches_identifier(self, revision: IdentityRevision) -> bool:
        if not self.identifier:
            return True
        return revision.employee_id == self.identifier or (
            _string_or_none(revision.user_id) == self.identifier
        )

    def _add_revision_evidence(
        self, revision: IdentityRevision, log_evidence: IdentityEvidence | None = None
    ) -> IdentityCandidate | None:
        if revision.user_id is None:
            return None

        priority = EvidencePriority.IDENTITY_REVISION
        revision_evidence = IdentityEvidence(
            evidence_type=priority.name,
            priority=priority.value,
            source="identity_revision",
            value=revision.employee_id or revision.display_name or revision.email,
            details=revision.notes,
        )
        candidate = self._candidate(revision.user_id)
        candidate.employee_id = revision.employee_id or candidate.employee_id
        candidate.display_name = revision.display_name or candidate.display_name
        candidate.email = revision.email or candidate.email
        self._add_evidence(candidate, revision_evidence)
        if log_evidence is not None:
            self._add_evidence(candidate, log_evidence)
        return candidate

    def _add_identifier_revision_evidence(self, revision: IdentityRevision) -> None:
        if revision.user_id is None:
            return

        priority = EvidencePriority.IDENTIFIER_REVISION
        evidence = IdentityEvidence(
            evidence_type=priority.name,
            priority=priority.value,
            source="identity_revision.identifier",
            value=revision.employee_id or revision.display_name or revision.email,
            details=revision.notes,
        )
        candidate = self._candidate(revision.user_id)
        candidate.employee_id = revision.employee_id or candidate.employee_id
        candidate.display_name = revision.display_name or candidate.display_name
        candidate.email = revision.email or candidate.email
        self._add_evidence(candidate, evidence)

    def _add_revision_metadata_evidence(
        self, revision: IdentityRevision, evidence: IdentityEvidence
    ) -> None:
        candidate = self._candidate(revision.user_id)
        candidate.employee_id = revision.employee_id or candidate.employee_id
        candidate.display_name = revision.display_name or candidate.display_name
        candidate.email = revision.email or candidate.email
        self._add_evidence(candidate, evidence)

    def _add_log_evidence(self, evidence: IdentityEvidence) -> None:
        priority = EvidencePriority[evidence.evidence_type]
        matched_revisions = self._revisions_for_log_evidence(priority, evidence.value)

        for revision in matched_revisions:
            if self._is_active(revision):
                self._add_revision_evidence(revision, evidence)
            else:
                self._add_revision_metadata_evidence(revision, evidence)

        if not matched_revisions and priority == EvidencePriority.ACTOR_FOREIGN_KEY:
            candidate = self._candidate(_coerce_user_id(evidence.value))
            self._add_evidence(candidate, evidence)

    def _revisions_for_log_evidence(
        self, priority: EvidencePriority, value: str | None
    ) -> Sequence[IdentityRevision]:
        if value is None:
            return []

        if priority == EvidencePriority.ACTOR_FOREIGN_KEY:
            return [
                revision
                for revision in self.revisions
                if _string_or_none(revision.user_id) == value
            ]
        if priority in (
            EvidencePriority.ACTOR_EMAIL,
            EvidencePriority.LOG_METADATA_EMAIL,
        ):
            field_name = "email"
        elif priority == EvidencePriority.LOG_METADATA_EMPLOYEE_ID:
            field_name = "employee_id"
        else:
            field_name = "display_name"

        matched = [
            revision
            for revision in self.revisions
            if getattr(revision, field_name) == value
        ]
        if self.identifier and priority == EvidencePriority.LOG_METADATA_EMPLOYEE_ID:
            matched = [
                revision
                for revision in matched
                if revision.employee_id == self.identifier
            ]
        if priority == EvidencePriority.ACTOR_EMAIL:
            return matched
        return [revision for revision in matched if self._is_active(revision)]

    def _candidate(self, user_id: Any) -> IdentityCandidate:
        key = _string_or_none(user_id)
        if key not in self.candidates:
            self.candidates[key] = IdentityCandidate(user_id=user_id)
        return self.candidates[key]

    @staticmethod
    def _add_evidence(
        candidate: IdentityCandidate, evidence: IdentityEvidence
    ) -> None:
        if evidence not in candidate.evidence:
            candidate.evidence.append(evidence)

    def _sorted_candidates(self) -> list[IdentityCandidate]:
        candidates = list(self.candidates.values())
        for candidate in candidates:
            candidate.evidence.sort(
                key=lambda item: (item.priority, item.source, item.value)
            )
        return sorted(
            candidates,
            key=lambda item: (
                item.score,
                _string_or_none(item.user_id) or "",
                item.display_name or "",
            ),
        )

    def _status(
        self, candidates: Sequence[IdentityCandidate]
    ) -> tuple[IdentityResolutionStatus, str, str]:
        if not candidates:
            return (
                IdentityResolutionStatus.UNRESOLVED,
                "No active identity revision matches the log evidence.",
                "none",
            )

        best_score = candidates[0].score
        best = [candidate for candidate in candidates if candidate.score == best_score]
        if len(best) > 1:
            return (
                IdentityResolutionStatus.AMBIGUOUS,
                "Multiple identities have evidence with the same highest priority.",
                "low",
            )

        if len(candidates) > 1:
            return (
                IdentityResolutionStatus.CONFLICTING,
                "Evidence points to more than one identity; the "
                "highest-priority candidate is selected.",
                "medium",
            )

        return (
            IdentityResolutionStatus.RESOLVED,
            "Exactly one active identity matches the available evidence.",
            "high",
        )


def _coerce_revisions(
    revisions: Iterable[IdentityRevision | Mapping[str, Any]],
) -> list[IdentityRevision]:
    return [
        item
        if isinstance(item, IdentityRevision)
        else IdentityRevision.from_mapping(item)
        for item in revisions
    ]


def _get_log_evidence(
    log_entry: Any, identifier: str | None = None
) -> list[IdentityEvidence]:
    evidence = []
    actor_id = getattr(log_entry, "actor_id", None)
    if actor_id is not None:
        priority = EvidencePriority.ACTOR_FOREIGN_KEY
        evidence.append(
            IdentityEvidence(
                evidence_type=priority.name,
                priority=priority.value,
                source="log_entry.actor",
                value=_string_or_none(actor_id),
                details=(
                    "Stored actor foreign key; the related user may "
                    "have been deleted."
                ),
            )
        )

    actor_email = _string_or_none(getattr(log_entry, "actor_email", None))
    if actor_email:
        priority = EvidencePriority.ACTOR_EMAIL
        evidence.append(
            IdentityEvidence(
                evidence_type=priority.name,
                priority=priority.value,
                source="log_entry.actor_email",
                value=actor_email,
            )
        )

    metadata_values = []
    for attrname in ("additional_data", "changes"):
        _collect_strings(getattr(log_entry, attrname, None), metadata_values)
    _collect_changes_text(getattr(log_entry, "changes_text", ""), metadata_values)
    if identifier:
        _collect_identifier_text(
            getattr(log_entry, "changes_text", ""), identifier, metadata_values
        )

    for source, value in metadata_values:
        lowered_source = source.lower()
        if source == "log_entry.changes_text.identifier":
            if "@" in value:
                priority = EvidencePriority.LOG_METADATA_EMAIL
            else:
                priority = EvidencePriority.LOG_METADATA_EMPLOYEE_ID
        elif "email" in lowered_source:
            priority = EvidencePriority.LOG_METADATA_EMAIL
        elif any(token in lowered_source for token in ("employee", "staff", "badge")):
            priority = EvidencePriority.LOG_METADATA_EMPLOYEE_ID
        elif any(token in lowered_source for token in ("actor", "user", "name")):
            priority = EvidencePriority.LOG_METADATA_NAME
        else:
            continue

        evidence.append(
            IdentityEvidence(
                evidence_type=priority.name,
                priority=priority.value,
                source=source,
                value=value,
            )
        )
    return evidence


def _collect_strings(
    value: Any, output: list[tuple[str, str]], prefix: str = ""
) -> None:
    if isinstance(value, Mapping):
        for key, item in value.items():
            child_prefix = f"{prefix}.{key}" if prefix else str(key)
            _collect_strings(item, output, child_prefix)
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            _collect_strings(item, output, f"{prefix}[{index}]")
    elif value is not None:
        text = _string_or_none(value)
        if text:
            output.append((prefix, text))


def _collect_changes_text(value: Any, output: list[tuple[str, str]]) -> None:
    text = _string_or_none(value)
    if not text:
        return

    for statement in text.split(";"):
        if ":" not in statement:
            continue
        source, raw_value = statement.split(":", 1)
        for item in re.split(r"(?:→|->)", raw_value):
            candidate = _string_or_none(item)
            if candidate:
                output.append((source.strip(), candidate))


def _collect_identifier_text(
    text: str | None, identifier: str, output: list[tuple[str, str]]
) -> None:
    if not text or identifier not in text:
        return
    output.append(("log_entry.changes_text.identifier", identifier))


def _parse_datetime(value: datetime | date | str | None) -> datetime:
    if value is None:
        raise ValueError("query_at is required")
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, date):
        parsed = datetime(value.year, value.month, value.day)
    else:
        try:
            parsed = parser.parse(value)
        except (TypeError, ValueError) as exc:
            raise ValueError("query_at must be a date or datetime") from exc

    if timezone.is_naive(parsed):
        return timezone.make_aware(parsed, timezone.get_current_timezone())
    return parsed


def _parse_optional_datetime(
    value: datetime | date | str | None,
) -> datetime | None:
    if value is None:
        return None
    return _parse_datetime(value)


def _string_or_none(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _coerce_user_id(value: str) -> Any:
    if value.isdigit():
        return int(value)
    return value
