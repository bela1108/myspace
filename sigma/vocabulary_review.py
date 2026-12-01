"""Review of post-transformation vocabularies normalized to a common outcome.

Several source systems may report their status with different native vocabularies.
Each source defines a mapping from its raw status tokens to the canonical
outcome field, optionally preceded by deterministic fold steps (trim,
case folding, whitespace collapse, replacements). This module reviews the
resulting transformed vocabulary and keeps the audit trail needed to explain
why events that look identical after folding still differ.

The review enforces one central rule:

* only mapping rows whose approval state is approved may make a rule
  condition on outcome satisfied;
* observed raw values without a mapping are reported as missing mappings;
* vocabulary rows that are declared but never observed are reported as
  unobserved entries;
* folded event groups are explained member by member, anchored to the exact
  mapping row or fold step that produced each folded value.

The implementation only depends on the Python standard library.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Mapping, Sequence

CANONICAL_OUTCOME_FIELD = "outcome"
NEWLINE = chr(10)


class ApprovalStatus(str, Enum):
    """Approval state of a vocabulary mapping row."""

    APPROVED = "approved"
    PENDING = "pending"
    REJECTED = "rejected"

    @classmethod
    def coerce(cls, value: ApprovalStatus | str | None) -> ApprovalStatus:
        """Normalize an approval value from code or configuration."""
        if value is None:
            return cls.PENDING
        if isinstance(value, ApprovalStatus):
            return value
        text = str(value).strip().lower().replace("-", "_").replace(" ", "_")
        aliases = {
            "unapproved": cls.PENDING,
            "draft": cls.PENDING,
            "review": cls.PENDING,
            "yes": cls.APPROVED,
            "true": cls.APPROVED,
            "accepted": cls.APPROVED,
            "denied": cls.REJECTED,
            "refused": cls.REJECTED,
        }
        if text in aliases:
            return aliases[text]
        try:
            return cls(text)
        except ValueError as exc:  # pragma: no cover - defensive
            raise ValueError(f"Unknown mapping approval status: {value!r}") from exc

    @property
    def label_zh(self) -> str:
        return {
            ApprovalStatus.APPROVED: "已批准",
            ApprovalStatus.PENDING: "待批准",
            ApprovalStatus.REJECTED: "已拒绝",
        }[self]


class FoldKind(str, Enum):
    """Built-in deterministic value folding operations."""

    STRIP = "strip"
    CASEFOLD = "casefold"
    LOWER = "lower"
    COLLAPSE_WHITESPACE = "collapse_whitespace"
    REPLACE = "replace"


@dataclass(frozen=True)
class FoldStep:
    """One ordered folding step applied to a raw status token before lookup.

    The params mapping carries operation specific arguments, e.g. old/new for
    the replace kind.
    """

    step_id: str
    kind: str
    description: str = ""
    params: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def strip(cls, step_id: str = "strip", description: str = "去除首尾空白") -> FoldStep:
        return cls(step_id=step_id, kind=FoldKind.STRIP.value, description=description)

    @classmethod
    def casefold(
        cls, step_id: str = "casefold", description: str = "大小写折叠（casefold）"
    ) -> FoldStep:
        return cls(step_id=step_id, kind=FoldKind.CASEFOLD.value, description=description)

    @classmethod
    def lower(cls, step_id: str = "lower", description: str = "转换为小写") -> FoldStep:
        return cls(step_id=step_id, kind=FoldKind.LOWER.value, description=description)

    @classmethod
    def collapse_whitespace(
        cls,
        step_id: str = "collapse_whitespace",
        description: str = "合并连续空白为单个空格",
    ) -> FoldStep:
        return cls(
            step_id=step_id,
            kind=FoldKind.COLLAPSE_WHITESPACE.value,
            description=description,
        )

    @classmethod
    def replace(
        cls,
        old: str,
        new: str,
        step_id: str | None = None,
        description: str | None = None,
    ) -> FoldStep:
        return cls(
            step_id=step_id or f"replace:{old}->{new}",
            kind=FoldKind.REPLACE.value,
            description=description or f"替换 {old!r} 为 {new!r}",
            params={"old": old, "new": new},
        )

    @classmethod
    def from_dict(cls, data: FoldStep | Mapping[str, Any]) -> FoldStep:
        if isinstance(data, FoldStep):
            return data
        kind = str(data["kind"])
        params = dict(data.get("params", {}))
        if kind == FoldKind.REPLACE.value and "old" not in params:
            params = {"old": data.get("old"), "new": data.get("new")}
        return cls(
            step_id=str(data.get("step_id") or kind),
            kind=kind,
            description=str(data.get("description", "")),
            params=params,
        )

    def apply(self, value: str) -> str:
        """Apply this folding step to value."""
        kind = FoldKind(self.kind)
        if kind is FoldKind.STRIP:
            return value.strip()
        if kind is FoldKind.CASEFOLD:
            return value.casefold()
        if kind is FoldKind.LOWER:
            return value.lower()
        if kind is FoldKind.COLLAPSE_WHITESPACE:
            return " ".join(value.split())
        if kind is FoldKind.REPLACE:
            return value.replace(str(self.params["old"]), str(self.params["new"]))
        raise ValueError(f"Unsupported fold step kind: {self.kind!r}")  # pragma: no cover

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "kind": self.kind,
            "description": self.description,
            "params": dict(self.params),
        }


@dataclass(frozen=True)
class StepTrace:
    """Record of one fold step as applied to one event value."""

    step_id: str
    kind: str
    description: str
    before: str
    after: str
    changed: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.step_id,
            "kind": self.kind,
            "description": self.description,
            "before": self.before,
            "after": self.after,
            "changed": self.changed,
        }


@dataclass(frozen=True)
class MappingEntry:
    """One row of a source vocabulary: raw token to canonical outcome."""

    source: str
    raw_value: str
    outcome: str
    approval: ApprovalStatus = ApprovalStatus.PENDING
    mapping_id: str | None = None
    note: str | None = None

    @property
    def id(self) -> str:
        """Stable anchor identifier for the mapping row."""
        return self.mapping_id or f"{self.source}:{self.raw_value}"

    @property
    def approved(self) -> bool:
        return self.approval is ApprovalStatus.APPROVED

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], source: str | None = None) -> MappingEntry:
        raw_value = data.get("raw_value", data.get("raw", data.get("value")))
        if raw_value is None:
            raise ValueError(f"Mapping entry is missing raw_value: {data!r}")
        source_name = data.get("source", source)
        if source_name is None:
            raise ValueError(f"Mapping entry is missing source: {data!r}")
        approval = data.get("approval", data.get("status", ApprovalStatus.PENDING.value))
        return cls(
            source=str(source_name),
            raw_value=str(raw_value),
            outcome=str(data["outcome"]),
            approval=ApprovalStatus.coerce(approval),
            mapping_id=data.get("mapping_id") or data.get("id"),
            note=data.get("note"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "mapping_id": self.id,
            "source": self.source,
            "raw_value": self.raw_value,
            "outcome": self.outcome,
            "approval": self.approval.value,
            "approved": self.approved,
            "note": self.note,
        }


@dataclass
class SourceVocabulary:
    """Vocabulary and folding pipeline of one event source."""

    source: str
    status_field: str = "status"
    canonical_field: str = CANONICAL_OUTCOME_FIELD
    mappings: list[MappingEntry] = field(default_factory=list)
    fold_steps: list[FoldStep] = field(default_factory=list)
    description: str | None = None

    def __post_init__(self) -> None:
        self._index: dict[str, MappingEntry] = {}
        self.duplicate_raw_values: list[str] = []
        for entry in self.mappings:
            if entry.raw_value in self._index:
                self.duplicate_raw_values.append(entry.raw_value)
            else:
                self._index[entry.raw_value] = entry

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SourceVocabulary:
        return cls(
            source=str(data["source"]),
            status_field=str(data.get("status_field", "status")),
            canonical_field=str(data.get("canonical_field", CANONICAL_OUTCOME_FIELD)),
            mappings=[
                MappingEntry.from_dict(row, source=str(data["source"]))
                for row in data.get("mappings", [])
            ],
            fold_steps=[FoldStep.from_dict(step) for step in data.get("fold_steps", [])],
            description=data.get("description"),
        )

    def lookup(self, folded_key: str) -> MappingEntry | None:
        """Return the mapping row registered for a folded raw key."""
        return self._index.get(folded_key)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "status_field": self.status_field,
            "canonical_field": self.canonical_field,
            "description": self.description,
            "fold_steps": [step.to_dict() for step in self.fold_steps],
            "mappings": [entry.to_dict() for entry in self.mappings],
            "duplicate_raw_values": list(self.duplicate_raw_values),
        }


@dataclass(frozen=True)
class EventRecord:
    """One observed event from one source. The data mapping holds raw fields."""

    event_id: str
    source: str
    data: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def coerce(cls, event: EventRecord | Mapping[str, Any]) -> EventRecord:
        if isinstance(event, EventRecord):
            return event
        if not isinstance(event, Mapping):
            raise TypeError(f"Event must be an EventRecord or mapping, got {type(event)!r}")
        source = event.get("source")
        if source is None:
            raise ValueError(f"Event is missing source: {dict(event)!r}")
        event_id = event.get("event_id") or event.get("id") or event.get("eventId")
        data = event.get("data")
        if data is None:
            data = {
                key: value
                for key, value in event.items()
                if key not in {"event_id", "id", "eventId", "source"}
            }
        if not isinstance(data, dict):
            raise TypeError(f"Event data must be a mapping, got {type(data)!r}")
        return cls(
            event_id=str(event_id) if event_id is not None else f"event-{id(event):x}",
            source=str(source),
            data=dict(data),
        )


RESOLUTION_APPROVED = "approved_mapping"
RESOLUTION_UNAPPROVED = "unapproved_mapping"
RESOLUTION_MISSING = "missing_mapping"
RESOLUTION_UNKNOWN_SOURCE = "unknown_source"
RESOLUTION_MISSING_FIELD = "missing_status_field"

RESOLUTION_LABEL_ZH = {
    RESOLUTION_APPROVED: "已批准映射",
    RESOLUTION_UNAPPROVED: "映射存在但未批准",
    RESOLUTION_MISSING: "缺少映射",
    RESOLUTION_UNKNOWN_SOURCE: "来源未登记词表",
    RESOLUTION_MISSING_FIELD: "事件缺少状态字段",
}


@dataclass
class EventTransformation:
    """Result of folding one event through its source vocabulary."""

    event_id: str
    source: str
    status_field: str
    canonical_field: str
    raw_value: Any
    raw_text: str | None
    folded_key: str | None
    outcome: str | None
    resolution: str
    mapping: MappingEntry | None
    steps: list[StepTrace]
    authoritative: bool
    reason: str

    @property
    def mapping_id(self) -> str | None:
        return self.mapping.id if self.mapping is not None else None

    @property
    def approval(self) -> str | None:
        return self.mapping.approval.value if self.mapping is not None else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "source": self.source,
            "status_field": self.status_field,
            "canonical_field": self.canonical_field,
            "raw_value": self.raw_value,
            "raw_text": self.raw_text,
            "folded_key": self.folded_key,
            "outcome": self.outcome,
            "resolution": self.resolution,
            "resolution_label": RESOLUTION_LABEL_ZH.get(self.resolution, self.resolution),
            "mapping": self.mapping.to_dict() if self.mapping is not None else None,
            "steps": [step.to_dict() for step in self.steps],
            "authoritative": self.authoritative,
            "reason": self.reason,
        }


class RuleOperator(str, Enum):
    """Supported predicate operators for outcome rules."""

    EQ = "eq"
    NE = "ne"
    IN = "in"
    NOT_IN = "not_in"


@dataclass(frozen=True)
class OutcomeRule:
    """A simple rule condition over the canonical outcome field."""

    rule_id: str
    expected: str | Sequence[str]
    operator: RuleOperator = RuleOperator.EQ
    field: str = CANONICAL_OUTCOME_FIELD
    description: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.operator, RuleOperator):
            object.__setattr__(self, "operator", RuleOperator(str(self.operator)))
        if self.operator in (RuleOperator.IN, RuleOperator.NOT_IN):
            values = (
                self.expected
                if isinstance(self.expected, (list, tuple, set, frozenset))
                else [self.expected]
            )
            object.__setattr__(self, "expected", tuple(str(value) for value in values))
        else:
            object.__setattr__(self, "expected", str(self.expected))

    @property
    def expected_values(self) -> list[str]:
        if isinstance(self.expected, tuple):
            return list(self.expected)
        return [self.expected]

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> OutcomeRule:
        return cls(
            rule_id=str(data.get("rule_id") or data.get("id")),
            expected=data.get("expected", data.get("outcome")),
            operator=RuleOperator(str(data.get("operator", "eq"))),
            field=str(data.get("field", CANONICAL_OUTCOME_FIELD)),
            description=str(data.get("description", "")),
        )

    def predicate(self, outcome: str | None) -> bool:
        """Return whether the folded outcome satisfies the raw predicate."""
        if outcome is None:
            return False
        if self.operator is RuleOperator.EQ:
            return outcome == self.expected
        if self.operator is RuleOperator.NE:
            return outcome != self.expected
        if self.operator is RuleOperator.IN:
            return outcome in self.expected_values
        if self.operator is RuleOperator.NOT_IN:
            return outcome not in self.expected_values
        return False  # pragma: no cover

    def condition_text_zh(self) -> str:
        op_zh = {
            RuleOperator.EQ: "=",
            RuleOperator.NE: "!=",
            RuleOperator.IN: "属于",
            RuleOperator.NOT_IN: "不属于",
        }[self.operator]
        values = ", ".join(repr(value) for value in self.expected_values)
        return f"{self.field} {op_zh} {{{values}}}"


@dataclass(frozen=True)
class RuleMatch:
    """An event that satisfies a rule through an approved mapping."""

    event_id: str
    source: str
    outcome: str
    mapping_id: str
    approval: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "source": self.source,
            "outcome": self.outcome,
            "mapping_id": self.mapping_id,
            "approval": self.approval,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class BlockedCandidate:
    """An event whose folded value matches the predicate but lacks approval."""

    event_id: str
    source: str
    outcome: str | None
    resolution: str
    mapping_id: str | None
    approval: str | None
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "source": self.source,
            "outcome": self.outcome,
            "resolution": self.resolution,
            "mapping_id": self.mapping_id,
            "approval": self.approval,
            "reason": self.reason,
        }


@dataclass
class RuleEvaluation:
    """Result of evaluating one OutcomeRule against the review."""

    rule: OutcomeRule
    matches: list[RuleMatch] = field(default_factory=list)
    blocked: list[BlockedCandidate] = field(default_factory=list)
    approved_vocabulary_support: bool = True
    support_reason: str = ""

    @property
    def rule_id(self) -> str:
        return self.rule.rule_id

    def matched_event_ids(self) -> list[str]:
        return [match.event_id for match in self.matches]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule.rule_id,
            "description": self.rule.description,
            "condition": self.rule.condition_text_zh(),
            "operator": self.rule.operator.value,
            "expected": self.rule.expected_values,
            "approved_vocabulary_support": self.approved_vocabulary_support,
            "support_reason": self.support_reason,
            "matches": [match.to_dict() for match in self.matches],
            "blocked": [candidate.to_dict() for candidate in self.blocked],
        }


@dataclass
class MissingMapping:
    """A group of observed raw values with no vocabulary mapping."""

    source: str
    folded_key: str
    raw_variants: list[str]
    count: int
    event_ids: list[str]
    applied_steps: list[str]

    @property
    def raw_value(self) -> str:
        return self.raw_variants[0] if self.raw_variants else self.folded_key

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "raw_value": self.raw_value,
            "raw_variants": list(self.raw_variants),
            "folded_key": self.folded_key,
            "count": self.count,
            "event_ids": list(self.event_ids),
            "applied_steps": list(self.applied_steps),
        }


@dataclass
class SourceReview:
    """All review findings for one source vocabulary."""

    source: str
    status_field: str
    canonical_field: str
    event_count: int
    observed_raw_counts: dict[str, int]
    observed_key_counts: dict[str, int]
    approved_mappings: list[MappingEntry]
    unapproved_mappings: list[MappingEntry]
    missing_mappings: list[MissingMapping]
    unobserved_mappings: list[MappingEntry]
    duplicate_raw_values: list[str]
    produced_outcome_counts: dict[str, int]
    authoritative_outcome_counts: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "status_field": self.status_field,
            "canonical_field": self.canonical_field,
            "event_count": self.event_count,
            "observed_raw_counts": dict(self.observed_raw_counts),
            "observed_key_counts": dict(self.observed_key_counts),
            "approved_mappings": [entry.to_dict() for entry in self.approved_mappings],
            "unapproved_mappings": [entry.to_dict() for entry in self.unapproved_mappings],
            "missing_mappings": [item.to_dict() for item in self.missing_mappings],
            "unobserved_mappings": [entry.to_dict() for entry in self.unobserved_mappings],
            "duplicate_raw_values": list(self.duplicate_raw_values),
            "produced_outcome_counts": dict(self.produced_outcome_counts),
            "authoritative_outcome_counts": dict(self.authoritative_outcome_counts),
        }


@dataclass(frozen=True)
class CanonicalOutcomeInfo:
    """Review row for one value of the transformed outcome vocabulary."""

    outcome: str
    declared_by: list[str]
    approval_states: list[str]
    approved_declared_by: list[str]
    unapproved_declared_by: list[str]
    has_approved_mapping: bool
    observed_count: int
    authoritative_count: int

    @property
    def observed(self) -> bool:
        return self.observed_count > 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome,
            "declared_by": list(self.declared_by),
            "approval_states": list(self.approval_states),
            "approved_declared_by": list(self.approved_declared_by),
            "unapproved_declared_by": list(self.unapproved_declared_by),
            "has_approved_mapping": self.has_approved_mapping,
            "observed_count": self.observed_count,
            "authoritative_count": self.authoritative_count,
            "observed": self.observed,
        }


@dataclass
class FoldMember:
    """One event inside a folded identical-event group."""

    event_id: str
    source: str
    raw_value: str | None
    folded_key: str | None
    outcome: str
    mapping_id: str | None
    approval: str | None
    authoritative: bool
    step_ids: list[str]
    anchor: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "source": self.source,
            "raw_value": self.raw_value,
            "folded_key": self.folded_key,
            "outcome": self.outcome,
            "mapping_id": self.mapping_id,
            "approval": self.approval,
            "authoritative": self.authoritative,
            "step_ids": list(self.step_ids),
            "anchor": self.anchor,
        }


class FoldDifferenceKind(str, Enum):
    """Why members of a folded group should be compared."""

    APPROVAL_DIVERGENCE = "approval_divergence"
    PROVENANCE_EQUIVALENCE = "provenance_equivalence"
    SAME_PROVENANCE = "same_provenance"


@dataclass
class FoldGroup:
    """Events that share the same folded canonical outcome value."""

    outcome: str
    canonical_field: str
    members: list[FoldMember]
    cross_source: bool
    approval_divergence: bool
    kind: FoldDifferenceKind
    explanation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome,
            "canonical_field": self.canonical_field,
            "cross_source": self.cross_source,
            "approval_divergence": self.approval_divergence,
            "kind": self.kind.value,
            "explanation": self.explanation,
            "members": [member.to_dict() for member in self.members],
        }


@dataclass
class VocabularyReviewReport:
    """Complete vocabulary review result: findings, fold groups and rules."""

    sources: list[SourceReview]
    transformations: list[EventTransformation]
    canonical_outcomes: list[CanonicalOutcomeInfo]
    fold_groups: list[FoldGroup]
    rule_evaluations: list[RuleEvaluation]
    unknown_sources: list[str] = field(default_factory=list)

    def transformations_for_source(self, source: str) -> list[EventTransformation]:
        return [item for item in self.transformations if item.source == source]

    def fold_group(self, outcome: str) -> FoldGroup | None:
        for group in self.fold_groups:
            if group.outcome == outcome:
                return group
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "canonical_field": CANONICAL_OUTCOME_FIELD,
            "sources": [source.to_dict() for source in self.sources],
            "canonical_outcome_vocabulary": [item.to_dict() for item in self.canonical_outcomes],
            "transformations": [item.to_dict() for item in self.transformations],
            "fold_groups": [group.to_dict() for group in self.fold_groups],
            "rule_evaluations": [evaluation.to_dict() for evaluation in self.rule_evaluations],
            "unknown_sources": list(self.unknown_sources),
        }

    def to_json(self, *, indent: int | None = 2, ensure_ascii: bool = False) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=ensure_ascii)

    def render_text(self, language: str = "zh") -> str:
        return render_report_text(self, language=language)


class VocabularyReviewer:
    """Run the post-transformation vocabulary review over sources and events."""

    def __init__(
        self, vocabularies: Sequence[SourceVocabulary] | Mapping[str, SourceVocabulary]
    ) -> None:
        if isinstance(vocabularies, Mapping):
            self.vocabularies: dict[str, SourceVocabulary] = dict(vocabularies)
        else:
            self.vocabularies = {vocabulary.source: vocabulary for vocabulary in vocabularies}
        if not self.vocabularies:
            raise ValueError("At least one SourceVocabulary is required")

    def review(
        self,
        events: Iterable[EventRecord | Mapping[str, Any]],
        rules: Sequence[OutcomeRule | Mapping[str, Any]] = (),
    ) -> VocabularyReviewReport:
        event_records = [EventRecord.coerce(event) for event in events]
        rule_objects = [
            rule if isinstance(rule, OutcomeRule) else OutcomeRule.from_dict(rule) for rule in rules
        ]

        transformations = [self._transform(event) for event in event_records]
        source_reviews = [
            self._review_source(vocabulary, transformations)
            for vocabulary in self.vocabularies.values()
        ]
        canonical_outcomes = self._review_canonical_outcomes(transformations)
        fold_groups = self._build_fold_groups(transformations)
        rule_evaluations = [
            self._evaluate_rule(rule, canonical_outcomes, transformations) for rule in rule_objects
        ]
        unknown_sources = sorted(
            {
                item.source
                for item in transformations
                if item.resolution == RESOLUTION_UNKNOWN_SOURCE
            }
        )

        return VocabularyReviewReport(
            sources=source_reviews,
            transformations=transformations,
            canonical_outcomes=canonical_outcomes,
            fold_groups=fold_groups,
            rule_evaluations=rule_evaluations,
            unknown_sources=unknown_sources,
        )

    def _transform(self, event: EventRecord) -> EventTransformation:
        vocabulary = self.vocabularies.get(event.source)
        if vocabulary is None:
            return EventTransformation(
                event_id=event.event_id,
                source=event.source,
                status_field="status",
                canonical_field=CANONICAL_OUTCOME_FIELD,
                raw_value=None,
                raw_text=None,
                folded_key=None,
                outcome=None,
                resolution=RESOLUTION_UNKNOWN_SOURCE,
                mapping=None,
                steps=[],
                authoritative=False,
                reason=f"来源 {event.source!r} 未登记词表，无法转换状态字段",
            )

        raw_value = event.data.get(vocabulary.status_field)
        if raw_value is None:
            return EventTransformation(
                event_id=event.event_id,
                source=event.source,
                status_field=vocabulary.status_field,
                canonical_field=vocabulary.canonical_field,
                raw_value=None,
                raw_text=None,
                folded_key=None,
                outcome=None,
                resolution=RESOLUTION_MISSING_FIELD,
                mapping=None,
                steps=[],
                authoritative=False,
                reason=f"事件 {event.event_id} 缺少状态字段 {vocabulary.status_field!r}",
            )

        raw_text = raw_value if isinstance(raw_value, str) else str(raw_value)
        current = raw_text
        traces: list[StepTrace] = []
        for step in vocabulary.fold_steps:
            after = step.apply(current)
            traces.append(
                StepTrace(
                    step_id=step.step_id,
                    kind=step.kind,
                    description=step.description,
                    before=current,
                    after=after,
                    changed=after != current,
                )
            )
            current = after
        folded_key = current

        entry = vocabulary.lookup(folded_key)
        if entry is None:
            return EventTransformation(
                event_id=event.event_id,
                source=event.source,
                status_field=vocabulary.status_field,
                canonical_field=vocabulary.canonical_field,
                raw_value=raw_value,
                raw_text=raw_text,
                folded_key=folded_key,
                outcome=None,
                resolution=RESOLUTION_MISSING,
                mapping=None,
                steps=traces,
                authoritative=False,
                reason=(
                    f"来源 {event.source} 的词表中没有折叠键 {folded_key!r} 对应的映射行"
                    f"（原始值 {raw_text!r}，状态字段 {vocabulary.status_field!r}）"
                ),
            )

        if entry.approved:
            resolution = RESOLUTION_APPROVED
            authoritative = True
            reason = (
                f"映射 {entry.id} 已批准：{entry.raw_value!r} → {entry.outcome!r}，"
                "可作为规则条件依据"
            )
        else:
            resolution = RESOLUTION_UNAPPROVED
            authoritative = False
            reason = (
                f"映射 {entry.id} 状态为 {entry.approval.label_zh}（{entry.approval.value}）："
                f"{entry.raw_value!r} → {entry.outcome!r}；未经批准，不能满足规则条件"
            )

        return EventTransformation(
            event_id=event.event_id,
            source=event.source,
            status_field=vocabulary.status_field,
            canonical_field=vocabulary.canonical_field,
            raw_value=raw_value,
            raw_text=raw_text,
            folded_key=folded_key,
            outcome=entry.outcome,
            resolution=resolution,
            mapping=entry,
            steps=traces,
            authoritative=authoritative,
            reason=reason,
        )

    def _review_source(
        self, vocabulary: SourceVocabulary, transformations: list[EventTransformation]
    ) -> SourceReview:
        source_items = [item for item in transformations if item.source == vocabulary.source]
        observed_raw_counts: dict[str, int] = {}
        observed_key_counts: dict[str, int] = {}
        missing_groups: dict[str, MissingMapping] = {}
        hit_raw_values: set[str] = set()
        produced_outcome_counts: dict[str, int] = {}
        authoritative_outcome_counts: dict[str, int] = {}

        for item in source_items:
            if item.raw_text is not None:
                observed_raw_counts[item.raw_text] = observed_raw_counts.get(item.raw_text, 0) + 1
            if item.folded_key is not None:
                observed_key_counts[item.folded_key] = (
                    observed_key_counts.get(item.folded_key, 0) + 1
                )
            if item.mapping is not None:
                hit_raw_values.add(item.mapping.raw_value)
            if item.outcome is not None:
                produced_outcome_counts[item.outcome] = (
                    produced_outcome_counts.get(item.outcome, 0) + 1
                )
                if item.authoritative:
                    authoritative_outcome_counts[item.outcome] = (
                        authoritative_outcome_counts.get(item.outcome, 0) + 1
                    )
            if item.resolution == RESOLUTION_MISSING and item.folded_key is not None:
                group = missing_groups.get(item.folded_key)
                if group is None:
                    group = MissingMapping(
                        source=vocabulary.source,
                        folded_key=item.folded_key,
                        raw_variants=[item.raw_text or item.folded_key],
                        count=0,
                        event_ids=[],
                        applied_steps=[trace.step_id for trace in item.steps if trace.changed],
                    )
                    missing_groups[item.folded_key] = group
                group.count += 1
                group.event_ids.append(item.event_id)
                raw_variant = item.raw_text or item.folded_key
                if raw_variant not in group.raw_variants:
                    group.raw_variants.append(raw_variant)

        approved = [entry for entry in vocabulary.mappings if entry.approved]
        unapproved = [entry for entry in vocabulary.mappings if not entry.approved]
        unobserved = [
            entry for entry in vocabulary.mappings if entry.raw_value not in hit_raw_values
        ]

        return SourceReview(
            source=vocabulary.source,
            status_field=vocabulary.status_field,
            canonical_field=vocabulary.canonical_field,
            event_count=len(source_items),
            observed_raw_counts=dict(sorted(observed_raw_counts.items())),
            observed_key_counts=dict(sorted(observed_key_counts.items())),
            approved_mappings=approved,
            unapproved_mappings=unapproved,
            missing_mappings=[missing_groups[key] for key in sorted(missing_groups)],
            unobserved_mappings=unobserved,
            duplicate_raw_values=list(vocabulary.duplicate_raw_values),
            produced_outcome_counts=dict(sorted(produced_outcome_counts.items())),
            authoritative_outcome_counts=dict(sorted(authoritative_outcome_counts.items())),
        )

    def _review_canonical_outcomes(
        self, transformations: list[EventTransformation]
    ) -> list[CanonicalOutcomeInfo]:
        declarations: dict[str, list[MappingEntry]] = {}
        for vocabulary in self.vocabularies.values():
            for entry in vocabulary.mappings:
                declarations.setdefault(entry.outcome, []).append(entry)
        observed_counts: dict[str, int] = {}
        authoritative_counts: dict[str, int] = {}
        for item in transformations:
            if item.outcome is None:
                continue
            observed_counts[item.outcome] = observed_counts.get(item.outcome, 0) + 1
            if item.authoritative:
                authoritative_counts[item.outcome] = authoritative_counts.get(item.outcome, 0) + 1
        infos: list[CanonicalOutcomeInfo] = []
        for outcome in sorted(set(declarations) | set(observed_counts)):
            entries = declarations.get(outcome, [])
            infos.append(
                CanonicalOutcomeInfo(
                    outcome=outcome,
                    declared_by=[entry.id for entry in entries],
                    approval_states=[entry.approval.value for entry in entries],
                    approved_declared_by=[entry.id for entry in entries if entry.approved],
                    unapproved_declared_by=[entry.id for entry in entries if not entry.approved],
                    has_approved_mapping=any(entry.approved for entry in entries),
                    observed_count=observed_counts.get(outcome, 0),
                    authoritative_count=authoritative_counts.get(outcome, 0),
                )
            )
        return infos

    def _build_fold_groups(self, transformations: list[EventTransformation]) -> list[FoldGroup]:
        grouped: dict[str, list[EventTransformation]] = {}
        for item in transformations:
            if item.outcome is not None:
                grouped.setdefault(item.outcome, []).append(item)
        groups: list[FoldGroup] = []
        for outcome in sorted(grouped):
            items = sorted(grouped[outcome], key=lambda item: item.event_id)
            members = [self._build_fold_member(item) for item in items]
            cross_source = len({member.source for member in members}) > 1
            has_authoritative = any(member.authoritative for member in members)
            has_non_authoritative = any(not member.authoritative for member in members)
            approval_divergence = len({member.approval for member in members}) > 1 or (
                has_authoritative and has_non_authoritative
            )
            if approval_divergence and has_authoritative:
                kind = FoldDifferenceKind.APPROVAL_DIVERGENCE
            elif cross_source or len({member.mapping_id for member in members}) > 1:
                kind = FoldDifferenceKind.PROVENANCE_EQUIVALENCE
            else:
                kind = FoldDifferenceKind.SAME_PROVENANCE
            explanation = self._explain_fold_group(outcome, members, kind)
            groups.append(
                FoldGroup(
                    outcome=outcome,
                    canonical_field=CANONICAL_OUTCOME_FIELD,
                    members=members,
                    cross_source=cross_source,
                    approval_divergence=kind is FoldDifferenceKind.APPROVAL_DIVERGENCE,
                    kind=kind,
                    explanation=explanation,
                )
            )
        return groups

    def _build_fold_member(self, item: EventTransformation) -> FoldMember:
        step_ids = [trace.step_id for trace in item.steps if trace.changed]
        if item.mapping is not None:
            anchor = (
                f"词表行 {item.mapping.id}：{item.mapping.raw_value!r} → {item.outcome!r}"
                f"（{item.mapping.approval.label_zh}）"
            )
            if step_ids:
                anchor += f"；前置折叠步骤 {', '.join(step_ids)}"
        else:
            anchor = f"转换结果无映射锚点（{item.resolution}）"
        return FoldMember(
            event_id=item.event_id,
            source=item.source,
            raw_value=item.raw_text,
            folded_key=item.folded_key,
            outcome=item.outcome or "",
            mapping_id=item.mapping_id,
            approval=item.approval,
            authoritative=item.authoritative,
            step_ids=step_ids,
            anchor=anchor,
        )

    def _explain_fold_group(
        self, outcome: str, members: list[FoldMember], kind: FoldDifferenceKind
    ) -> str:
        lines = [
            f"折叠后事件同形：{CANONICAL_OUTCOME_FIELD}={outcome!r}，共 {len(members)} 个事件。"
        ]
        for member in members:
            verdict = (
                "可作为规则依据（批准映射）"
                if member.authoritative
                else "不可作为规则依据（映射未批准/缺失）"
            )
            lines.append(
                f"  - 事件 {member.event_id}（来源 {member.source}，原始值 {member.raw_value!r}）："
                f"{member.anchor}；{verdict}。"
            )
        if kind is FoldDifferenceKind.APPROVAL_DIVERGENCE:
            lines.append(
                "差异不在折叠后的 outcome 取值，而在产生该取值的具体词表行批准状态："
                "只有批准映射对应的事件能满足规则条件，未批准路径即使折叠结果相同也会被闸门拦截。"
            )
        elif kind is FoldDifferenceKind.PROVENANCE_EQUIVALENCE:
            lines.append(
                "折叠结果等价，但各事件分别落到不同来源的具体词表行或折叠步骤；"
                "跨来源同义值的差异由词表/转换步骤解释，而不是由 outcome 本身解释。"
            )
        else:
            lines.append("各事件来自同一词表行，折叠路径与来源一致。")
        return NEWLINE.join(lines)

    def _evaluate_rule(
        self,
        rule: OutcomeRule,
        canonical_outcomes: list[CanonicalOutcomeInfo],
        transformations: list[EventTransformation],
    ) -> RuleEvaluation:
        expected = set(rule.expected_values)
        support_infos = [info for info in canonical_outcomes if info.outcome in expected]
        approved_support = any(info.approved_declared_by for info in support_infos)
        if support_infos and not approved_support:
            support_reason = (
                f"规则期望值 {sorted(expected)} 在转换后词表中只有未批准映射支撑，"
                "任何事件都不能满足该规则"
            )
            vocabulary_support = False
        elif not support_infos:
            support_reason = f"规则期望值 {sorted(expected)} 不在任何来源的转换后 outcome 词表中"
            vocabulary_support = False
        else:
            approved_ids = [
                anchor for info in support_infos for anchor in info.approved_declared_by
            ]
            support_reason = f"规则期望值由已批准词表行支撑：{', '.join(sorted(set(approved_ids)))}"
            vocabulary_support = True

        evaluation = RuleEvaluation(
            rule=rule,
            approved_vocabulary_support=vocabulary_support,
            support_reason=support_reason,
        )
        for item in transformations:
            if not rule.predicate(item.outcome):
                continue
            if item.authoritative and item.mapping is not None:
                evaluation.matches.append(
                    RuleMatch(
                        event_id=item.event_id,
                        source=item.source,
                        outcome=item.outcome or "",
                        mapping_id=item.mapping_id or "",
                        approval=item.approval or ApprovalStatus.APPROVED.value,
                        reason=item.reason,
                    )
                )
            else:
                evaluation.blocked.append(
                    BlockedCandidate(
                        event_id=item.event_id,
                        source=item.source,
                        outcome=item.outcome,
                        resolution=item.resolution,
                        mapping_id=item.mapping_id,
                        approval=item.approval,
                        reason=item.reason,
                    )
                )
        evaluation.matches.sort(key=lambda match: match.event_id)
        evaluation.blocked.sort(key=lambda candidate: candidate.event_id)
        return evaluation


def review_vocabularies(
    vocabularies: Sequence[SourceVocabulary] | Mapping[str, SourceVocabulary],
    events: Iterable[EventRecord | Mapping[str, Any]],
    rules: Sequence[OutcomeRule | Mapping[str, Any]] = (),
) -> VocabularyReviewReport:
    """Convenience entry point: build a reviewer and run the review."""
    return VocabularyReviewer(vocabularies).review(events, rules)


def _approval_zh(status: str | None) -> str:
    if status is None:
        return "无映射"
    try:
        return ApprovalStatus(status).label_zh
    except ValueError:
        return status


def render_report_text(report: VocabularyReviewReport, language: str = "zh") -> str:
    """Render the review report as human-readable Chinese text.

    Structured data is always available via VocabularyReviewReport.to_dict;
    this renderer provides the audit narrative that anchors folded-event
    differences to vocabulary rows and transformation steps.
    """
    if language != "zh":
        raise ValueError(f"Unsupported report language: {language!r} (only 'zh' is provided)")

    lines: list[str] = []
    lines.append("转换后词表复核报告")
    lines.append("=" * 32)
    lines.append(f"来源数量：{len(report.sources)}；事件数量：{len(report.transformations)}")
    if report.unknown_sources:
        lines.append(f"未登记词表的来源：{', '.join(report.unknown_sources)}")

    lines.append("")
    lines.append("一、转换后的 outcome 词表")
    lines.append("-" * 32)
    for info in report.canonical_outcomes:
        state = "有批准映射" if info.has_approved_mapping else "无批准映射"
        if info.observed:
            observed = f"已观察 {info.observed_count} 次（批准路径 {info.authoritative_count} 次）"
        else:
            observed = "未观察到任何事件产出"
        lines.append(
            f"  · outcome={info.outcome!r}：声明行 {', '.join(info.declared_by) or '（无声明）'}；"
            f"批准状态 {', '.join(info.approval_states) or '—'}；{state}；{observed}"
        )

    lines.append("")
    lines.append("二、分来源词表复核")
    lines.append("-" * 32)
    for source in report.sources:
        lines.append(
            f"[来源 {source.source}] 状态字段 {source.status_field!r} → "
            f"{source.canonical_field!r}；事件 {source.event_count} 个"
        )
        lines.append(f"  已批准映射（可满足规则条件）：{len(source.approved_mappings)} 条")
        for entry in source.approved_mappings:
            lines.append(
                f"    [批准] {entry.raw_value!r} → {entry.outcome!r} "
                f"[{entry.approval.value}] 锚点 {entry.id}"
            )
        lines.append(f"  未批准映射（存在但不得满足规则）：{len(source.unapproved_mappings)} 条")
        for entry in source.unapproved_mappings:
            lines.append(
                f"    [未批准] {entry.raw_value!r} → {entry.outcome!r} "
                f"[{entry.approval.value}] 锚点 {entry.id}（{entry.note or '待审批'}）"
            )
        lines.append(f"  缺少映射（已观察但词表无行）：{len(source.missing_mappings)} 类")
        for item in source.missing_mappings:
            variants = "/".join(repr(variant) for variant in item.raw_variants)
            lines.append(
                f"    [缺少] 原始值 {variants}（折叠键 {item.folded_key!r}）出现 {item.count} 次；"
                f"事件 {', '.join(item.event_ids)}；折叠步骤 {', '.join(item.applied_steps) or '无'}"
            )
        lines.append(
            f"  未观察词表条目（已声明但事件样本未出现）：{len(source.unobserved_mappings)} 条"
        )
        for entry in source.unobserved_mappings:
            lines.append(
                f"    [未观察] {entry.raw_value!r} → {entry.outcome!r} "
                f"[{entry.approval.value}] 锚点 {entry.id}"
            )
        if source.duplicate_raw_values:
            lines.append(f"  重复词表键：{', '.join(source.duplicate_raw_values)}")
        lines.append("")

    lines.append("三、折叠同形事件差异（报告落到具体词表/转换步骤）")
    lines.append("-" * 32)
    compared_groups = [group for group in report.fold_groups if len(group.members) >= 2]
    if not compared_groups:
        lines.append("  没有可比较的折叠组。")
    for group in compared_groups:
        kind_zh = {
            FoldDifferenceKind.APPROVAL_DIVERGENCE: "批准状态分歧",
            FoldDifferenceKind.PROVENANCE_EQUIVALENCE: "跨词表/步骤等价",
            FoldDifferenceKind.SAME_PROVENANCE: "同源同路径",
        }[group.kind]
        lines.append(
            f"[折叠组 outcome={group.outcome!r}] 类型：{kind_zh}；"
            f"跨来源：{'是' if group.cross_source else '否'}"
        )
        for member in group.members:
            gate = "批准放行" if member.authoritative else "闸门拦截"
            lines.append(f"    - {member.event_id} @ {member.source}：{member.anchor} → {gate}")
        lines.append(f"    解释：{group.explanation.splitlines()[-1]}")
        lines.append("")

    lines.append("四、规则条件满足评估（仅批准映射可命中）")
    lines.append("-" * 32)
    if not report.rule_evaluations:
        lines.append("  未提供规则。")
    for evaluation in report.rule_evaluations:
        lines.append(
            f"规则 {evaluation.rule.rule_id}：{evaluation.rule.condition_text_zh()}"
            + (f"（{evaluation.rule.description}）" if evaluation.rule.description else "")
        )
        lines.append(f"  词表支撑：{evaluation.support_reason}")
        lines.append(f"  满足条件的事件：{len(evaluation.matches)} 个")
        for match in evaluation.matches:
            lines.append(
                f"    [命中] {match.event_id} @ {match.source} outcome={match.outcome!r} "
                f"经由 {match.mapping_id} [{_approval_zh(match.approval)}]"
            )
        lines.append(f"  折叠值符合谓词但被批准闸门拦截：{len(evaluation.blocked)} 个")
        for candidate in evaluation.blocked:
            lines.append(
                f"    [拦截] {candidate.event_id} @ {candidate.source} "
                f"outcome={candidate.outcome!r}：{candidate.reason}"
            )
        lines.append("")

    return NEWLINE.join(lines).rstrip() + NEWLINE


__all__ = [
    "CANONICAL_OUTCOME_FIELD",
    "NEWLINE",
    "ApprovalStatus",
    "FoldKind",
    "FoldStep",
    "StepTrace",
    "MappingEntry",
    "SourceVocabulary",
    "EventRecord",
    "EventTransformation",
    "RuleOperator",
    "OutcomeRule",
    "RuleMatch",
    "BlockedCandidate",
    "RuleEvaluation",
    "MissingMapping",
    "SourceReview",
    "CanonicalOutcomeInfo",
    "FoldMember",
    "FoldGroup",
    "FoldDifferenceKind",
    "VocabularyReviewReport",
    "VocabularyReviewer",
    "review_vocabularies",
    "render_report_text",
    "RESOLUTION_APPROVED",
    "RESOLUTION_UNAPPROVED",
    "RESOLUTION_MISSING",
    "RESOLUTION_UNKNOWN_SOURCE",
    "RESOLUTION_MISSING_FIELD",
]
