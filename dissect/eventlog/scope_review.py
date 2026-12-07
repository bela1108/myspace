# ruff: noqa: RUF001 - Chinese audit text intentionally uses full-width punctuation.
"""Recompute historical collection authorization from independent evidence.

The reconciliation keeps three evidence layers separate:

* EventRecord is an independently retained or parsed event observation.
* SelectorRevision is an immutable collection selector revision.
* SealRecord is the event set actually sealed for one selector revision.

Matching is set-based across provider, channel and category. Rename mappings
are used only when process material supplies verified evidence. Missing
coordinates and unverified aliases remain unresolved instead of being treated
as equivalent or assumed complete.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

AXES: tuple[str, str, str] = ("provider", "channel", "category")

MATCHED = "matched"
NOT_MATCHED = "not_matched"
UNRESOLVED = "unresolved"

COORD_EXACT = "exact"
COORD_ALIASED = "aliased"
COORD_UNRESOLVED = "unresolved"

DECISION_COVERED = "covered_by_original"
DECISION_COVERED_ALIAS = "covered_by_original_via_verified_rename"
DECISION_EXPANDED = "expanded_beyond_original"
DECISION_OUTSIDE_BOTH = "outside_both"
DECISION_UNRESOLVED_ORIGINAL = "unresolved_original_scope"
DECISION_UNRESOLVED_REVIEW = "unresolved_review_scope"

SCHEMA_CASE = "dissect.eventlog.scope-review/case/v1"
SCHEMA_BATCH = "dissect.eventlog.scope-review/batch/v1"


class ScopeReviewError(ValueError):
    """Raised when process material is incomplete or internally inconsistent."""


def canonical_digest(payload: Any) -> str:
    """Return a stable SHA-256 digest for JSON-serializable evidence."""
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class NormalizedCoordinate:
    """A raw axis value after applying only evidenced alias mappings."""

    raw: str | None
    canonical: str | None
    status: str
    evidence_ids: tuple[str, ...] = ()
    reason: str | None = None


@dataclass(frozen=True)
class AliasEntry:
    """One verified or explicitly unverified rename mapping."""

    axis: str
    raw: str
    canonical: str
    evidence_id: str
    verified: bool = True


@dataclass(frozen=True)
class AliasLedger:
    """Rename ledger used to reconcile display names with stable coordinates."""

    ledger_id: str
    evidence: dict[str, Any]
    entries: tuple[AliasEntry, ...]

    @classmethod
    def from_data(cls, data: Mapping[str, Any]) -> AliasLedger:
        entries: list[AliasEntry] = []
        seen: dict[tuple[str, str], AliasEntry] = {}
        for index, item in enumerate(data.get("mappings", [])):
            if not isinstance(item, Mapping):
                raise ScopeReviewError(f"alias mapping {index} must be an object")
            axis = str(item.get("axis", ""))
            raw = str(item.get("raw", ""))
            canonical = str(item.get("canonical", ""))
            evidence_id = str(item.get("evidence_id", ""))
            if axis not in AXES or not raw or not canonical or not evidence_id:
                raise ScopeReviewError(f"alias mapping {index} is missing axis/raw/canonical/evidence_id")
            entry = AliasEntry(
                axis=axis,
                raw=raw,
                canonical=canonical,
                evidence_id=evidence_id,
                verified=bool(item.get("verified", True)),
            )
            key = (axis, raw)
            previous = seen.get(key)
            if previous is not None and previous != entry:
                raise ScopeReviewError(f"conflicting alias mappings for {axis}:{raw}")
            seen[key] = entry
            entries.append(entry)
        return cls(
            ledger_id=str(data.get("ledger_id", "unnamed-alias-ledger")),
            evidence=dict(data.get("evidence", {})),
            entries=tuple(entries),
        )

    def normalize(self, axis: str, value: Any) -> NormalizedCoordinate:
        if value is None or value == "":
            return NormalizedCoordinate(
                raw=None if value is None else str(value),
                canonical=None,
                status=COORD_UNRESOLVED,
                reason=f"{axis} coordinate is missing",
            )
        raw_value = str(value)
        for entry in self.entries:
            if entry.axis == axis and entry.raw == raw_value:
                if not entry.verified:
                    return NormalizedCoordinate(
                        raw=raw_value,
                        canonical=entry.canonical,
                        status=COORD_UNRESOLVED,
                        evidence_ids=(entry.evidence_id,),
                        reason=f"rename mapping {raw_value} -> {entry.canonical} is not verified",
                    )
                return NormalizedCoordinate(
                    raw=raw_value,
                    canonical=entry.canonical,
                    status=COORD_ALIASED,
                    evidence_ids=(entry.evidence_id,),
                )
        return NormalizedCoordinate(raw=raw_value, canonical=raw_value, status=COORD_EXACT)


@dataclass(frozen=True)
class AxisConstraint:
    """Allowed values for one selector axis.

    An omitted constraint is unconstrained. An explicit wildcard still requires
    an observed event coordinate before that axis can match.
    """

    values: tuple[str, ...] = ()
    wildcard: bool = False
    explicit: bool = True

    @classmethod
    def from_data(cls, data: Any) -> AxisConstraint:
        if data is None:
            return cls(wildcard=True, explicit=False)
        if isinstance(data, str):
            return cls(values=(data,), wildcard=data == "*", explicit=True)
        if isinstance(data, Sequence) and not isinstance(data, (bytes, bytearray)):
            raw_values = [str(item) for item in data if item is not None]
            wildcard = "*" in raw_values
            values = tuple(value for value in raw_values if value != "*")
            return cls(values=values, wildcard=wildcard, explicit=True)
        if isinstance(data, Mapping):
            raw_values = [str(item) for item in data.get("values", []) if item is not None]
            wildcard = bool(data.get("wildcard", False)) or "*" in raw_values
            values = tuple(value for value in raw_values if value != "*")
            return cls(values=values, wildcard=wildcard, explicit=True)
        raise ScopeReviewError(f"unsupported axis constraint: {data!r}")

    def normalized_values(
        self, aliases: AliasLedger | None, axis: str
    ) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
        canonical_values: list[str] = []
        evidence_ids: list[str] = []
        reasons: list[str] = []
        for raw_value in self.values:
            coordinate = (
                aliases.normalize(axis, raw_value)
                if aliases is not None
                else NormalizedCoordinate(raw_value, raw_value, COORD_EXACT)
            )
            canonical_values.append(coordinate.canonical or raw_value)
            evidence_ids.extend(coordinate.evidence_ids)
            if coordinate.status == COORD_UNRESOLVED:
                reasons.append(coordinate.reason or f"unverified selector alias on {axis}")
        return tuple(canonical_values), tuple(sorted(set(evidence_ids))), tuple(reasons)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class EventRecord:
    """Independent event observation with the three reconciliation axes."""

    event_id: str
    provider: str | None = None
    channel: str | None = None
    category: str | None = None
    event_code: int | str | None = None
    source: str | None = None
    occurred_at: str | None = None
    attributes: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> EventRecord:
        event_id = data.get("event_id") or data.get("id")
        if event_id is None or str(event_id) == "":
            raise ScopeReviewError("event record is missing event_id")
        return cls(
            event_id=str(event_id),
            provider=_optional_string(data.get("provider")),
            channel=_optional_string(data.get("channel")),
            category=_optional_string(data.get("category")),
            event_code=data.get("event_code") or data.get("event_id_code"),
            source=_optional_string(data.get("source")),
            occurred_at=_optional_string(data.get("occurred_at") or data.get("timestamp")),
            attributes=dict(data.get("attributes", {})),
        )

    def coordinate(self, axis: str) -> str | None:
        if axis == "provider":
            return self.provider
        if axis == "channel":
            return self.channel
        if axis == "category":
            return self.category
        raise ScopeReviewError(f"unknown axis {axis}")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SelectorRevision:
    """One immutable revision of a collection selector."""

    selector_id: str
    revision_id: str
    revision: int
    change_kind: str
    axes: dict[str, AxisConstraint]
    issued_at: str | None = None
    based_on: str | None = None
    notes: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SelectorRevision:
        revision_id = str(data.get("revision_id") or data.get("id") or "")
        selector_id = str(data.get("selector_id") or data.get("selector") or "")
        if not revision_id or not selector_id:
            raise ScopeReviewError("selector revision needs selector_id and revision_id")
        raw_axes = data.get("axes", {})
        if not isinstance(raw_axes, Mapping):
            raise ScopeReviewError(f"selector {revision_id} axes must be an object")
        axes = {axis: AxisConstraint.from_data(raw_axes.get(axis)) for axis in AXES}
        revision_value = data.get("revision", 1)
        try:
            revision = int(revision_value)
        except (TypeError, ValueError) as exc:
            raise ScopeReviewError(f"selector {revision_id} revision must be an integer") from exc
        return cls(
            selector_id=selector_id,
            revision_id=revision_id,
            revision=revision,
            change_kind=str(data.get("change_kind", "revision")),
            axes=axes,
            issued_at=_optional_string(data.get("issued_at")),
            based_on=_optional_string(data.get("based_on")),
            notes=_optional_string(data.get("notes")),
            metadata=dict(data.get("metadata", {})),
        )

    @property
    def fingerprint(self) -> str:
        return canonical_digest(
            {
                "selector_id": self.selector_id,
                "revision_id": self.revision_id,
                "revision": self.revision,
                "change_kind": self.change_kind,
                "axes": {axis: self.axes[axis].to_dict() for axis in AXES},
            }
        )

    def summary(self) -> dict[str, Any]:
        return {
            "selector_id": self.selector_id,
            "revision_id": self.revision_id,
            "revision": self.revision,
            "change_kind": self.change_kind,
            "issued_at": self.issued_at,
            "based_on": self.based_on,
            "notes": self.notes,
            "fingerprint": self.fingerprint,
            "axes": {axis: self.axes[axis].to_dict() for axis in AXES},
        }


@dataclass(frozen=True)
class SealRecord:
    """A sealed event set bound to one selector revision."""

    seal_id: str
    selector_revision_id: str
    event_ids: tuple[str, ...]
    sealed_at: str | None = None
    collector: str | None = None
    digest: str | None = None
    notes: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SealRecord:
        seal_id = str(data.get("seal_id") or data.get("id") or "")
        selector_revision_id = str(data.get("selector_revision_id") or data.get("revision_id") or "")
        raw_event_ids = data.get("event_ids", [])
        if not seal_id or not selector_revision_id:
            raise ScopeReviewError("seal needs seal_id and selector_revision_id")
        if not isinstance(raw_event_ids, Sequence) or isinstance(raw_event_ids, (str, bytes)):
            raise ScopeReviewError(f"seal {seal_id} event_ids must be a list")
        return cls(
            seal_id=seal_id,
            selector_revision_id=selector_revision_id,
            event_ids=tuple(str(event_id) for event_id in raw_event_ids),
            sealed_at=_optional_string(data.get("sealed_at")),
            collector=_optional_string(data.get("collector")),
            digest=_optional_string(data.get("digest")),
            notes=_optional_string(data.get("notes")),
        )

    @property
    def computed_digest(self) -> str:
        return canonical_digest(
            {
                "kind": "dissect.eventlog.scope-review/seal-v1",
                "selector_revision_id": self.selector_revision_id,
                "event_ids": tuple(sorted(self.event_ids)),
            }
        )

    def digest_valid(self) -> bool | None:
        if self.digest is None:
            return None
        return hmac.compare_digest(self.digest, self.computed_digest)

    def summary(self) -> dict[str, Any]:
        return {
            "seal_id": self.seal_id,
            "selector_revision_id": self.selector_revision_id,
            "sealed_at": self.sealed_at,
            "collector": self.collector,
            "event_count": len(self.event_ids),
            "event_ids": list(self.event_ids),
            "digest": self.digest,
            "computed_digest": self.computed_digest,
            "digest_valid": self.digest_valid(),
            "notes": self.notes,
        }


@dataclass
class CaseBundle:
    """All process material for one simulated reconciliation scenario."""

    case_dir: Path
    case_id: str
    title: str
    scenario: str
    events: list[EventRecord]
    selectors: list[SelectorRevision]
    seals: list[SealRecord]
    aliases: AliasLedger | None
    category_catalog: dict[str, Any] | None
    original_revision_id: str
    review_revision_id: str
    expected: dict[str, Any] = field(default_factory=dict)

    def selector(self, revision_id: str) -> SelectorRevision:
        for selector in self.selectors:
            if selector.revision_id == revision_id:
                return selector
        raise ScopeReviewError(f"unknown selector revision {revision_id} in case {self.case_id}")

    @property
    def original_selector(self) -> SelectorRevision:
        return self.selector(self.original_revision_id)

    @property
    def review_selector(self) -> SelectorRevision:
        return self.selector(self.review_revision_id)

    def seals_for(self, revision_id: str) -> list[SealRecord]:
        return [seal for seal in self.seals if seal.selector_revision_id == revision_id]


@dataclass(frozen=True)
class AxisMatch:
    """Per-axis comparison result for one event and one selector."""

    axis: str
    status: str
    event_raw: str | None
    event_canonical: str | None
    selector_raw_values: tuple[str, ...]
    selector_canonical_values: tuple[str, ...]
    alias_evidence: tuple[str, ...]
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class EventMatch:
    """Overall comparison result for one event and one selector."""

    event_id: str
    status: str
    axes: dict[str, AxisMatch]
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "status": self.status,
            "axes": {axis: axis_match.to_dict() for axis, axis_match in self.axes.items()},
            "reasons": list(self.reasons),
        }


def _optional_string(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ScopeReviewError(f"invalid JSON in {path}: {exc}") from exc


def _container_items(data: Any, preferred_key: str) -> list[Any]:
    if isinstance(data, list):
        return data
    if isinstance(data, Mapping):
        if preferred_key in data:
            value = data[preferred_key]
            if isinstance(value, list):
                return value
        for key in ("items", "records", "mappings"):
            value = data.get(key)
            if isinstance(value, list):
                return value
    return []


def load_case(case_dir: str | Path) -> CaseBundle:
    """Load and cross-validate one case directory of process materials."""
    directory = Path(case_dir)
    if not directory.is_dir():
        raise ScopeReviewError(f"case directory does not exist: {directory}")

    metadata_path = directory / "case.json"
    metadata = _read_json(metadata_path) if metadata_path.is_file() else {}
    if not isinstance(metadata, Mapping):
        raise ScopeReviewError(f"case metadata must be an object: {metadata_path}")

    case_id = str(metadata.get("case_id") or directory.name)
    title = str(metadata.get("title") or case_id)
    scenario = str(metadata.get("scenario") or "")

    events_path = directory / "events.json"
    events_data = _read_json(events_path) if events_path.is_file() else metadata.get("events", [])
    events: list[EventRecord] = []
    seen_event_ids: set[str] = set()
    for index, item in enumerate(_container_items(events_data, "events")):
        if not isinstance(item, Mapping):
            raise ScopeReviewError(f"event {index} must be an object in {events_path}")
        event = EventRecord.from_dict(item)
        if event.event_id in seen_event_ids:
            raise ScopeReviewError(f"duplicate event_id {event.event_id} in case {case_id}")
        seen_event_ids.add(event.event_id)
        events.append(event)

    selectors_path = directory / "selectors.json"
    selectors_data = _read_json(selectors_path) if selectors_path.is_file() else metadata.get("selectors", [])
    selectors: list[SelectorRevision] = []
    seen_revision_ids: set[str] = set()
    for index, item in enumerate(_container_items(selectors_data, "selectors")):
        if not isinstance(item, Mapping):
            raise ScopeReviewError(f"selector {index} must be an object in {selectors_path}")
        selector = SelectorRevision.from_dict(item)
        if selector.revision_id in seen_revision_ids:
            raise ScopeReviewError(f"duplicate selector revision {selector.revision_id}")
        seen_revision_ids.add(selector.revision_id)
        selectors.append(selector)
    if len(selectors) < 2:
        raise ScopeReviewError(f"case {case_id} needs original and review selector revisions")

    seals_path = directory / "seals.json"
    seals_data = _read_json(seals_path) if seals_path.is_file() else metadata.get("seals", [])
    seals: list[SealRecord] = []
    seen_seal_ids: set[str] = set()
    for index, item in enumerate(_container_items(seals_data, "seals")):
        if not isinstance(item, Mapping):
            raise ScopeReviewError(f"seal {index} must be an object in {seals_path}")
        seal = SealRecord.from_dict(item)
        if seal.seal_id in seen_seal_ids:
            raise ScopeReviewError(f"duplicate seal_id {seal.seal_id}")
        seen_seal_ids.add(seal.seal_id)
        if seal.selector_revision_id not in seen_revision_ids:
            raise ScopeReviewError(
                f"seal {seal.seal_id} references unknown selector revision {seal.selector_revision_id}"
            )
        unknown_events = [event_id for event_id in seal.event_ids if event_id not in seen_event_ids]
        if unknown_events:
            raise ScopeReviewError(f"seal {seal.seal_id} references unknown events: {unknown_events}")
        seals.append(seal)

    aliases: AliasLedger | None = None
    aliases_path = directory / "aliases.json"
    if aliases_path.is_file():
        aliases_data = _read_json(aliases_path)
        if not isinstance(aliases_data, Mapping):
            raise ScopeReviewError(f"alias ledger must be an object: {aliases_path}")
        aliases = AliasLedger.from_data(aliases_data)

    category_catalog: dict[str, Any] | None = None
    catalog_path = directory / "category_catalog.json"
    if catalog_path.is_file():
        catalog_data = _read_json(catalog_path)
        if not isinstance(catalog_data, Mapping):
            raise ScopeReviewError(f"category catalog must be an object: {catalog_path}")
        category_catalog = dict(catalog_data)

    original_revision_id = str(metadata.get("original_selector_revision_id") or selectors[0].revision_id)
    review_revision_id = str(metadata.get("review_selector_revision_id") or selectors[-1].revision_id)
    if original_revision_id not in seen_revision_ids or review_revision_id not in seen_revision_ids:
        raise ScopeReviewError(f"case {case_id} has invalid original/review selector references")

    expected = metadata.get("expected", {})
    if not isinstance(expected, Mapping):
        raise ScopeReviewError(f"case {case_id} expected must be an object")

    return CaseBundle(
        case_dir=directory,
        case_id=case_id,
        title=title,
        scenario=scenario,
        events=events,
        selectors=selectors,
        seals=seals,
        aliases=aliases,
        category_catalog=category_catalog,
        original_revision_id=original_revision_id,
        review_revision_id=review_revision_id,
        expected=dict(expected),
    )


def match_axis(
    event: EventRecord,
    axis: str,
    constraint: AxisConstraint,
    aliases: AliasLedger | None = None,
) -> AxisMatch:
    """Compare one event axis with one selector axis using evidenced aliases."""
    raw_event_value = event.coordinate(axis)
    if aliases is not None:
        event_coordinate = aliases.normalize(axis, raw_event_value)
    elif raw_event_value is None:
        event_coordinate = NormalizedCoordinate(None, None, COORD_UNRESOLVED, reason=f"{axis} coordinate is missing")
    else:
        event_coordinate = NormalizedCoordinate(raw_event_value, raw_event_value, COORD_EXACT)

    selector_values, selector_evidence, selector_reasons = constraint.normalized_values(aliases, axis)
    reasons: list[str] = list(selector_reasons)
    evidence_ids = set(selector_evidence)
    evidence_ids.update(event_coordinate.evidence_ids)

    if event_coordinate.status == COORD_ALIASED:
        reasons.append(
            f"event {axis} value {event_coordinate.raw!r} normalized through evidence "
            f"{', '.join(event_coordinate.evidence_ids)}"
        )
    if event_coordinate.status == COORD_UNRESOLVED:
        status = UNRESOLVED
        reasons.append(event_coordinate.reason or f"event {axis} cannot be normalized")
    elif selector_reasons:
        status = UNRESOLVED
    elif not constraint.explicit and not constraint.wildcard:
        status = MATCHED
        reasons.append(f"selector does not constrain {axis}")
    elif constraint.wildcard:
        status = MATCHED
        reasons.append(f"selector wildcard covers observed {axis} coordinate")
    elif event_coordinate.canonical in selector_values:
        status = MATCHED
        reasons.append(f"{axis} coordinate is inside selector set")
    else:
        status = NOT_MATCHED
        reasons.append(f"{axis} coordinate is outside selector set")

    return AxisMatch(
        axis=axis,
        status=status,
        event_raw=raw_event_value,
        event_canonical=event_coordinate.canonical,
        selector_raw_values=constraint.values,
        selector_canonical_values=selector_values,
        alias_evidence=tuple(sorted(evidence_ids)),
        reasons=tuple(reasons),
    )


def match_event(
    event: EventRecord,
    selector: SelectorRevision,
    aliases: AliasLedger | None = None,
) -> EventMatch:
    """Match an event against all three selector axes."""
    axis_matches = {axis: match_axis(event, axis, selector.axes[axis], aliases) for axis in AXES}
    reasons = [reason for axis_match in axis_matches.values() for reason in axis_match.reasons]
    if any(axis_match.status == UNRESOLVED for axis_match in axis_matches.values()):
        status = UNRESOLVED
    elif all(axis_match.status == MATCHED for axis_match in axis_matches.values()):
        status = MATCHED
    else:
        status = NOT_MATCHED
    return EventMatch(event_id=event.event_id, status=status, axes=axis_matches, reasons=tuple(reasons))


def match_events(
    events: Sequence[EventRecord],
    selector: SelectorRevision,
    aliases: AliasLedger | None = None,
) -> dict[str, EventMatch]:
    """Match many events and return results keyed by stable event ID."""
    return {event.event_id: match_event(event, selector, aliases) for event in events}


def selector_axis_overlap(
    original: SelectorRevision,
    review: SelectorRevision,
    aliases: AliasLedger | None = None,
) -> dict[str, dict[str, Any]]:
    """Compute normalized set overlap for each provider/channel/category axis."""
    overlap: dict[str, dict[str, Any]] = {}
    for axis in AXES:
        original_constraint = original.axes[axis]
        review_constraint = review.axes[axis]
        original_values, original_evidence, original_reasons = original_constraint.normalized_values(aliases, axis)
        review_values, review_evidence, review_reasons = review_constraint.normalized_values(aliases, axis)
        original_wildcard = original_constraint.wildcard or not original_constraint.explicit
        review_wildcard = review_constraint.wildcard or not review_constraint.explicit

        if original_reasons or review_reasons:
            relation = UNRESOLVED
            intersection: list[str] = []
        elif original_wildcard and review_wildcard:
            relation = "both_wildcard_or_unconstrained"
            intersection = ["*"]
        elif original_wildcard:
            relation = "original_wildcard_contains_review_set"
            intersection = list(review_values)
        elif review_wildcard:
            relation = "review_wildcard_contains_original_set"
            intersection = list(original_values)
        else:
            original_set = set(original_values)
            review_set = set(review_values)
            intersection = sorted(original_set & review_set)
            if original_set == review_set:
                relation = "equal"
            elif original_set <= review_set:
                relation = "original_subset_of_review"
            elif review_set <= original_set:
                relation = "review_subset_of_original"
            elif intersection:
                relation = "partial_overlap"
            else:
                relation = "disjoint"

        overlap[axis] = {
            "relation": relation,
            "original_raw_values": list(original_constraint.values),
            "review_raw_values": list(review_constraint.values),
            "original_canonical_values": list(original_values),
            "review_canonical_values": list(review_values),
            "intersection_canonical_values": intersection,
            "alias_evidence": sorted(set(original_evidence + review_evidence)),
        }
    return overlap


def _audit_seal(
    seal: SealRecord,
    bundle: CaseBundle,
    matches: Mapping[str, EventMatch],
) -> dict[str, Any]:
    event_ids = {event.event_id for event in bundle.events}
    seal_ids = set(seal.event_ids)
    missing_event_ids = sorted(seal_ids - event_ids)
    outside_selector_ids: list[str] = []
    unresolved_sealed_ids: list[str] = []
    for event_id in sorted(seal_ids & event_ids):
        status = matches[event_id].status
        if status == NOT_MATCHED:
            outside_selector_ids.append(event_id)
        elif status == UNRESOLVED:
            unresolved_sealed_ids.append(event_id)
    matched_not_sealed = sorted(
        event_id for event_id, match in matches.items() if match.status == MATCHED and event_id not in seal_ids
    )
    audit = seal.summary()
    audit.update(
        {
            "missing_event_ids": missing_event_ids,
            "sealed_outside_selector_event_ids": outside_selector_ids,
            "sealed_unresolved_event_ids": unresolved_sealed_ids,
            "selector_matched_but_not_in_seal_event_ids": matched_not_sealed,
            "audit_ok": not missing_event_ids
            and not outside_selector_ids
            and not unresolved_sealed_ids
            and seal.digest_valid() is not False,
        }
    )
    return audit


def _classify_event(
    event: EventRecord,
    original_match: EventMatch,
    review_match: EventMatch,
    in_original_seal: bool,
    in_review_seal: bool,
) -> tuple[str, list[str]]:
    rationale: list[str] = []
    original_alias_evidence = any(axis_match.alias_evidence for axis_match in original_match.axes.values())

    if original_match.status == UNRESOLVED:
        decision = DECISION_UNRESOLVED_ORIGINAL
        rationale.append("原选择器复算存在缺失坐标或未验证改名映射，不能推定该事件在原授权内")
    elif original_match.status == MATCHED:
        decision = DECISION_COVERED_ALIAS if original_alias_evidence else DECISION_COVERED
        if original_alias_evidence:
            evidence = sorted(
                {evidence for axis_match in original_match.axes.values() for evidence in axis_match.alias_evidence}
            )
            rationale.append(f"原选择器通过已验证改名映射命中，证据索引：{', '.join(evidence)}")
        if review_match.status == NOT_MATCHED:
            rationale.append("修订选择器不再命中该坐标；这是修订后的范围变化，不溯及原选择器授权")
        elif review_match.status == UNRESOLVED:
            rationale.append("原选择器已命中，但修订选择器复算存在未决维度")
        else:
            rationale.append("原选择器与修订选择器均命中该事件")
        if in_original_seal:
            rationale.append("该事件属于原选择器修订对应的已封存集合")
        else:
            rationale.append("该事件符合原选择器谓词，但不在原封存集合；后续日志或修订选择器不能替代原采集封存背书")
    elif review_match.status == MATCHED:
        decision = DECISION_EXPANDED
        rationale.append("该事件由修订选择器新增命中，但不满足原选择器，属于需要单独授权的新增范围")
        if in_review_seal:
            rationale.append("它出现在修订后的封存集合中，只能证明修订采集实际收录")
    elif review_match.status == UNRESOLVED:
        decision = DECISION_UNRESOLVED_REVIEW
        rationale.append("原选择器明确不命中，修订选择器复算存在未决维度")
    else:
        decision = DECISION_OUTSIDE_BOTH
        rationale.append("该事件不在原选择器或修订选择器的复算范围内")

    return decision, rationale


def reconcile_case(bundle: CaseBundle) -> dict[str, Any]:
    """Recompute one case and return a JSON-serializable reconciliation report."""
    original = bundle.original_selector
    review = bundle.review_selector
    original_matches = match_events(bundle.events, original, bundle.aliases)
    review_matches = match_events(bundle.events, review, bundle.aliases)
    overlap = selector_axis_overlap(original, review, bundle.aliases)

    original_seal_ids = {event_id for seal in bundle.seals_for(original.revision_id) for event_id in seal.event_ids}
    review_seal_ids = {event_id for seal in bundle.seals_for(review.revision_id) for event_id in seal.event_ids}
    seal_audits = [
        _audit_seal(
            seal,
            bundle,
            original_matches if seal.selector_revision_id == original.revision_id else review_matches,
        )
        for seal in bundle.seals
    ]

    event_reports: list[dict[str, Any]] = []
    for event in bundle.events:
        original_match = original_matches[event.event_id]
        review_match = review_matches[event.event_id]
        in_original_seal = event.event_id in original_seal_ids
        in_review_seal = event.event_id in review_seal_ids
        decision, rationale = _classify_event(
            event,
            original_match,
            review_match,
            in_original_seal,
            in_review_seal,
        )
        event_reports.append(
            {
                "event": event.to_dict(),
                "original_match": original_match.to_dict(),
                "review_match": review_match.to_dict(),
                "in_original_sealed_set": in_original_seal,
                "in_review_sealed_set": in_review_seal,
                "authorization_decision": decision,
                "rationale": rationale,
            }
        )

    event_ids = [event.event_id for event in bundle.events]
    original_scope = [event_id for event_id in event_ids if original_matches[event_id].status == MATCHED]
    review_scope = [event_id for event_id in event_ids if review_matches[event_id].status == MATCHED]
    common = [
        event_id
        for event_id in event_ids
        if original_matches[event_id].status == MATCHED and review_matches[event_id].status == MATCHED
    ]
    added = [
        event_id
        for event_id in event_ids
        if original_matches[event_id].status == NOT_MATCHED and review_matches[event_id].status == MATCHED
    ]
    removed = [
        event_id
        for event_id in event_ids
        if original_matches[event_id].status == MATCHED and review_matches[event_id].status == NOT_MATCHED
    ]
    unresolved = [
        event_id
        for event_id in event_ids
        if original_matches[event_id].status == UNRESOLVED or review_matches[event_id].status == UNRESOLVED
    ]
    original_covered_sealed = [event_id for event_id in original_scope if event_id in original_seal_ids]

    warnings: list[str] = [
        f"event {event_id} remains unresolved because a required coordinate or rename evidence is missing"
        for event_id in unresolved
    ]
    warnings.extend(
        [f"seal {audit['seal_id']} failed cross-validation" for audit in seal_audits if not audit["audit_ok"]]
    )
    if bundle.category_catalog is not None and not bundle.category_catalog.get("complete", False):
        warnings.append("category catalog is not declared complete; unknown categories must not be inferred")

    findings = [
        f"Original selector {original.revision_id} covers {len(original_scope)} independent events "
        "by provider/channel/category; "
        f"{len(original_covered_sealed)} are in its sealed set.",
    ]
    if added:
        findings.append(
            f"Review revision adds {len(added)} events outside the original selector: {', '.join(added)}. "
            "They require separate authorization and cannot be endorsed by the original collection proof."
        )
    if removed:
        findings.append(
            f"Review revision removes {len(removed)} previously covered events: {', '.join(removed)}. "
            "They remain covered by the original selector and are recoverable from the original sealed set; "
            "narrowing is not retroactive."
        )
    if not added and not removed and common:
        rename_evidence = sorted(
            {
                evidence
                for event_id in common
                for axis_match in original_matches[event_id].axes.values()
                for evidence in axis_match.alias_evidence
            }
        )
        if rename_evidence:
            findings.append(
                "Verified rename mappings normalize the revision labels to the same coordinates; "
                f"the overlapping sealed scope is unchanged (evidence: {', '.join(rename_evidence)})."
            )
        else:
            findings.append("Original and review selectors have the same recomputed event scope.")
    if unresolved:
        findings.append(
            f"{len(unresolved)} event(s) are unresolved and are excluded from both confirmed coverage sets."
        )
    if not warnings:
        findings.append(
            "All seal references, event IDs and selector predicates cross-validate without integrity warnings."
        )

    return {
        "schema": SCHEMA_CASE,
        "case_id": bundle.case_id,
        "title": bundle.title,
        "scenario": bundle.scenario,
        "original_selector": original.summary(),
        "review_selector": review.summary(),
        "alias_ledger": (
            {
                "ledger_id": bundle.aliases.ledger_id,
                "evidence": bundle.aliases.evidence,
                "entries": [asdict(entry) for entry in bundle.aliases.entries],
            }
            if bundle.aliases is not None
            else None
        ),
        "category_catalog": bundle.category_catalog,
        "axis_overlap": overlap,
        "events": event_reports,
        "seal_audits": seal_audits,
        "summary": {
            "event_count": len(event_ids),
            "original_scope_event_ids": original_scope,
            "review_scope_event_ids": review_scope,
            "common_event_ids": common,
            "added_by_review_event_ids": added,
            "removed_by_review_event_ids": removed,
            "unresolved_event_ids": unresolved,
            "original_sealed_event_ids": sorted(original_seal_ids),
            "review_sealed_event_ids": sorted(review_seal_ids),
            "original_covered_sealed_event_ids": original_covered_sealed,
            "new_events_outside_original_authorization": added,
            "seal_audit_ok": all(audit["audit_ok"] for audit in seal_audits),
        },
        "findings": findings,
        "conclusion": " ".join(findings),
        "warnings": warnings,
        "expected": bundle.expected,
    }


def reconcile_materials(materials_dir: str | Path) -> dict[str, Any]:
    """Load every case directory under a materials root and reconcile it."""
    root = Path(materials_dir)
    if not root.is_dir():
        raise ScopeReviewError(f"materials directory does not exist: {root}")
    case_directories = sorted(path for path in root.iterdir() if path.is_dir() and (path / "case.json").is_file())
    reports = [reconcile_case(load_case(case_dir)) for case_dir in case_directories]
    if not reports:
        raise ScopeReviewError(f"no case directories with case.json found under {root}")
    return {
        "schema": SCHEMA_BATCH,
        "materials_root": root.name,
        "case_count": len(reports),
        "cases": reports,
    }


def resolve_case_directory(materials_dir: str | Path, case_selector: str) -> Path:
    """Resolve a path, directory name or case_id to one case directory."""
    root = Path(materials_dir)
    candidate = Path(case_selector)
    if candidate.is_dir():
        return candidate

    direct = root / case_selector
    if direct.is_dir():
        return direct

    matches: list[Path] = []
    for case_dir in sorted(path for path in root.iterdir() if path.is_dir() and (path / "case.json").is_file()):
        metadata = _read_json(case_dir / "case.json")
        if isinstance(metadata, Mapping) and metadata.get("case_id") == case_selector:
            matches.append(case_dir)
    if len(matches) == 1:
        return matches[0]
    if not matches:
        raise ScopeReviewError(f"no case matching {case_selector!r} under {root}")
    raise ScopeReviewError(f"case selector {case_selector!r} is ambiguous: {[path.name for path in matches]}")


def render_case_text(report: Mapping[str, Any]) -> str:
    """Render a concise Chinese audit transcript for a case report."""
    lines = [
        f"案例 {report['case_id']}：{report['title']}",
        f"场景：{report['scenario']}",
        f"原选择器 {report['original_selector']['revision_id']} ({report['original_selector']['fingerprint'][:12]})",
        f"修订选择器 {report['review_selector']['revision_id']} ({report['review_selector']['fingerprint'][:12]})",
        "轴重叠：",
    ]
    for axis, overlap in report["axis_overlap"].items():
        lines.append(
            f"  - {axis}: {overlap['relation']}; 交集={','.join(overlap['intersection_canonical_values']) or '∅'}"
        )
    summary = report["summary"]
    lines.extend(
        [
            "集合复算：",
            f"  - 原选择器覆盖: {', '.join(summary['original_scope_event_ids']) or '∅'}",
            f"  - 修订选择器覆盖: {', '.join(summary['review_scope_event_ids']) or '∅'}",
            f"  - 共同覆盖: {', '.join(summary['common_event_ids']) or '∅'}",
            f"  - 修订新增: {', '.join(summary['added_by_review_event_ids']) or '∅'}",
            f"  - 修订移除: {', '.join(summary['removed_by_review_event_ids']) or '∅'}",
            f"  - 未决: {', '.join(summary['unresolved_event_ids']) or '∅'}",
            f"  - 原封存且原授权覆盖: {', '.join(summary['original_covered_sealed_event_ids']) or '∅'}",
            "事件判定：",
        ]
    )
    for event_report in report["events"]:
        event = event_report["event"]
        lines.append(
            f"  - {event['event_id']} [{event_report['authorization_decision']}] "
            f"provider={event['provider']!r} channel={event['channel']!r} category={event['category']!r} "
            f"原匹配={event_report['original_match']['status']} 修订匹配={event_report['review_match']['status']} "
            f"原封存={'是' if event_report['in_original_sealed_set'] else '否'} "
            f"修订封存={'是' if event_report['in_review_sealed_set'] else '否'}"
        )
    lines.append("封存审计：")
    for audit in report["seal_audits"]:
        digest_state = audit["digest_valid"] if audit["digest_valid"] is not None else "未提供"
        lines.append(
            f"  - {audit['seal_id']} -> {audit['selector_revision_id']} "
            f"事件数={audit['event_count']} 摘要校验={digest_state} 审计通过={audit['audit_ok']}"
        )
    lines.append("结论：")
    lines.extend(f"  - {finding}" for finding in report["findings"])
    if report["warnings"]:
        lines.append("警告：")
        lines.extend(f"  ! {warning}" for warning in report["warnings"])
    return "\n".join(lines)


def event_from_evtx_record(record: Mapping[str, Any], *, source: str, channel: str | None = None) -> EventRecord:
    """Convert one dissect.eventlog Evtx KeyValueCollection to EventRecord."""
    event_record_id = (
        _optional_string(record.get("EventRecordID")) or _optional_string(record.get("EventID")) or "unknown"
    )
    return EventRecord(
        event_id=f"{source}:evtx:{event_record_id}",
        provider=_optional_string(record.get("Provider_Name")),
        channel=channel or _optional_string(record.get("Channel")),
        category=_optional_string(record.get("Task")),
        event_code=record.get("EventID"),
        source=source,
        occurred_at=_optional_string(record.get("TimeCreated_SystemTime")),
        attributes={
            "parser": "dissect.eventlog.Evtx",
            "task": record.get("Task"),
            "level": record.get("Level"),
            "event_record_id": record.get("EventRecordID"),
        },
    )


def event_from_evt_record(record: Any, *, source: str, channel: str) -> EventRecord:
    """Convert one dissect.eventlog EVT Record to EventRecord."""
    return EventRecord(
        event_id=f"{source}:evt:{record.RecordNumber}",
        provider=_optional_string(record.SourceName),
        channel=channel,
        category=_optional_string(record.EventCategory),
        event_code=record.EventCode,
        source=source,
        occurred_at=record.TimeGenerated.isoformat()
        if hasattr(record.TimeGenerated, "isoformat")
        else _optional_string(record.TimeGenerated),
        attributes={
            "parser": "dissect.eventlog.Evt",
            "event_category": record.EventCategory,
            "event_type": record.EventType,
            "record_number": record.RecordNumber,
        },
    )


def events_from_evtx_path(
    path: str | Path, *, source: str | None = None, channel: str | None = None
) -> list[EventRecord]:
    """Parse an EVTX file with the existing parser and normalize its records."""
    from dissect.eventlog.evtx import Evtx

    log_path = Path(path)
    with log_path.open("rb") as file_handle:
        return [
            event_from_evtx_record(record, source=source or log_path.name, channel=channel)
            for record in Evtx(file_handle)
        ]


def events_from_evt_path(path: str | Path, *, channel: str, source: str | None = None) -> list[EventRecord]:
    """Parse an EVT file with the existing parser and normalize its records."""
    from dissect.eventlog.evt.evt import Evt

    log_path = Path(path)
    with log_path.open("rb") as file_handle:
        return [
            event_from_evt_record(record, source=source or log_path.name, channel=channel)
            for record in Evt(file_handle)
        ]


def build_parser_fixture_report() -> dict[str, Any]:
    """Demonstrate recomputation directly from repository parser fixtures."""
    repository_root = Path(__file__).resolve().parents[2]
    evtx_path = repository_root / "tests" / "_data" / "TestLogX.evtx"
    evt_path = repository_root / "tests" / "_data" / "TestLog.evt"
    evtx_events = events_from_evtx_path(evtx_path, source="TestLogX.evtx")
    evt_events = events_from_evt_path(evt_path, channel="TestLog", source="TestLog.evt")
    evtx_selector = SelectorRevision(
        selector_id="parser-fixture-selector",
        revision_id="parser-fixture-evtx-v1",
        revision=1,
        change_kind="initial",
        axes={
            "provider": AxisConstraint(values=("TestAppX",)),
            "channel": AxisConstraint(values=("TestLogX",)),
            "category": AxisConstraint(values=("1",)),
        },
    )
    evtx_matches = match_events(evtx_events, evtx_selector)
    evt_selector = SelectorRevision(
        selector_id="parser-fixture-evt-selector",
        revision_id="parser-fixture-evt-v1",
        revision=1,
        change_kind="initial",
        axes={
            "provider": AxisConstraint(values=("TestApp",)),
            "channel": AxisConstraint(values=("TestLog",)),
            "category": AxisConstraint(values=("1",)),
        },
    )
    evt_matches = match_events(evt_events, evt_selector)
    return {
        "evtx": {
            "path": str(evtx_path.relative_to(repository_root)),
            "total_events": len(evtx_events),
            "category_1_matched": [event_id for event_id, match in evtx_matches.items() if match.status == MATCHED],
        },
        "evt": {
            "path": str(evt_path.relative_to(repository_root)),
            "total_events": len(evt_events),
            "category_1_matched": [event_id for event_id, match in evt_matches.items() if match.status == MATCHED],
        },
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Recompute historical event-collection authorization scopes.")
    parser.add_argument(
        "materials_dir",
        nargs="?",
        type=Path,
        default=Path(__file__).resolve().parents[2] / "examples" / "collection_scope" / "materials",
        help="Directory containing case subdirectories (default: bundled process materials).",
    )
    parser.add_argument("--case", action="append", default=[], help="Case ID or directory name to include; repeatable.")
    parser.add_argument("--output", type=Path, help="Write JSON report to this path.")
    parser.add_argument("--json", action="store_true", help="Print the JSON report to stdout.")
    parser.add_argument(
        "--parser-fixture", action="store_true", help="Include the repository EVT/EVTX parser fixture check."
    )
    args = parser.parse_args(argv)

    if args.case:
        reports = []
        for case_selector in args.case:
            case_dir = resolve_case_directory(args.materials_dir, case_selector)
            reports.append(reconcile_case(load_case(case_dir)))
        payload: dict[str, Any] = {"schema": SCHEMA_BATCH, "case_count": len(reports), "cases": reports}
    else:
        payload = reconcile_materials(args.materials_dir)

    if args.parser_fixture:
        payload["parser_fixture_check"] = build_parser_fixture_report()

    rendered = "\n\n".join(render_case_text(case) for case in payload["cases"])
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"JSON report written to {args.output}")
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(rendered)
        if args.parser_fixture:
            print("\nParser fixture check:")
            print(json.dumps(payload["parser_fixture_check"], ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
