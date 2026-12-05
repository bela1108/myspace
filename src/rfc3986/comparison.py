"""Three-valued comparison helpers for offline URI review."""

from __future__ import annotations

import dataclasses
import enum
import typing as t

from ._mixin import URIMixin
from .uri import URIReference

__all__ = (
    "ComponentComparison",
    "Comparison",
    "ComparisonEvidence",
    "ComparisonReason",
    "ComparisonRecord",
    "ComparisonResult",
    "EquivalenceAssertion",
    "compare",
)


class ComparisonResult(enum.Enum):
    """The result of an offline comparison."""

    EQUIVALENT = "equivalent"
    DIFFERENT = "different"
    UNKNOWN = "unknown"


class ComparisonReason(enum.Enum):
    """The evidence supporting a comparison result."""

    OBSERVED_COMPONENT = "observed_component"
    NORMALIZED_DISPLAY = "normalized_display"
    SOURCE_ASSERTION = "source_assertion"
    RESOLVED_REFERENCE = "resolved_reference"
    UNKNOWN_PORT = "unknown_port"
    MASKED_COMPONENT = "masked_component"
    SOURCE_MISMATCH = "source_mismatch"


class ComparisonEvidence(str, enum.Enum):
    """Machine-readable references supporting a comparison."""

    NORMALIZATION = "rfc3986#section-6"
    REFERENCE_RESOLUTION = "rfc3986#section-5"
    SOURCE_ASSERTION = "source-assertion"


@dataclasses.dataclass(frozen=True)
class ComponentComparison:
    """The comparison result for one URI component."""

    component: str
    result: ComparisonResult
    reasons: tuple[ComparisonReason, ...]
    observed: tuple[t.Any, t.Any]
    display: tuple[t.Any, t.Any]


@dataclasses.dataclass(frozen=True)
class ComparisonRecord:
    """A URI value together with its review metadata."""

    reference: URIMixin
    source: str
    case_id: str | None = None
    version: str | None = None
    masked_components: frozenset[str] = frozenset()
    unknown_ports: tuple[str, ...] = ()

    @classmethod
    def from_string(
        cls,
        value: str | bytes,
        source: str,
        case_id: str | None = None,
        version: str | None = None,
        masked_components: t.Iterable[str] = (),
        unknown_ports: t.Iterable[str] = (),
        encoding: str = "utf-8",
    ) -> "ComparisonRecord":
        """Create a record from a textual URI."""
        return cls.from_value(
            value,
            source,
            case_id=case_id,
            version=version,
            masked_components=masked_components,
            unknown_ports=unknown_ports,
            encoding=encoding,
        )

    @classmethod
    def from_value(
        cls,
        value: str | bytes | URIMixin,
        source: str,
        case_id: str | None = None,
        version: str | None = None,
        masked_components: t.Iterable[str] = (),
        unknown_ports: t.Iterable[str] = (),
        encoding: str = "utf-8",
    ) -> "ComparisonRecord":
        """Create a record from a URI reference or textual URI."""
        if isinstance(value, URIMixin):
            reference = value
        else:
            reference = URIReference.from_string(value, encoding)
        return cls(
            reference=reference,
            source=source,
            case_id=case_id,
            version=version,
            masked_components=frozenset(masked_components),
            unknown_ports=tuple(unknown_ports),
        )


@dataclasses.dataclass(frozen=True)
class EquivalenceAssertion:
    """A finite, source-provided assertion that two records are equivalent."""

    left_source: str
    right_source: str
    case_id: str
    versions: tuple[str | None, str | None] | None = None

    def matches(self, left: ComparisonRecord, right: ComparisonRecord) -> bool:
        """Return whether this assertion applies to the given records."""
        if left.case_id != self.case_id or right.case_id != self.case_id:
            return False
        if {left.source, right.source} != {
            self.left_source,
            self.right_source,
        }:
            return False
        if self.versions is None:
            return True
        return (left.version, right.version) in (
            self.versions,
            tuple(reversed(self.versions)),
        )


@dataclasses.dataclass(frozen=True)
class Comparison:
    """The complete result of comparing two records."""

    result: ComparisonResult
    reasons: tuple[ComparisonReason, ...]
    components: tuple[ComponentComparison, ...]
    evidence: tuple[str, ...]
    left: ComparisonRecord
    right: ComparisonRecord


def _coerce_record(
    value: str | bytes | URIMixin | ComparisonRecord,
) -> ComparisonRecord:
    if isinstance(value, ComparisonRecord):
        return value
    return ComparisonRecord.from_value(value, source="observed")


def _components(reference: URIMixin) -> dict[str, t.Any]:
    return {
        "scheme": reference.scheme,
        "authority": reference.authority,
        "userinfo": reference.userinfo,
        "host": reference.host,
        "port": reference.port,
        "path": reference.path,
        "query": reference.query,
        "fragment": reference.fragment,
    }


def _component_comparison(
    component: str,
    left: ComparisonRecord,
    right: ComparisonRecord,
    left_display: URIMixin,
    right_display: URIMixin,
) -> ComponentComparison:
    observed = _components(left.reference)
    other_observed = _components(right.reference)
    display = _components(left_display)
    other_display = _components(right_display)
    left_value = observed[component]
    right_value = other_observed[component]
    left_display_value = display[component]
    right_display_value = other_display[component]
    reasons: list[ComparisonReason] = []
    masked_components = left.masked_components | right.masked_components
    authority_components = {"authority", "userinfo", "host", "port"}

    if component == "port":
        if left.unknown_ports:
            left_value = tuple(left.unknown_ports)
        if right.unknown_ports:
            right_value = tuple(right.unknown_ports)

    if component in masked_components or (
        "authority" in masked_components
        and component in authority_components
    ) or (
        component == "authority"
        and masked_components.intersection(authority_components)
    ):
        reasons.append(ComparisonReason.MASKED_COMPONENT)
        result = ComparisonResult.UNKNOWN
    elif component == "port" and bool(
        left.unknown_ports or right.unknown_ports
    ):
        reasons.append(ComparisonReason.UNKNOWN_PORT)
        result = ComparisonResult.UNKNOWN
    elif left_value == right_value:
        reasons.append(ComparisonReason.OBSERVED_COMPONENT)
        result = ComparisonResult.EQUIVALENT
    elif left_display_value == right_display_value:
        reasons.append(ComparisonReason.NORMALIZED_DISPLAY)
        result = ComparisonResult.EQUIVALENT
    else:
        result = ComparisonResult.DIFFERENT

    return ComponentComparison(
        component=component,
        result=result,
        reasons=tuple(reasons),
        observed=(left_value, right_value),
        display=(left_display_value, right_display_value),
    )


def _resolve_if_needed(
    left: ComparisonRecord,
    right: ComparisonRecord,
    base_uri: str | URIMixin | None,
) -> tuple[URIMixin, URIMixin, tuple[ComparisonReason, ...], tuple[str, ...]]:
    left_reference = left.reference
    right_reference = right.reference
    reasons: list[ComparisonReason] = []
    evidence: list[str] = []

    if base_uri is not None and (
        left_reference.scheme is None or right_reference.scheme is None
    ):
        if left_reference.scheme is None:
            left_reference = left_reference.resolve_with(base_uri)
        if right_reference.scheme is None:
            right_reference = right_reference.resolve_with(base_uri)
        reasons.append(ComparisonReason.RESOLVED_REFERENCE)
        evidence.append(ComparisonEvidence.REFERENCE_RESOLUTION.value)

    return left_reference, right_reference, tuple(reasons), tuple(evidence)


def compare(
    left: str | bytes | URIMixin | ComparisonRecord,
    right: str | bytes | URIMixin | ComparisonRecord,
    *,
    base_uri: str | URIMixin | None = None,
    assertions: t.Iterable[EquivalenceAssertion] = (),
) -> Comparison:
    """Compare two URI records without merging distinct display values."""
    left_record = _coerce_record(left)
    right_record = _coerce_record(right)
    left_resolved, right_resolved, resolve_reasons, evidence = (
        _resolve_if_needed(left_record, right_record, base_uri)
    )
    left_display = left_resolved.normalize()
    right_display = right_resolved.normalize()

    components = tuple(
        _component_comparison(
            component,
            left_record,
            right_record,
            left_display,
            right_display,
        )
        for component in (
            "scheme",
            "authority",
            "userinfo",
            "host",
            "port",
            "path",
            "query",
            "fragment",
        )
    )
    reasons = list(resolve_reasons)
    if any(
        item.result is ComparisonResult.DIFFERENT for item in components
    ):
        result = ComparisonResult.DIFFERENT
    elif any(
        item.result is ComparisonResult.UNKNOWN for item in components
    ):
        result = ComparisonResult.UNKNOWN
        reasons.extend(
            reason
            for item in components
            for reason in item.reasons
            if reason
            in (
                ComparisonReason.UNKNOWN_PORT,
                ComparisonReason.MASKED_COMPONENT,
            )
        )
    else:
        result = ComparisonResult.EQUIVALENT

    reasons.extend(
        reason
        for item in components
        for reason in item.reasons
        if reason
        in (
            ComparisonReason.OBSERVED_COMPONENT,
            ComparisonReason.NORMALIZED_DISPLAY,
        )
    )

    display_equivalent = tuple(left_display) == tuple(right_display)
    component_used_display = any(
        ComparisonReason.NORMALIZED_DISPLAY in item.reasons
        for item in components
    )
    has_incomplete_component = any(
        item.result is ComparisonResult.UNKNOWN for item in components
    )
    if display_equivalent and (
        component_used_display or has_incomplete_component
    ):
        reasons.append(ComparisonReason.NORMALIZED_DISPLAY)
        evidence = (*evidence, ComparisonEvidence.NORMALIZATION.value)
    elif display_equivalent:
        evidence = (*evidence, ComparisonEvidence.NORMALIZATION.value)

    matching_assertion = next(
        (
            assertion
            for assertion in assertions
            if assertion.matches(left_record, right_record)
        ),
        None,
    )
    if (
        matching_assertion is not None
        and result is not ComparisonResult.DIFFERENT
    ):
        result = ComparisonResult.EQUIVALENT
        reasons.append(ComparisonReason.SOURCE_ASSERTION)
        evidence = (
            *evidence,
            ComparisonEvidence.SOURCE_ASSERTION.value,
        )

    if left_record.source != right_record.source and display_equivalent:
        reasons.append(ComparisonReason.SOURCE_MISMATCH)

    return Comparison(
        result=result,
        reasons=tuple(dict.fromkeys(reasons)),
        components=components,
        evidence=evidence,
        left=left_record,
        right=right_record,
    )
