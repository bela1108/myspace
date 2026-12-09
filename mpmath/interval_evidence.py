"""Dependency-aware interval evidence for offline risk replay.

The ordinary interval context in mpmath.ctx_iv applies set-based interval
arithmetic.  That is safe but intentionally loses the identity of the
observation which produced an interval.  Two occurrences of the same error
source therefore cannot be cancelled, while two distinct sources with the
same numerical range must remain independent.

This module represents a risk potential as an affine expression over named
observation sources.  Coefficients for the same source are combined before
the bounds are evaluated.  The final bounds use outward floating-point
rounding and an explicit strict comparison against a conservatively rounded
limit.  A result is automatically signed only when the certified upper bound
is strictly below the limit; every other case remains pending review.

The batch entry points stream records in fixed-size adjacent blocks.  Block
packing is only an execution strategy: it never changes a record's source
graph or certificate.
"""

from __future__ import annotations

import hashlib
import math
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from enum import Enum
from typing import Any


__all__ = [
    "CERTIFICATE_VERSION",
    "DEFAULT_BLOCK_SIZE",
    "MAX_VARIABLES_PER_RECORD",
    "BatchReport",
    "CorrelatedInterval",
    "CorrelationLedger",
    "EvidenceSource",
    "RiskRecord",
    "Status",
    "VerificationDecision",
    "verify_risk_batch",
    "verify_risk_blocks",
    "verify_risk_interval",
]


MAX_VARIABLES_PER_RECORD = 48
DEFAULT_BLOCK_SIZE = 64
CERTIFICATE_VERSION = "float-affine-outward-v1"

NumberLike = int | float | str | Decimal | Any
SourceSpec = Any
TermSpec = Any


class Status(str, Enum):
    """Audit status for one risk interval."""

    SIGNED = "signed"
    REVIEW = "review"
    REJECTED = "rejected"


def _to_float(value: NumberLike, *, outward: int = 0) -> float:
    """Convert a numeric value and optionally move one ulp outward."""
    if isinstance(value, bool):
        result = float(value)
    elif isinstance(value, int):
        try:
            result = float(value)
        except OverflowError as exc:
            raise OverflowError("numeric value is outside the float certificate range") from exc
    elif isinstance(value, float):
        result = value
    elif isinstance(value, Decimal):
        try:
            result = float(value)
        except OverflowError as exc:
            raise OverflowError("numeric value is outside the float certificate range") from exc
    elif isinstance(value, str):
        try:
            result = float(Decimal(value.strip()))
        except (InvalidOperation, ValueError) as exc:
            raise ValueError(f"invalid numeric value: {value!r}") from exc
    elif hasattr(value, "_mpf_"):
        result = float(value)
    else:
        try:
            result = float(value)
        except (TypeError, ValueError, OverflowError) as exc:
            raise TypeError(f"unsupported numeric value: {value!r}") from exc

    if not math.isfinite(result):
        raise OverflowError("certificate bounds must be finite")
    if outward < 0:
        return math.nextafter(result, -math.inf)
    if outward > 0:
        return math.nextafter(result, math.inf)
    return result


@dataclass(frozen=True, slots=True)
class EvidenceSource:
    """A named observation source with its guaranteed value interval."""

    source_id: str
    lower: float
    upper: float

    @classmethod
    def create(cls, source_id: str, lower: NumberLike, upper: NumberLike) -> EvidenceSource:
        low = _to_float(lower, outward=-1)
        high = _to_float(upper, outward=1)
        if low > high:
            raise ValueError(f"source {source_id!r} has reversed bounds")
        return cls(str(source_id), low, high)


def _source_from_spec(source_id: str, spec: SourceSpec) -> EvidenceSource:
    if isinstance(spec, EvidenceSource):
        return spec if spec.source_id == source_id else EvidenceSource(spec.source_id, spec.lower, spec.upper)
    if isinstance(spec, Mapping):
        lower = spec.get("lower", spec.get("lo", spec.get("a")))
        upper = spec.get("upper", spec.get("hi", spec.get("b")))
        if lower is None or upper is None:
            raise ValueError(f"source {source_id!r} mapping needs lower and upper")
        return EvidenceSource.create(source_id, lower, upper)
    try:
        lower, upper = spec
    except (TypeError, ValueError) as exc:
        raise ValueError(f"source {source_id!r} must be a bounds pair or mapping") from exc
    return EvidenceSource.create(source_id, lower, upper)


def _affine_bounds(
    constant: float,
    coefficients: Mapping[str, float],
    sources: Mapping[str, EvidenceSource],
) -> tuple[float, float, tuple[str, ...]]:
    """Evaluate outward bounds for constant plus weighted source values."""
    if not coefficients:
        return constant, constant, ()

    lower_terms = [constant]
    upper_terms = [constant]
    used: list[str] = []

    for source_id, coefficient in coefficients.items():
        source = sources[source_id]
        coefficient_value = float(coefficient)
        if coefficient_value == 0.0:
            continue

        if coefficient_value >= 0.0:
            lower_product = coefficient_value * source.lower
            upper_product = coefficient_value * source.upper
        else:
            lower_product = coefficient_value * source.upper
            upper_product = coefficient_value * source.lower

        if not (math.isfinite(lower_product) and math.isfinite(upper_product)):
            return -math.inf, math.inf, tuple(coefficients)

        lower_terms.append(math.nextafter(lower_product, -math.inf))
        upper_terms.append(math.nextafter(upper_product, math.inf))
        used.append(source_id)

    lower = math.nextafter(math.fsum(lower_terms), -math.inf)
    upper = math.nextafter(math.fsum(upper_terms), math.inf)
    if not (math.isfinite(lower) and math.isfinite(upper)):
        return -math.inf, math.inf, tuple(used)
    return lower, upper, tuple(used)


@dataclass(frozen=True, slots=True)
class VerificationDecision:
    """The auditable result for one replay interval."""

    item_id: str
    status: Status
    lower: float
    upper: float
    limit: float
    proof_limit_lower: float
    proof_limit_upper: float
    source_ids: tuple[str, ...]
    variable_count: int
    term_count: int
    reasons: tuple[str, ...] = ()

    @property
    def auto_signed(self) -> bool:
        return self.status is Status.SIGNED

    @property
    def pending_review(self) -> bool:
        return self.status is Status.REVIEW

    def as_dict(self) -> dict[str, Any]:
        return {
            "item_id": self.item_id,
            "status": self.status.value,
            "lower": self.lower,
            "upper": self.upper,
            "limit": self.limit,
            "proof_limit_lower": self.proof_limit_lower,
            "proof_limit_upper": self.proof_limit_upper,
            "source_ids": list(self.source_ids),
            "variable_count": self.variable_count,
            "term_count": self.term_count,
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True, slots=True)
class RiskRecord:
    """One offline risk interval and its associated affine variables."""

    item_id: str
    limit: NumberLike
    terms: Sequence[TermSpec] = field(default_factory=tuple)
    sources: Mapping[str, SourceSpec] = field(default_factory=dict)
    constant: NumberLike = 0.0


@dataclass(slots=True)
class BatchReport:
    """Ordered decisions for a batch of replay records."""

    decisions: list[VerificationDecision]
    block_size: int
    certificate: str = CERTIFICATE_VERSION

    @property
    def counts(self) -> dict[str, int]:
        result = {status.value: 0 for status in Status}
        for decision in self.decisions:
            result[decision.status.value] += 1
        return result

    @property
    def signed(self) -> list[VerificationDecision]:
        return [decision for decision in self.decisions if decision.auto_signed]

    @property
    def pending_review(self) -> list[VerificationDecision]:
        return [decision for decision in self.decisions if decision.pending_review]

    def by_id(self, item_id: str) -> VerificationDecision:
        for decision in self.decisions:
            if decision.item_id == item_id:
                return decision
        raise KeyError(item_id)

    def fingerprint(self) -> str:
        digest = hashlib.sha256()
        for decision in self.decisions:
            row = (
                f"{decision.item_id}\\0{decision.status.value}\\0"
                f"{decision.lower!r}\\0{decision.upper!r}\\0"
                f"{decision.proof_limit_lower!r}\\0{decision.proof_limit_upper!r}\\n"
            )
            digest.update(row.encode("utf-8"))
        return digest.hexdigest()


class CorrelationLedger:
    """Registry of named observation sources and affine interval forms."""

    def __init__(self, sources: Mapping[str, SourceSpec] | Iterable[EvidenceSource] | None = None):
        self.sources: dict[str, EvidenceSource] = {}
        if sources is not None:
            self.add_sources(sources)

    def add_source(self, source_id: str, lower: NumberLike | None = None,
                   upper: NumberLike | None = None, *,
                   source: EvidenceSource | SourceSpec | None = None) -> EvidenceSource:
        if isinstance(source, EvidenceSource):
            evidence = source
        elif source is not None:
            evidence = _source_from_spec(str(source_id), source)
        else:
            if lower is None or upper is None:
                raise ValueError("a source requires lower and upper bounds")
            evidence = EvidenceSource.create(str(source_id), lower, upper)
        self.sources[evidence.source_id] = evidence
        return evidence

    def add_sources(self, sources: Mapping[str, SourceSpec] | Iterable[EvidenceSource]) -> None:
        if isinstance(sources, Mapping):
            for source_id, spec in sources.items():
                self.add_source(str(source_id), source=spec)
        else:
            for source in sources:
                if not isinstance(source, EvidenceSource):
                    raise TypeError("source iterables must contain EvidenceSource objects")
                self.sources[source.source_id] = source

    def interval(self, constant: NumberLike = 0.0,
                 coefficients: Mapping[str, NumberLike] | None = None) -> CorrelatedInterval:
        return CorrelatedInterval(self, constant, coefficients)

    def source_interval(self, source_id: str) -> CorrelatedInterval:
        if source_id not in self.sources:
            raise KeyError(f"unknown observation source: {source_id!r}")
        return CorrelatedInterval(self, 0.0, {source_id: 1.0})

    def certify(self, interval: CorrelatedInterval, limit: NumberLike,
                item_id: str = "interval") -> VerificationDecision:
        return _verify_form(
            item_id=item_id,
            limit=limit,
            constant=interval.constant,
            coefficients=interval.coefficients,
            sources=interval.ledger.sources,
            raw_term_count=len(interval.coefficients),
            variable_count=len(interval.coefficients),
        )


class CorrelatedInterval:
    """An affine interval whose coefficients retain source identity."""

    __slots__ = ("ledger", "constant", "coefficients")

    def __init__(self, ledger: CorrelationLedger, constant: NumberLike = 0.0,
                 coefficients: Mapping[str, NumberLike] | None = None):
        self.ledger = ledger
        self.constant = _to_float(constant)
        self.coefficients: dict[str, float] = {}
        for source_id, coefficient in (coefficients or {}).items():
            value = _to_float(coefficient)
            if value != 0.0:
                self.coefficients[str(source_id)] = value

    @classmethod
    def source(cls, ledger: CorrelationLedger, source_id: str) -> CorrelatedInterval:
        return ledger.source_interval(source_id)

    def certified(self, limit: NumberLike, item_id: str = "interval") -> VerificationDecision:
        return self.ledger.certify(self, limit, item_id)

    def _merged(self, other: CorrelatedInterval, sign: int) -> CorrelatedInterval:
        if other.ledger is not self.ledger:
            raise ValueError("cannot combine intervals from different correlation ledgers")
        coefficients = dict(self.coefficients)
        for source_id, coefficient in other.coefficients.items():
            combined = coefficients.get(source_id, 0.0) + sign * coefficient
            if combined == 0.0:
                coefficients.pop(source_id, None)
            else:
                coefficients[source_id] = combined
        constant = self.constant + sign * other.constant
        return CorrelatedInterval(self.ledger, constant, coefficients)

    def _with_constant(self, value: NumberLike, sign: int) -> CorrelatedInterval:
        return CorrelatedInterval(self.ledger, self.constant + sign * _to_float(value), self.coefficients)

    def __add__(self, other: CorrelatedInterval | NumberLike) -> CorrelatedInterval:
        if isinstance(other, CorrelatedInterval):
            return self._merged(other, 1)
        return self._with_constant(other, 1)

    def __radd__(self, other: NumberLike) -> CorrelatedInterval:
        return self + other

    def __sub__(self, other: CorrelatedInterval | NumberLike) -> CorrelatedInterval:
        if isinstance(other, CorrelatedInterval):
            return self._merged(other, -1)
        return self._with_constant(other, -1)

    def __rsub__(self, other: NumberLike) -> CorrelatedInterval:
        return CorrelatedInterval(
            self.ledger,
            _to_float(other) - self.constant,
            {source_id: -coefficient for source_id, coefficient in self.coefficients.items()},
        )

    def __neg__(self) -> CorrelatedInterval:
        return CorrelatedInterval(
            self.ledger,
            -self.constant,
            {source_id: -coefficient for source_id, coefficient in self.coefficients.items()},
        )

    def __mul__(self, scalar: NumberLike) -> CorrelatedInterval:
        if isinstance(scalar, CorrelatedInterval):
            raise TypeError("non-affine multiplication of correlated intervals is not tracked")
        factor = _to_float(scalar)
        return CorrelatedInterval(
            self.ledger,
            self.constant * factor,
            {source_id: coefficient * factor for source_id, coefficient in self.coefficients.items()},
        )

    __rmul__ = __mul__

    def __repr__(self) -> str:
        terms = [repr(self.constant)]
        terms.extend(f"{coefficient!r}*{source_id}" for source_id, coefficient in self.coefficients.items())
        return "CorrelatedInterval(" + " + ".join(terms) + ")"


def _mapping_first(mapping: Mapping[str, Any], keys: Sequence[str], default: Any = None) -> Any:
    for key in keys:
        if key in mapping and mapping[key] is not None:
            return mapping[key]
    return default


def _normalize_terms(terms: TermSpec | Sequence[TermSpec] | Mapping[str, NumberLike]
                     ) -> tuple[list[tuple[str, float]], set[str]]:
    if isinstance(terms, Mapping):
        raw_terms: Iterable[Any] = terms.items()
    elif isinstance(terms, (str, bytes)):
        raw_terms = ((terms, 1.0),)
    else:
        raw_terms = terms

    normalized: list[tuple[str, float]] = []
    seen: set[str] = set()
    for term in raw_terms:
        if isinstance(term, Mapping):
            source_id = _mapping_first(term, ("source_id", "source", "id", "variable"))
            coefficient = _mapping_first(
                term, ("coefficient", "coef", "weight", "factor", "value"), 1.0
            )
        elif isinstance(term, (tuple, list)) and len(term) == 2:
            source_id, coefficient = term
        elif isinstance(term, str):
            source_id, coefficient = term, 1.0
        else:
            raise TypeError(f"unsupported term specification: {term!r}")

        if source_id is None:
            raise ValueError("a term must identify its observation source")
        source_key = str(source_id)
        seen.add(source_key)
        normalized.append((source_key, _to_float(coefficient)))
    return normalized, seen


def _record_parts(record: RiskRecord | Mapping[str, Any]
                  ) -> tuple[str, NumberLike, NumberLike, Any, Mapping[str, SourceSpec]]:
    if isinstance(record, RiskRecord):
        return record.item_id, record.limit, record.constant, record.terms, record.sources
    if isinstance(record, Mapping):
        item_id = _mapping_first(record, ("item_id", "risk_id", "id", "interval_id", "name"), "record")
        limit = _mapping_first(record, ("limit", "quota", "threshold", "max", "额度", "限额"))
        if limit is None:
            raise ValueError(f"record {item_id!r} requires a limit")
        constant = _mapping_first(record, ("constant", "base", "offset", "基准"), 0.0)
        terms = _mapping_first(
            record, ("terms", "variables", "coefficients", "dependencies", "关联变量"), ()
        )
        sources = _mapping_first(
            record, ("sources", "source_bounds", "observations", "source_intervals", "观测来源"), {}
        )
        if not isinstance(sources, Mapping):
            raise TypeError(f"record {item_id!r} sources must be a mapping")
        return str(item_id), limit, constant, terms, sources
    raise TypeError(f"unsupported risk record: {type(record).__name__}")


def _verify_form(
    *,
    item_id: str,
    limit: NumberLike,
    constant: NumberLike,
    coefficients: Mapping[str, float],
    sources: Mapping[str, EvidenceSource],
    raw_term_count: int,
    variable_count: int,
    error: str | None = None,
) -> VerificationDecision:
    proof_limit_low = _to_float(limit, outward=-1)
    proof_limit_high = _to_float(limit, outward=1)
    limit_value = _to_float(limit)

    if error is not None:
        return VerificationDecision(
            item_id=item_id,
            status=Status.REVIEW,
            lower=math.nan,
            upper=math.nan,
            limit=limit_value,
            proof_limit_lower=proof_limit_low,
            proof_limit_upper=proof_limit_high,
            source_ids=tuple(sorted(coefficients)),
            variable_count=variable_count,
            term_count=raw_term_count,
            reasons=(f"invalid_evidence:{error}",),
        )

    missing = sorted(source_id for source_id in coefficients if source_id not in sources)
    if missing:
        return VerificationDecision(
            item_id=item_id,
            status=Status.REVIEW,
            lower=math.nan,
            upper=math.nan,
            limit=limit_value,
            proof_limit_lower=proof_limit_low,
            proof_limit_upper=proof_limit_high,
            source_ids=tuple(sorted(coefficients)),
            variable_count=variable_count,
            term_count=raw_term_count,
            reasons=tuple(f"unknown_source:{source_id}" for source_id in missing),
        )

    constant_value = _to_float(constant)
    lower, upper, used = _affine_bounds(constant_value, coefficients, sources)

    if not (math.isfinite(lower) and math.isfinite(upper)):
        status = Status.REVIEW
        reasons = ("certificate_range_unbounded",)
    elif upper < proof_limit_low:
        status = Status.SIGNED
        reasons = ("certified_upper_strictly_below_limit",)
    elif lower > proof_limit_high:
        status = Status.REJECTED
        reasons = ("certified_lower_strictly_above_limit",)
    else:
        status = Status.REVIEW
        reasons = ("interval_does_not_prove_limit_side",)

    return VerificationDecision(
        item_id=item_id,
        status=status,
        lower=lower,
        upper=upper,
        limit=limit_value,
        proof_limit_lower=proof_limit_low,
        proof_limit_upper=proof_limit_high,
        source_ids=used,
        variable_count=variable_count,
        term_count=raw_term_count,
        reasons=reasons,
    )


def _verify_record(
    record: RiskRecord | Mapping[str, Any],
    global_sources: Mapping[str, EvidenceSource],
    max_variables: int,
) -> VerificationDecision:
    try:
        item_id, limit, constant, raw_terms, item_sources = _record_parts(record)
        terms, seen_sources = _normalize_terms(raw_terms)
        if len(seen_sources) > max_variables:
            return _verify_form(
                item_id=item_id,
                limit=limit,
                constant=constant,
                coefficients={},
                sources=global_sources,
                raw_term_count=len(terms),
                variable_count=len(seen_sources),
                error=f"too_many_variables:{len(seen_sources)}>{max_variables}",
            )

        coefficients: dict[str, float] = {}
        for source_id, coefficient in terms:
            combined = coefficients.get(source_id, 0.0) + coefficient
            if combined == 0.0:
                coefficients.pop(source_id, None)
            else:
                coefficients[source_id] = combined

        sources = dict(global_sources)
        for source_id, spec in item_sources.items():
            sources[str(source_id)] = _source_from_spec(str(source_id), spec)

        return _verify_form(
            item_id=item_id,
            limit=limit,
            constant=constant,
            coefficients=coefficients,
            sources=sources,
            raw_term_count=len(terms),
            variable_count=len(seen_sources),
        )
    except (TypeError, ValueError, OverflowError) as exc:
        item_id = getattr(record, "item_id", None) or "record"
        limit = getattr(record, "limit", None)
        if limit is None and isinstance(record, Mapping):
            limit = _mapping_first(record, ("limit", "quota", "threshold"), 0.0)
        return VerificationDecision(
            item_id=str(item_id),
            status=Status.REVIEW,
            lower=math.nan,
            upper=math.nan,
            limit=_to_float(limit if limit is not None else 0.0),
            proof_limit_lower=_to_float(limit if limit is not None else 0.0, outward=-1),
            proof_limit_upper=_to_float(limit if limit is not None else 0.0, outward=1),
            source_ids=(),
            variable_count=0,
            term_count=0,
            reasons=(f"invalid_evidence:{type(exc).__name__}:{exc}",),
        )


def _take_block(iterator: Iterator[Any], size: int) -> Iterator[Any]:
    for _ in range(size):
        try:
            yield next(iterator)
        except StopIteration:
            return


def verify_risk_interval(
    record: RiskRecord | CorrelatedInterval | Mapping[str, Any],
    limit: NumberLike | None = None,
    *,
    sources: Mapping[str, SourceSpec] | None = None,
    item_id: str = "interval",
    max_variables: int = MAX_VARIABLES_PER_RECORD,
) -> VerificationDecision:
    """Verify one record or a correlated interval against one limit."""
    if isinstance(record, CorrelatedInterval):
        if limit is None:
            raise ValueError("a limit is required for a CorrelatedInterval")
        return record.certified(limit, item_id)
    if limit is not None and isinstance(record, Mapping) and "limit" not in record:
        record = {**record, "limit": limit, "item_id": item_id}
    elif limit is not None and isinstance(record, RiskRecord):
        record = RiskRecord(
            item_id=record.item_id or item_id,
            limit=limit,
            terms=record.terms,
            sources=record.sources,
            constant=record.constant,
        )
    ledger = CorrelationLedger(sources) if sources is not None else CorrelationLedger()
    return _verify_record(record, ledger.sources, max_variables)


def verify_risk_batch(
    records: Iterable[RiskRecord | Mapping[str, Any]],
    *,
    sources: Mapping[str, SourceSpec] | None = None,
    block_size: int = DEFAULT_BLOCK_SIZE,
    max_variables: int = MAX_VARIABLES_PER_RECORD,
) -> BatchReport:
    """Verify records in adjacent blocks without changing per-record results."""
    if not isinstance(block_size, int) or block_size <= 0:
        raise ValueError("block_size must be a positive integer")
    if not isinstance(max_variables, int) or max_variables <= 0:
        raise ValueError("max_variables must be a positive integer")

    global_sources = CorrelationLedger(sources).sources if sources is not None else {}
    decisions: list[VerificationDecision] = []
    record_iterator = iter(records)

    while True:
        block = list(_take_block(record_iterator, block_size))
        if not block:
            break
        for record in block:
            decisions.append(_verify_record(record, global_sources, max_variables))

    return BatchReport(decisions=decisions, block_size=block_size)


def verify_risk_blocks(
    blocks: Iterable[Iterable[RiskRecord | Mapping[str, Any]]],
    *,
    sources: Mapping[str, SourceSpec] | None = None,
    max_variables: int = MAX_VARIABLES_PER_RECORD,
) -> BatchReport:
    """Verify explicitly packed adjacent blocks and concatenate decisions."""
    global_sources = CorrelationLedger(sources).sources if sources is not None else {}
    decisions: list[VerificationDecision] = []
    block_count = 0
    for block in blocks:
        block_count += 1
        for record in block:
            decisions.append(_verify_record(record, global_sources, max_variables))
    return BatchReport(decisions=decisions, block_size=block_count)
