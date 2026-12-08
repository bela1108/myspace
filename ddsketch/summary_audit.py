"""Verifiable acceptance merging for legacy DDSketch summary shards."""

from __future__ import division

import array
import hashlib
import json
import math
import struct
from dataclasses import asdict
from dataclasses import dataclass
from dataclasses import field
from typing import Any
from typing import Dict
from typing import List
from typing import Optional
from typing import Sequence

from .mapping import CubicallyInterpolatedMapping
from .mapping import LinearlyInterpolatedMapping
from .mapping import LogarithmicMapping

MAPPING_LOGARITHMIC = "logarithmic"
MAPPING_LINEAR = "linearly_interpolated"
MAPPING_CUBIC = "cubically_interpolated"
SUPPORTED_MAPPING_KINDS = (MAPPING_LOGARITHMIC, MAPPING_LINEAR, MAPPING_CUBIC)

SHARD_ACCEPTED = "accepted"
SHARD_QUARANTINED = "quarantined"
REPORT_COMPLETE = "complete"
REPORT_PARTIAL = "partial"
REPORT_EMPTY = "empty"

THRESHOLD_BELOW = "confirmed_below"
THRESHOLD_ABOVE = "confirmed_above"
THRESHOLD_UNPROVEN = "unproven"

DEFAULT_MAX_INTERVALS_PER_SUMMARY = 512
_FLOAT_EPSILON = 1e-12
_DOUBLE_SIGN_BIT = 1 << 63
_UINT64_MASK = (1 << 64) - 1


class SummaryContractError(ValueError):
    """A summary cannot be interpreted as verifiable interval evidence."""


class Interval(object):
    """A weighted observation interval in physical value space."""

    __slots__ = ("lower", "upper", "count", "representative")

    def __init__(self, lower, upper, count=1.0, representative=None):
        self.lower = finite_float(lower, "interval.lower")
        self.upper = finite_float(upper, "interval.upper")
        self.count = finite_float(count, "interval.count")
        if self.lower > self.upper:
            raise SummaryContractError(
                "interval lower %r is greater than upper %r" % (self.lower, self.upper)
            )
        if self.count <= 0.0:
            raise SummaryContractError(
                "interval count must be positive, got %r" % self.count
            )
        self.representative = (
            None
            if representative is None
            else finite_float(representative, "representative")
        )


@dataclass(frozen=True)
class SummaryProfile(object):
    mapping_kind: str
    relative_accuracy: float
    offset: float = 0.0
    gamma: Optional[float] = None
    capacity: Optional[int] = None
    writer_generation: Optional[str] = None
    collapsed: bool = False


@dataclass(frozen=True)
class ThresholdDecision(object):
    threshold: float
    state: str
    quantile: float
    lower_bound: float
    upper_bound: float
    margin: float
    reason: str
    evidence_scope: str = "complete_batch"

    def to_dict(self):
        return asdict(self)


@dataclass(frozen=True)
class QuantileReport(object):
    quantile: float
    value: float
    lower_bound: float
    upper_bound: float
    total_count: float
    interval_count: int

    def contains(self, value, tolerance=0.0):
        return self.lower_bound - tolerance <= value <= self.upper_bound + tolerance

    def relative_error_bound(self):
        if self.value == 0.0:
            return None
        radius = max(
            abs(self.value - self.lower_bound),
            abs(self.upper_bound - self.value),
        )
        return radius / abs(self.value)

    def threshold_decision(
        self, threshold, allow_equality=True, evidence_scope="complete_batch"
    ):
        threshold_value = finite_float(threshold, "threshold")
        if self.upper_bound < threshold_value or (
            allow_equality and self.upper_bound <= threshold_value
        ):
            state = THRESHOLD_BELOW
            margin = threshold_value - self.upper_bound
            reason = "reported interval is entirely at or below threshold"
        elif self.lower_bound > threshold_value or (
            not allow_equality and self.lower_bound >= threshold_value
        ):
            state = THRESHOLD_ABOVE
            margin = self.lower_bound - threshold_value
            reason = "reported interval is entirely above threshold"
        else:
            state = THRESHOLD_UNPROVEN
            margin = 0.0
            reason = "reported interval overlaps or touches the threshold"
        return ThresholdDecision(
            threshold=threshold_value,
            state=state,
            quantile=self.quantile,
            lower_bound=self.lower_bound,
            upper_bound=self.upper_bound,
            margin=margin,
            reason=reason,
            evidence_scope=evidence_scope,
        )


@dataclass
class ShardAudit(object):
    source_id: str
    status: str
    interval_count: int
    count: float
    profile: Dict[str, Any]
    reasons: List[str] = field(default_factory=list)
    capacity_limit: Optional[int] = None

    def to_dict(self):
        return asdict(self)


@dataclass
class SummaryRecord(object):
    source_id: str
    profile: SummaryProfile
    intervals: List[Interval]
    total_count: Optional[float] = None
    zero_count: float = 0.0
    sealed: bool = True
    fingerprint: str = ""


@dataclass
class SummaryAuditReport(object):
    status: str
    shards: List[ShardAudit]
    quantile_reports: Dict[float, QuantileReport]
    threshold_decisions: List[ThresholdDecision]
    explanations: List[str]
    state_digest: str
    accepted_records: List[SummaryRecord] = field(default_factory=list)
    quarantined_records: List[SummaryRecord] = field(default_factory=list)
    ledger: Optional["IntervalLedger"] = None

    def quantile(self, quantile):
        key = float(quantile)
        if key in self.quantile_reports:
            return self.quantile_reports[key]
        if self.ledger is None:
            raise KeyError("quantile %r was not requested" % quantile)
        return self.ledger.quantile_report(key)

    def decide_threshold(self, quantile, threshold, allow_equality=True):
        scope = (
            REPORT_COMPLETE
            if self.status == REPORT_COMPLETE
            else "partial_accepted_only"
        )
        return self.quantile(quantile).threshold_decision(
            threshold,
            allow_equality=allow_equality,
            evidence_scope=scope,
        )

    def to_dict(self, include_retained=False):
        result = {
            "status": self.status,
            "state_digest": self.state_digest,
            "accepted_count": len(self.accepted_records),
            "quarantined_count": len(self.quarantined_records),
            "interval_count": self.ledger.interval_count if self.ledger else 0,
            "total_count": self.ledger.total_weight if self.ledger else 0.0,
            "shards": [shard.to_dict() for shard in self.shards],
            "quantiles": {
                repr(quantile): asdict(report)
                for quantile, report in sorted(self.quantile_reports.items())
            },
            "threshold_decisions": [
                decision.to_dict() for decision in self.threshold_decisions
            ],
            "explanations": list(self.explanations),
        }
        if include_retained:
            result["retained_quarantined_shards"] = [
                summary_record_to_dict(record) for record in self.quarantined_records
            ]
        return result

    def to_json(self, include_retained=False):
        return json.dumps(
            self.to_dict(include_retained=include_retained),
            ensure_ascii=False,
            sort_keys=True,
            allow_nan=False,
        )


class IntervalLedger(object):
    """Compact weighted intervals and conservative quantile envelopes."""

    __slots__ = ("lower", "upper", "weight", "interval_count", "total_weight")

    def __init__(self):
        self.lower = array.array("d")
        self.upper = array.array("d")
        self.weight = array.array("d")
        self.interval_count = 0
        self.total_weight = 0.0

    def add(self, interval):
        self.lower.append(interval.lower)
        self.upper.append(interval.upper)
        self.weight.append(interval.count)
        self.interval_count += 1
        self.total_weight += interval.count

    def __len__(self):
        return self.interval_count

    def quantile_reports(self, quantiles):
        if self.interval_count == 0:
            return {}
        requested = []
        for quantile in quantiles:
            value = finite_float(quantile, "quantile")
            if not 0.0 <= value <= 1.0:
                raise SummaryContractError(
                    "quantile must be in [0, 1], got %r" % quantile
                )
            requested.append(value)
        quantiles = list(dict.fromkeys(requested))
        total_weight = math.fsum(self.weight)
        ranks = [(q, max(0.0, q * (total_weight - 1.0))) for q in quantiles]
        ranks.sort(key=lambda item: item[1])
        lower_values = ranked_endpoints(self.lower, self.weight, ranks)
        upper_values = ranked_endpoints(self.upper, self.weight, ranks)
        reports = {}
        for quantile in quantiles:
            lower_bound = lower_values[quantile]
            upper_bound = upper_values[quantile]
            if lower_bound > upper_bound:
                lower_bound, upper_bound = upper_bound, lower_bound
            if lower_bound > 0.0 and upper_bound > 0.0:
                value = math.sqrt(lower_bound * upper_bound)
            elif upper_bound < 0.0 and lower_bound < 0.0:
                value = -math.sqrt((-lower_bound) * (-upper_bound))
            else:
                value = (lower_bound + upper_bound) / 2.0
            reports[quantile] = QuantileReport(
                quantile=quantile,
                value=value,
                lower_bound=lower_bound,
                upper_bound=upper_bound,
                total_count=total_weight,
                interval_count=self.interval_count,
            )
        return reports

    def quantile_report(self, quantile):
        return self.quantile_reports([quantile])[float(quantile)]


def finite_float(value, name):
    try:
        result = float(value)
    except (TypeError, ValueError) as exc:
        raise SummaryContractError("%s must be finite, got %r" % (name, value)) from exc
    if not math.isfinite(result):
        raise SummaryContractError("%s must be finite, got %r" % (name, value))
    return result


def optional_int(value, name):
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    try:
        result = float(value)
    except (TypeError, ValueError) as exc:
        raise SummaryContractError(
            "%s must be integer, got %r" % (name, value)
        ) from exc
    if not math.isfinite(result) or not result.is_integer() or result < 0:
        raise SummaryContractError(
            "%s must be a non-negative integer, got %r" % (name, value)
        )
    return int(result)


def first_mapping_value(data, keys, default=None):
    for key in keys:
        if key in data and data[key] is not None:
            return data[key]
    return default


def normalize_mapping_kind(value):
    if isinstance(value, int) and not isinstance(value, bool):
        return {0: MAPPING_LOGARITHMIC, 1: MAPPING_LINEAR, 3: MAPPING_CUBIC}.get(value)
    text = str(value).strip().lower()
    aliases = {
        "log": MAPPING_LOGARITHMIC,
        "logarithmic": MAPPING_LOGARITHMIC,
        "logarithmicmapping": MAPPING_LOGARITHMIC,
        "none": MAPPING_LOGARITHMIC,
        "index_mapping_none": MAPPING_LOGARITHMIC,
        "linear": MAPPING_LINEAR,
        "linear_interpolated": MAPPING_LINEAR,
        "linearly_interpolated": MAPPING_LINEAR,
        "linearlyinterpolatedmapping": MAPPING_LINEAR,
        "index_mapping_linear": MAPPING_LINEAR,
        "cubic": MAPPING_CUBIC,
        "cubically_interpolated": MAPPING_CUBIC,
        "cubicallyinterpolated": MAPPING_CUBIC,
        "cubicallyinterpolatedmapping": MAPPING_CUBIC,
        "index_mapping_cubic": MAPPING_CUBIC,
    }
    normalized = text.replace("-", "_").replace(" ", "_")
    return aliases.get(normalized) or aliases.get(text.replace("_", ""))


def profile_from_mapping(
    mapping, capacity=None, collapsed=False, writer_generation=None
):
    kind = None
    mapping_types = (
        (CubicallyInterpolatedMapping, MAPPING_CUBIC),
        (LinearlyInterpolatedMapping, MAPPING_LINEAR),
        (LogarithmicMapping, MAPPING_LOGARITHMIC),
    )
    for mapping_type, mapping_kind in mapping_types:
        if isinstance(mapping, mapping_type):
            kind = mapping_kind
            break
    if kind is None:
        raise SummaryContractError("unsupported mapping %r" % type(mapping).__name__)
    alpha = finite_float(mapping.relative_accuracy, "relative_accuracy")
    if not 0.0 < alpha < 1.0:
        raise SummaryContractError("relative_accuracy must be in (0, 1)")
    return SummaryProfile(
        mapping_kind=kind,
        relative_accuracy=alpha,
        offset=finite_float(getattr(mapping, "_offset", 0.0), "offset"),
        gamma=finite_float(mapping.gamma, "gamma"),
        capacity=optional_int(capacity, "capacity") if capacity is not None else None,
        writer_generation=writer_generation,
        collapsed=bool(collapsed),
    )


def profile_from_data(data):
    if isinstance(data, SummaryProfile):
        return data
    if not isinstance(data, dict):
        raise SummaryContractError("mapping profile must be an object")
    kind_value = first_mapping_value(
        data,
        ("mapping_kind", "mapping_type", "kind", "interpolation", "approximation"),
        MAPPING_LOGARITHMIC,
    )
    kind = normalize_mapping_kind(kind_value)
    if kind is None:
        raise SummaryContractError("unsupported mapping approximation %r" % kind_value)
    alpha_value = first_mapping_value(
        data, ("relative_accuracy", "relative_acc", "alpha", "accuracy")
    )
    gamma_value = first_mapping_value(data, ("gamma", "base_gamma", "mapping_gamma"))
    if alpha_value is None and gamma_value is None:
        raise SummaryContractError("summary must declare relative_accuracy or gamma")
    gamma = None if gamma_value is None else finite_float(gamma_value, "gamma")
    if alpha_value is None:
        gamma = finite_float(gamma_value, "gamma")
        alpha = (gamma - 1.0) / (gamma + 1.0)
    else:
        alpha = finite_float(alpha_value, "relative_accuracy")
        if gamma is None:
            gamma = 1.0 + 2.0 * alpha / (1.0 - alpha)
    if not 0.0 < alpha < 1.0:
        raise SummaryContractError("relative_accuracy must be in (0, 1)")
    if gamma is not None and gamma <= 1.0:
        raise SummaryContractError("gamma must be greater than 1")
    offset = finite_float(
        first_mapping_value(
            data,
            ("offset", "index_offset", "indexOffset", "base_offset", "baseline_offset"),
            0.0,
        ),
        "offset",
    )
    capacity = optional_int(
        first_mapping_value(
            data,
            ("capacity", "bin_limit", "max_bins", "max_intervals", "interval_capacity"),
        ),
        "capacity",
    )
    generation = first_mapping_value(
        data, ("writer_generation", "generation", "writer_version", "worker_generation")
    )
    collapsed = bool(first_mapping_value(data, ("collapsed", "is_collapsed"), False))
    return SummaryProfile(
        mapping_kind=kind,
        relative_accuracy=alpha,
        offset=offset,
        gamma=gamma,
        capacity=capacity,
        writer_generation=None if generation is None else str(generation),
        collapsed=collapsed,
    )


def profile_issues(profile):
    issues = []
    if profile.mapping_kind not in SUPPORTED_MAPPING_KINDS:
        issues.append("unsupported_mapping:%s" % profile.mapping_kind)
    if (
        not math.isfinite(profile.relative_accuracy)
        or not 0.0 < profile.relative_accuracy < 1.0
    ):
        issues.append("invalid_precision")
    if profile.gamma is not None:
        if not math.isfinite(profile.gamma) or profile.gamma <= 1.0:
            issues.append("invalid_gamma")
        else:
            expected_gamma = 1.0 + 2.0 * profile.relative_accuracy / (
                1.0 - profile.relative_accuracy
            )
            tolerance = 1e-10 * max(1.0, abs(expected_gamma), abs(profile.gamma))
            if abs(profile.gamma - expected_gamma) > tolerance:
                issues.append("precision_metadata_mismatch")
    if profile.collapsed:
        issues.append("collapsed_capacity_lost_tail_precision")
    return issues


def interval_from_data(value):
    if isinstance(value, Interval):
        return value
    if isinstance(value, dict):
        lower = first_mapping_value(
            value, ("lower", "low", "min", "left", "start", "lower_bound")
        )
        upper = first_mapping_value(
            value, ("upper", "high", "max", "right", "end", "upper_bound")
        )
        count = first_mapping_value(value, ("count", "weight", "mass", "total"), 1.0)
        representative = first_mapping_value(
            value, ("representative", "center", "value"), None
        )
        if lower is None or upper is None:
            raise SummaryContractError("interval object requires lower and upper")
        return Interval(lower, upper, count, representative)
    if isinstance(value, (tuple, list)):
        if len(value) < 2:
            raise SummaryContractError("interval sequence requires lower and upper")
        count = value[2] if len(value) > 2 else 1.0
        representative = value[3] if len(value) > 3 else None
        return Interval(value[0], value[1], count, representative)
    raise SummaryContractError("unsupported interval %r" % type(value).__name__)


def store_intervals(store, mapping, sign):
    bins = getattr(store, "bins", None)
    if not bins:
        return []
    alpha = mapping.relative_accuracy
    intervals = []
    for index, bin_count in enumerate(bins):
        count = float(bin_count)
        if not math.isfinite(count) or count <= 0.0:
            continue
        key = index + int(getattr(store, "offset", 0))
        representative_magnitude = float(mapping.value(key))
        if (
            not math.isfinite(representative_magnitude)
            or representative_magnitude <= 0.0
        ):
            continue
        lower_magnitude = (
            representative_magnitude / (1.0 + alpha) * (1.0 - _FLOAT_EPSILON)
        )
        upper_magnitude = (
            representative_magnitude / (1.0 - alpha) * (1.0 + _FLOAT_EPSILON)
        )
        if sign < 0:
            lower = -upper_magnitude
            upper = -lower_magnitude
            representative = -representative_magnitude
        else:
            lower = lower_magnitude
            upper = upper_magnitude
            representative = representative_magnitude
        intervals.append(Interval(lower, upper, count, representative))
    return intervals


def record_fingerprint(record):
    digest = hashlib.sha256()
    profile = record.profile
    digest.update(record.source_id.encode("utf-8", "replace"))
    digest.update(profile.mapping_kind.encode("ascii", "replace"))
    digest.update(struct.pack("<d", profile.relative_accuracy))
    digest.update(struct.pack("<d", profile.offset))
    digest.update(
        struct.pack("<d", profile.gamma if profile.gamma is not None else 0.0)
    )
    digest.update(str(profile.capacity).encode("ascii"))
    for interval in record.intervals:
        representative = interval.representative
        if representative is None:
            representative = (interval.lower + interval.upper) / 2.0
        digest.update(
            struct.pack(
                "<4d",
                interval.lower,
                interval.upper,
                interval.count,
                representative,
            )
        )
    return digest.hexdigest()


def ranked_endpoints(values, weights, ranked_requests):
    interval_count = len(values)
    index_bits = max(1, interval_count.bit_length())
    index_mask = (1 << index_bits) - 1
    order = []
    append_packed = order.append
    for index in range(interval_count):
        bits = struct.unpack("<Q", struct.pack("<d", values[index]))[0]
        if bits & _DOUBLE_SIGN_BIT:
            sortable_bits = bits ^ _UINT64_MASK
        else:
            sortable_bits = bits ^ _DOUBLE_SIGN_BIT
        append_packed((sortable_bits << index_bits) | index)
    order.sort()
    result = {}
    request_index = 0
    cumulative = 0.0
    for packed_index in order:
        index = packed_index & index_mask
        cumulative += weights[index]
        while (
            request_index < len(ranked_requests)
            and cumulative > ranked_requests[request_index][1]
        ):
            quantile = ranked_requests[request_index][0]
            result[quantile] = float(values[index])
            request_index += 1
    while request_index < len(ranked_requests):
        quantile = ranked_requests[request_index][0]
        last_index = order[-1] & index_mask if order else 0
        result[quantile] = float(values[last_index]) if order else 0.0
        request_index += 1
    return result


def summary_record_to_dict(record):
    return {
        "source_id": record.source_id,
        "profile": asdict(record.profile),
        "total_count": record.total_count,
        "zero_count": record.zero_count,
        "sealed": record.sealed,
        "fingerprint": record.fingerprint,
        "intervals": [
            {
                "lower": interval.lower,
                "upper": interval.upper,
                "count": interval.count,
                "representative": interval.representative,
            }
            for interval in record.intervals
        ],
    }


def coerce_summary(raw, index=0):
    if isinstance(raw, SummaryRecord):
        if not raw.fingerprint:
            raw.fingerprint = record_fingerprint(raw)
        return raw

    mapping = getattr(raw, "_mapping", None)
    positive_store = getattr(raw, "_store", None)
    negative_store = getattr(raw, "_negative_store", None)
    if (
        mapping is not None
        and positive_store is not None
        and negative_store is not None
    ):
        collapsed = bool(
            getattr(positive_store, "is_collapsed", False)
            or getattr(negative_store, "is_collapsed", False)
        )
        profile = profile_from_mapping(
            mapping,
            capacity=getattr(positive_store, "bin_limit", None),
            collapsed=collapsed,
            writer_generation=getattr(raw, "writer_generation", None),
        )
        intervals = store_intervals(positive_store, mapping, 1)
        intervals.extend(store_intervals(negative_store, mapping, -1))
        zero_count = float(getattr(raw, "_zero_count", 0.0) or 0.0)
        if zero_count > 0.0:
            zero_bound = float(mapping.min_possible) * (1.0 + _FLOAT_EPSILON)
            intervals.append(Interval(-zero_bound, zero_bound, zero_count, 0.0))
        total_count = getattr(raw, "_count", None)
        if total_count is None:
            total_count = math.fsum(interval.count for interval in intervals)
        source_id = getattr(raw, "source_id", None) or "ddsketch-%02d" % index
        record = SummaryRecord(
            source_id=str(source_id),
            profile=profile,
            intervals=intervals,
            total_count=float(total_count),
            zero_count=zero_count,
            sealed=not collapsed,
        )
        record.fingerprint = record_fingerprint(record)
        return record

    if isinstance(raw, dict):
        source_id = first_mapping_value(
            raw,
            ("source_id", "summary_id", "id", "worker_id", "shard_id"),
            "summary-%02d" % index,
        )
        profile_data = first_mapping_value(raw, ("profile", "mapping"), {})
        if not isinstance(profile_data, dict):
            profile_data = {}
        merged_profile_data = dict(raw)
        merged_profile_data.update(profile_data)
        profile = profile_from_data(merged_profile_data)
        raw_intervals = first_mapping_value(
            raw,
            ("intervals", "ranges", "interval_summary", "valid_intervals", "bins"),
        )
        if raw_intervals is None:
            raise SummaryContractError("summary object has no intervals")
        if isinstance(raw_intervals, (str, bytes)) or not isinstance(
            raw_intervals, Sequence
        ):
            raise SummaryContractError("intervals must be a sequence")
        intervals = [interval_from_data(item) for item in raw_intervals]
        total_count = first_mapping_value(
            raw, ("total_count", "count", "num_values", "sample_count"), None
        )
        if total_count is not None:
            total_count = finite_float(total_count, "total_count")
        zero_count = finite_float(
            first_mapping_value(raw, ("zero_count",), 0.0), "zero_count"
        )
        sealed_value = first_mapping_value(
            raw, ("sealed", "complete", "is_complete", "valid"), True
        )
        record = SummaryRecord(
            source_id=str(source_id),
            profile=profile,
            intervals=intervals,
            total_count=total_count,
            zero_count=zero_count,
            sealed=bool(sealed_value),
        )
        record.fingerprint = record_fingerprint(record)
        return record

    raise SummaryContractError(
        "unsupported summary representation %r" % type(raw).__name__
    )


def validate_record(
    record, max_intervals_per_summary=DEFAULT_MAX_INTERVALS_PER_SUMMARY
):
    issues = profile_issues(record.profile)
    interval_count = len(record.intervals)
    if interval_count > max_intervals_per_summary:
        issues.append(
            "interval_limit_exceeded:%d>%d"
            % (interval_count, max_intervals_per_summary)
        )
    if record.profile.capacity is not None and interval_count > record.profile.capacity:
        issues.append(
            "capacity_exceeded:%d>%d" % (interval_count, record.profile.capacity)
        )
    if interval_count == 0:
        issues.append("no_valid_intervals")
    count_sum = math.fsum(interval.count for interval in record.intervals)
    if record.total_count is not None:
        tolerance = 1e-9 * max(1.0, abs(record.total_count), abs(count_sum))
        if abs(record.total_count - count_sum) > tolerance:
            issues.append(
                "count_reconciliation_mismatch:declared=%r,interval_sum=%r"
                % (record.total_count, count_sum)
            )
    if not record.sealed:
        issues.append("summary_not_sealed")
    return issues


def audit_summary_batch(
    summaries,
    quantiles=(0.5, 0.95, 0.99),
    threshold_requests=(),
    max_intervals_per_summary=DEFAULT_MAX_INTERVALS_PER_SUMMARY,
    retain_records=True,
):
    """Verify and merge a batch of legacy summary shards.

    Accepted intervals are normalized to physical-value envelopes and aggregated
    independently of input order. Unverifiable shards are quarantined while
    neighboring valid shards remain in the returned report.
    """
    if isinstance(summaries, (str, bytes)) or not isinstance(summaries, Sequence):
        raise SummaryContractError("summaries must be a sequence")

    requested_quantiles = []
    for quantile in quantiles:
        value = finite_float(quantile, "quantile")
        if not 0.0 <= value <= 1.0:
            raise SummaryContractError("quantile must be in [0, 1]")
        requested_quantiles.append(value)

    shards = []
    accepted = []
    quarantined = []
    explanations = []

    for index, raw_summary in enumerate(summaries):
        fallback_id = "summary-%02d" % index
        try:
            record = coerce_summary(raw_summary, index)
        except SummaryContractError as exc:
            shards.append(
                ShardAudit(
                    source_id=fallback_id,
                    status=SHARD_QUARANTINED,
                    interval_count=0,
                    count=0.0,
                    profile={},
                    reasons=[str(exc)],
                    capacity_limit=max_intervals_per_summary,
                )
            )
            quarantined.append(None)
            continue

        reasons = validate_record(record, max_intervals_per_summary)
        count = record.total_count
        if count is None:
            count = math.fsum(interval.count for interval in record.intervals)
        shards.append(
            ShardAudit(
                source_id=record.source_id,
                status=SHARD_ACCEPTED if not reasons else SHARD_QUARANTINED,
                interval_count=len(record.intervals),
                count=float(count),
                profile=asdict(record.profile),
                reasons=reasons,
                capacity_limit=max_intervals_per_summary,
            )
        )
        if reasons:
            quarantined.append(record)
        else:
            accepted.append(record)

    accepted.sort(key=lambda record: record.fingerprint or record.source_id)
    shards.sort(key=lambda shard: shard.source_id)
    quarantined.sort(
        key=lambda record: (record is None, getattr(record, "source_id", ""))
    )

    ledger = IntervalLedger()
    digest = hashlib.sha256()
    for record in accepted:
        digest.update(record.fingerprint.encode("utf-8", "replace"))
        for interval in record.intervals:
            ledger.add(interval)
    state_digest = digest.hexdigest()
    quantile_reports = ledger.quantile_reports(requested_quantiles)

    threshold_decisions = []
    for request in threshold_requests:
        if isinstance(request, (tuple, list)) and len(request) == 2:
            requested_quantile, threshold = request
        else:
            if not requested_quantiles:
                raise SummaryContractError("a quantile is required for a threshold")
            requested_quantile = requested_quantiles[-1]
            threshold = request
        quantile_value = finite_float(requested_quantile, "threshold quantile")
        threshold_value = finite_float(threshold, "threshold")
        if quantile_value not in quantile_reports:
            quantile_report = ledger.quantile_report(quantile_value)
            quantile_reports[quantile_value] = quantile_report
        else:
            quantile_report = quantile_reports[quantile_value]
        scope = REPORT_COMPLETE if not quarantined else "partial_accepted_only"
        threshold_decisions.append(
            quantile_report.threshold_decision(threshold_value, evidence_scope=scope)
        )

    if not accepted:
        status = REPORT_EMPTY
        explanations.append(
            "No summary passed capacity and precision verification; no merged quantile was issued."
        )
    elif quarantined:
        status = REPORT_PARTIAL
        for shard in shards:
            if shard.status == SHARD_QUARANTINED:
                explanations.append(
                    "Summary %s could not be normalized: %s. Its explanation is retained and adjacent accepted shards remain available."
                    % (shard.source_id, "; ".join(shard.reasons))
                )
        explanations.append(
            "Accepted merge covers %d of %d summaries and %d intervals; threshold decisions describe accepted evidence only."
            % (len(accepted), len(summaries), ledger.interval_count)
        )
    else:
        status = REPORT_COMPLETE
        explanations.append(
            "All %d summaries passed capacity and precision checks; %d intervals were merged with commutative envelope aggregation."
            % (len(accepted), ledger.interval_count)
        )

    for decision in threshold_decisions:
        if decision.state == THRESHOLD_UNPROVEN:
            explanations.append(
                "Threshold %r at q=%r is unproven because interval [%r, %r] overlaps it."
                % (
                    decision.threshold,
                    decision.quantile,
                    decision.lower_bound,
                    decision.upper_bound,
                )
            )

    retained_quarantined = [record for record in quarantined if record is not None]
    return SummaryAuditReport(
        status=status,
        shards=shards,
        quantile_reports=quantile_reports,
        threshold_decisions=threshold_decisions,
        explanations=explanations,
        state_digest=state_digest,
        accepted_records=accepted if retain_records else [],
        quarantined_records=retained_quarantined if retain_records else [],
        ledger=ledger,
    )


def merge_summary_batch(summaries, **kwargs):
    """Alias for audit_summary_batch."""
    return audit_summary_batch(summaries, **kwargs)
