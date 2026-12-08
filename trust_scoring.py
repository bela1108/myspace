"""Placeholder-safe offline trust scoring and per-sample gradients."""

from __future__ import annotations

import math
import re
import tracemalloc
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping, Sequence

import numpy as np

FEATURE_DIMENSION = 16
MEBIBYTE = 1024 * 1024

STATUS_SCORED = "scored"
STATUS_PENDING_REVIEW = "pending_review"
STATE_SCORED = "scored"
STATE_PLACEHOLDER = "placeholder_excluded"
STATE_INVALID = "invalid_excluded"
DECISION_APPROVED = "approved"
DECISION_MANUAL_REVIEW = "manual_review"
DECISION_REJECTED = "rejected"
DECISION_PENDING = "pending_review"

STATUS_LABELS = {STATUS_SCORED: "已出分", STATUS_PENDING_REVIEW: "待核"}
DECISION_LABELS = {
    DECISION_APPROVED: "通过",
    DECISION_MANUAL_REVIEW: "人工复核",
    DECISION_REJECTED: "拒绝",
    DECISION_PENDING: "待核",
}

VALID_MARKER_WORDS = frozenset(
    {
        "1",
        "true",
        "yes",
        "y",
        "ok",
        "valid",
        "active",
        "enabled",
        "effective",
        "normal",
        "pass",
        "passed",
        "有效",
        "正常",
        "通过",
        "有效标记",
    }
)
PLACEHOLDER_MARKER_WORDS = frozenset(
    {
        "0",
        "false",
        "no",
        "n",
        "blank",
        "empty",
        "none",
        "null",
        "placeholder",
        "placeholders",
        "pending",
        "missing",
        "incomplete",
        "fill",
        "filled",
        "占位",
        "占位行",
        "占位记录",
        "补齐",
        "补录",
        "待补",
        "空白",
        "空",
    }
)

ID_KEYS = (
    "record_id",
    "application_id",
    "application_no",
    "audit_id",
    "order_id",
    "id",
    "申请编号",
    "申请单号",
    "审核单号",
    "审核单编号",
    "记录编号",
)
MARKER_KEYS = (
    "valid",
    "is_valid",
    "valid_flag",
    "validity",
    "effective_flag",
    "active",
    "enabled",
    "marker",
    "record_marker",
    "record_type",
    "kind",
    "status",
    "有效标记",
    "是否有效",
    "标记",
    "记录类型",
    "状态",
)
FEATURE_KEYS = (
    "features",
    "feature_vector",
    "feature_values",
    "values",
    "value_vector",
    "x",
    "sample",
    "vector",
    "data",
    "特征",
    "特征值",
    "样本",
)
WEIGHT_KEYS = (
    "weights",
    "weight_vector",
    "weight_values",
    "coefficients",
    "coefs",
    "w",
    "weight",
    "权重",
    "权重向量",
    "系数",
)
COLUMN_VECTOR_PATTERNS = (
    re.compile(
        r"^(?:feature|features|feat|x|v|value|values|f|特征|特征值|样本)[_\s-]?([0-9]+)$",
        re.IGNORECASE,
    ),
)


class TrustScoringError(ValueError):
    """Base class for malformed trust-scoring inputs."""


class InvalidWeightError(TrustScoringError):
    """Raised when a weight vector is not compliant."""


@dataclass(frozen=True)
class AuditPolicy:
    """Threshold policy for turning a risk score into an audit conclusion."""

    threshold: float = 0.5
    reject_at_or_above: bool = True
    review_band: tuple[float, float] | None = None

    def decide(self, score: float | None) -> str:
        if score is None or not math.isfinite(float(score)):
            return DECISION_PENDING
        value = float(score)
        if self.review_band is not None:
            low, high = self.review_band
            if value < low:
                return DECISION_APPROVED
            if value < high:
                return DECISION_MANUAL_REVIEW
            return DECISION_REJECTED
        if self.reject_at_or_above:
            return DECISION_REJECTED if value >= self.threshold else DECISION_APPROVED
        return DECISION_REJECTED if value > self.threshold else DECISION_APPROVED


@dataclass(frozen=True)
class TrustRecord:
    """Canonical record for callers that already know marker and shape."""

    record_id: str | None = None
    features: Any = None
    weights: Any = None
    valid: bool = True


@dataclass
class RecordAudit:
    index: int
    record_id: str | None
    state: str
    risk_score: float | None = None
    gradient: np.ndarray | None = None
    decision: str | None = None
    reasons: list[str] = field(default_factory=list)

    @property
    def is_valid(self) -> bool:
        return self.state == STATE_SCORED

    @property
    def decision_label(self) -> str | None:
        return DECISION_LABELS.get(self.decision, self.decision) if self.decision else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "record_id": self.record_id,
            "state": self.state,
            "risk_score": self.risk_score,
            "gradient": None if self.gradient is None else np.asarray(self.gradient).tolist(),
            "decision": self.decision,
            "decision_label": self.decision_label,
            "reasons": list(self.reasons),
        }


@dataclass
class BatchAudit:
    batch_id: str | None
    status: str
    records: list[RecordAudit]
    valid_indices: list[int]
    valid_ids: list[str | None]
    scores: np.ndarray
    gradients: np.ndarray
    decisions: list[str]
    policy: AuditPolicy
    pending_reason: str | None = None

    @property
    def valid_count(self) -> int:
        return len(self.valid_indices)

    @property
    def placeholder_count(self) -> int:
        return sum(record.state == STATE_PLACEHOLDER for record in self.records)

    @property
    def invalid_count(self) -> int:
        return sum(record.state == STATE_INVALID for record in self.records)

    def by_id(self) -> dict[str, RecordAudit]:
        return {record.record_id: record for record in self.records if record.record_id is not None}

    def summary(self) -> dict[str, Any]:
        decision_counts: dict[str, int] = {}
        for decision in self.decisions:
            decision_counts[decision] = decision_counts.get(decision, 0) + 1
        zero_score_count = int(np.count_nonzero(self.scores == 0.0)) if self.scores.size else 0
        return {
            "batch_id": self.batch_id,
            "status": self.status,
            "status_label": STATUS_LABELS[self.status],
            "pending_reason": self.pending_reason,
            "total_records": len(self.records),
            "valid_count": self.valid_count,
            "placeholder_count": self.placeholder_count,
            "invalid_count": self.invalid_count,
            "decision_counts": decision_counts,
            "zero_score_count": zero_score_count,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": self.summary(),
            "records": [record.to_dict() for record in self.records],
            "valid_scores": self.scores.tolist(),
            "valid_gradients": self.gradients.tolist(),
            "valid_ids": list(self.valid_ids),
            "decisions": list(self.decisions),
        }


def marker_state(value: Any) -> str:
    """Classify an explicit marker without inspecting placeholder payload."""
    if value is None:
        return STATE_PLACEHOLDER
    if isinstance(value, bool):
        return STATE_SCORED if value else STATE_PLACEHOLDER
    if isinstance(value, (int, float, np.number)):
        number = float(value)
        if not math.isfinite(number):
            return STATE_INVALID
        if number == 1.0:
            return STATE_SCORED
        if number == 0.0:
            return STATE_PLACEHOLDER
        return STATE_INVALID
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in VALID_MARKER_WORDS:
            return STATE_SCORED
        if normalized in PLACEHOLDER_MARKER_WORDS:
            return STATE_PLACEHOLDER
    return STATE_INVALID


def as_float_vector(
    value: Any,
    dimension: int = FEATURE_DIMENSION,
    *,
    field_name: str = "vector",
) -> np.ndarray:
    try:
        array = np.asarray(value, dtype=np.float64)
    except (TypeError, ValueError) as exc:
        raise TrustScoringError(f"{field_name} must contain numeric values") from exc
    if array.shape != (dimension,):
        raise TrustScoringError(f"{field_name} must have shape ({dimension},), got {array.shape}")
    if not np.all(np.isfinite(array)):
        raise TrustScoringError(f"{field_name} must contain only finite values")
    return array


def validate_weights(
    weights: Any,
    dimension: int = FEATURE_DIMENSION,
    *,
    nonnegative: bool = False,
) -> np.ndarray:
    if weights is None:
        return np.ones(dimension, dtype=np.float64)
    array = as_float_vector(weights, dimension, field_name="weights")
    if nonnegative and np.any(array < 0.0):
        raise InvalidWeightError("weights must be nonnegative")
    return array


def reference_linear_score(
    features: Sequence[float] | np.ndarray,
    weights: Sequence[float] | np.ndarray,
    bias: float = 0.0,
) -> float:
    """High-accuracy per-record reference for the linear trust score."""
    feature_array = np.asarray(features, dtype=np.float64)
    weight_array = np.asarray(weights, dtype=np.float64)
    if feature_array.shape != (FEATURE_DIMENSION,) or weight_array.shape != (FEATURE_DIMENSION,):
        raise TrustScoringError("features and weights must both have length 16")
    total = math.fsum(
        float(feature) * float(weight) for feature, weight in zip(feature_array, weight_array, strict=True)
    )
    return total + float(bias)


def reference_linear_gradient(weights: Sequence[float] | np.ndarray) -> np.ndarray:
    return validate_weights(weights)


def _coerce_shard(shard: Any, dimension: int) -> np.ndarray:
    try:
        array = np.asarray(shard, dtype=np.float64)
    except (TypeError, ValueError) as exc:
        raise TrustScoringError("shard must be numeric") from exc
    if array.shape == (0,):
        array = array.reshape(0, dimension)
    elif array.ndim == 1 and array.shape == (dimension,):
        array = array[None, :]
    if array.ndim != 2 or array.shape[1] != dimension:
        raise TrustScoringError(f"shard must have shape (rows, {dimension}), got {array.shape}")
    if array.size and not np.all(np.isfinite(array)):
        raise TrustScoringError("shard contains non-finite values")
    return array


def concatenate_feature_shards(
    shards: Iterable[Any],
    dimension: int = FEATURE_DIMENSION,
) -> np.ndarray:
    """Validate and concatenate shards into one rows-by-16 array."""
    coerced = [_coerce_shard(shard, dimension) for shard in shards]
    if not coerced:
        return np.empty((0, dimension), dtype=np.float64)
    return np.concatenate(coerced, axis=0)


def score_feature_shards(
    shards: Iterable[Any],
    weights: Sequence[float] | np.ndarray,
    *,
    bias: float = 0.0,
    dimension: int = FEATURE_DIMENSION,
) -> tuple[np.ndarray, np.ndarray]:
    """Return scores and gradients in shard concatenation order."""
    weight_array = validate_weights(weights, dimension)
    shard_arrays = [_coerce_shard(shard, dimension) for shard in shards]
    total_rows = sum(shard.shape[0] for shard in shard_arrays)
    scores = np.empty(total_rows, dtype=np.float64)
    gradients = np.empty((total_rows, dimension), dtype=np.float64)
    offset = 0
    bias_value = float(bias)
    for shard in shard_arrays:
        row_count = shard.shape[0]
        if row_count:
            scores[offset : offset + row_count] = shard @ weight_array + bias_value
            gradients[offset : offset + row_count, :] = weight_array[None, :]
        offset += row_count
    return scores, gradients


score_chunked_samples = score_feature_shards


def traced_peak_bytes(function: Callable[..., Any], *args: Any, **kwargs: Any) -> tuple[Any, int]:
    """Run a callable under tracemalloc and return result and peak bytes."""
    tracemalloc.start(25)
    try:
        result = function(*args, **kwargs)
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return result, int(peak_bytes)


def _first_present(mapping: Mapping[str, Any], keys: Sequence[str]) -> tuple[Any, str | None]:
    for key in keys:
        if key in mapping and mapping[key] is not None:
            return mapping[key], key
    return None, None


def _record_id(record: Mapping[str, Any]) -> str | None:
    value, _ = _first_present(record, ID_KEYS)
    return None if value is None else str(value)


def _column_vector(mapping: Mapping[str, Any], dimension: int) -> np.ndarray | None:
    indexed: dict[int, float] = {}
    for key, value in mapping.items():
        if not isinstance(key, str):
            continue
        for pattern in COLUMN_VECTOR_PATTERNS:
            match = pattern.match(key.strip())
            if match:
                try:
                    index = int(match.group(1))
                    indexed[index] = float(value)
                except (TypeError, ValueError):
                    pass
                break
    if not indexed:
        return None
    indices = sorted(indexed)
    if indices == list(range(dimension)):
        return np.array([indexed[index] for index in indices], dtype=np.float64)
    if indices == list(range(1, dimension + 1)):
        return np.array(
            [indexed[index] for index in range(1, dimension + 1)],
            dtype=np.float64,
        )
    return None


def _extract_vector(
    record: Mapping[str, Any],
    keys: Sequence[str],
    dimension: int,
    field_name: str,
) -> np.ndarray:
    value, _ = _first_present(record, keys)
    if value is None:
        column_vector = _column_vector(record, dimension)
        if column_vector is None:
            raise TrustScoringError(f"missing {field_name}")
        value = column_vector
    if isinstance(value, str):
        text = value.strip()
        if not text:
            raise TrustScoringError(f"{field_name} is blank")
        try:
            value = [float(part) for part in re.split(r"[\s,;]+", text) if part]
        except ValueError as exc:
            raise TrustScoringError(f"{field_name} is not numeric") from exc
    return as_float_vector(value, dimension, field_name=field_name)


def _record_from_sequence(
    record: Sequence[Any],
    index: int,
    dimension: int,
    global_weights: np.ndarray,
) -> tuple[RecordAudit, np.ndarray, np.ndarray] | RecordAudit:
    if len(record) == 2:
        record_id, features = record
        marker_value = True
        weights = global_weights
    elif (
        len(record) == 3
        and isinstance(record[1], (bool, int, float, str))
        and not isinstance(record[1], (list, tuple, np.ndarray))
    ):
        record_id, marker_value, features = record
        weights = global_weights
    elif len(record) == 3:
        record_id, features, weights = record
        marker_value = True
    elif len(record) >= 4:
        record_id, marker_value, features, weights = record[:4]
    else:
        return RecordAudit(index, None, STATE_INVALID, reasons=["unsupported_record_shape"])

    audit = RecordAudit(
        index=index,
        record_id=None if record_id is None else str(record_id),
        state=STATE_SCORED,
    )
    marker_state_value = marker_state(marker_value)
    if marker_state_value != STATE_SCORED:
        audit.state = STATE_PLACEHOLDER if marker_state_value == STATE_PLACEHOLDER else STATE_INVALID
        audit.reasons.append("placeholder_marker" if audit.state == STATE_PLACEHOLDER else "unknown_marker")
        return audit
    try:
        feature_array = as_float_vector(features, dimension, field_name="features")
        weight_array = validate_weights(weights, dimension)
    except TrustScoringError as exc:
        audit.state = STATE_INVALID
        audit.reasons.append(str(exc))
        return audit
    return audit, feature_array, weight_array


def audit_trust_records(
    records: Iterable[Mapping[str, Any] | TrustRecord | Sequence[Any]],
    weights: Sequence[float] | np.ndarray | None = None,
    *,
    policy: AuditPolicy | None = None,
    batch_id: str | None = None,
    dimension: int = FEATURE_DIMENSION,
    nonnegative_weights: bool = False,
) -> BatchAudit:
    """Audit a batch while isolating placeholder and non-compliant records.

    Valid records need an explicit valid marker, finite 16-dimensional
    features, and compliant 16-dimensional weights.  A batch without a valid
    record is pending review; a scored zero result remains a scored batch.
    """
    audit_policy = policy or AuditPolicy()
    global_weights = (
        validate_weights(weights, dimension, nonnegative=nonnegative_weights)
        if weights is not None
        else np.ones(dimension, dtype=np.float64)
    )

    record_list = list(records)
    outcomes: list[RecordAudit] = []
    valid_items: list[tuple[RecordAudit, np.ndarray, np.ndarray]] = []

    for index, record in enumerate(record_list):
        if isinstance(record, TrustRecord):
            audit = RecordAudit(
                index=index,
                record_id=record.record_id,
                state=STATE_SCORED if record.valid else STATE_PLACEHOLDER,
            )
            outcomes.append(audit)
            if not record.valid:
                audit.reasons.append("placeholder_marker")
                continue
            try:
                features = as_float_vector(record.features, dimension, field_name="features")
                record_weights = validate_weights(
                    record.weights if record.weights is not None else global_weights,
                    dimension,
                    nonnegative=nonnegative_weights,
                )
            except TrustScoringError as exc:
                audit.state = STATE_INVALID
                audit.reasons.append(str(exc))
                continue
            valid_items.append((audit, features, record_weights))
            continue

        if isinstance(record, Mapping):
            record_id = _record_id(record)
            marker_value, marker_key = _first_present(record, MARKER_KEYS)
            marker_state_value = marker_state(marker_value) if marker_key is not None else STATE_INVALID
            audit = RecordAudit(index=index, record_id=record_id, state=STATE_SCORED)
            outcomes.append(audit)

            if marker_key is None or marker_state_value != STATE_SCORED:
                audit.state = STATE_PLACEHOLDER if marker_state_value == STATE_PLACEHOLDER else STATE_INVALID
                if marker_key is None:
                    audit.reasons.append("missing_valid_marker")
                elif audit.state == STATE_PLACEHOLDER:
                    audit.reasons.append("placeholder_marker")
                else:
                    audit.reasons.append("unknown_or_invalid_marker")
                continue

            try:
                features = _extract_vector(record, FEATURE_KEYS, dimension, "features")
                weight_value, _ = _first_present(record, WEIGHT_KEYS)
                record_weights = validate_weights(
                    weight_value if weight_value is not None else global_weights,
                    dimension,
                    nonnegative=nonnegative_weights,
                )
            except TrustScoringError as exc:
                audit.state = STATE_INVALID
                audit.reasons.append(str(exc))
                continue

            valid_items.append((audit, features, record_weights))
            continue

        sequence_result = _record_from_sequence(record, index, dimension, global_weights)
        if isinstance(sequence_result, RecordAudit):
            outcomes.append(sequence_result)
        else:
            audit, features, record_weights = sequence_result
            outcomes.append(audit)
            valid_items.append((audit, features, record_weights))

    valid_count = len(valid_items)
    if valid_count == 0:
        return BatchAudit(
            batch_id=batch_id,
            status=STATUS_PENDING_REVIEW,
            records=outcomes,
            valid_indices=[],
            valid_ids=[],
            scores=np.empty(0, dtype=np.float64),
            gradients=np.empty((0, dimension), dtype=np.float64),
            decisions=[],
            policy=audit_policy,
            pending_reason="no_valid_records",
        )

    shared_weights = all(
        np.array_equal(record_weights, global_weights) for _, _, record_weights in valid_items
    )
    if shared_weights:
        valid_matrix = np.stack([features for _, features, _ in valid_items], axis=0)
        shards = [valid_matrix[start : start + 256] for start in range(0, valid_count, 256)]
        scores, gradients = score_feature_shards(shards, global_weights, dimension=dimension)
        for position, (audit, _, _) in enumerate(valid_items):
            score = float(scores[position])
            audit.risk_score = score
            audit.gradient = gradients[position]
            audit.decision = audit_policy.decide(score)
    else:
        score_values = np.empty(valid_count, dtype=np.float64)
        gradient_rows = np.empty((valid_count, dimension), dtype=np.float64)
        for position, (audit, features, record_weights) in enumerate(valid_items):
            score = reference_linear_score(features, record_weights)
            score_values[position] = score
            gradient_rows[position] = record_weights
            audit.risk_score = score
            audit.gradient = gradient_rows[position]
            audit.decision = audit_policy.decide(score)
        scores = score_values
        gradients = gradient_rows

    return BatchAudit(
        batch_id=batch_id,
        status=STATUS_SCORED,
        records=outcomes,
        valid_indices=[audit.index for audit, _, _ in valid_items],
        valid_ids=[audit.record_id for audit, _, _ in valid_items],
        scores=scores,
        gradients=gradients,
        decisions=[audit.decision for audit, _, _ in valid_items],
        policy=audit_policy,
    )


evaluate_trust_batch = audit_trust_records
audit_batch = audit_trust_records
