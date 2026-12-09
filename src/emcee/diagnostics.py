# -*- coding: utf-8 -*-

"""Streaming alignment for log probabilities and variable diagnostics.

The functions in this module are intentionally independent of NumPy
aggregation.  Each worker result is normalized into one
:class:`DiagnosticRecord`, so a diagnostic list with a different length only
affects the record that owns it.
"""

from __future__ import annotations

import heapq
from dataclasses import dataclass, field
from enum import Enum
from itertools import islice
from typing import (
    Any,
    Callable,
    Dict,
    Iterable,
    Iterator,
    List,
    Mapping,
    Optional,
    Sequence,
    Tuple,
    Union,
)

__all__ = [
    "AlignmentReport",
    "AlignedSample",
    "DiagnosticBatchError",
    "DiagnosticRecord",
    "DiagnosticStatus",
    "InvalidLogProbError",
    "Sample",
    "SampleIdentityError",
    "Shard",
    "ShardResult",
    "align_records",
    "check_alignment",
    "chunk_samples",
    "coerce_diagnostics",
    "coerce_log_prob",
    "iter_diagnostic_records",
    "iter_sample_items",
    "iter_sharded_scores",
    "merge_shard_results",
    "merge_shards",
    "record_from_result",
    "score_diagnostic_batch",
    "score_shard",
    "stream_scored_samples",
]


MISSING = object()

_SAMPLE_ID_KEYS = ("sample_id", "sampleId", "sampleID", "id")
_SAMPLE_VALUE_KEYS = (
    "value",
    "payload",
    "params",
    "coords",
    "x",
    "data",
    "input",
)
_LOG_PROB_KEYS = (
    "log_prob",
    "logprob",
    "logp",
    "log_likelihood",
    "loglikelihood",
    "lnprob",
    "score",
)
_DIAGNOSTIC_KEYS = (
    "diagnostics",
    "diagnostic_list",
    "diagnostic_records",
    "diagnostic",
    "diags",
    "details",
)
_ERROR_TYPE_KEYS = ("error_type", "exception_type", "type")
_ERROR_MESSAGE_KEYS = (
    "error_message",
    "message",
    "error",
    "exception",
)


class DiagnosticStatus(str, Enum):
    """Lifecycle state of one scored sample."""

    NO_DIAGNOSTICS = "no_diagnostics"
    EMPTY_DIAGNOSTICS = "empty_diagnostics"
    DIAGNOSTIC_LIST = "diagnostic_list"
    FAILED = "failed"


class DiagnosticBatchError(ValueError):
    """Raised when a batch cannot be aligned or merged safely."""


class SampleIdentityError(DiagnosticBatchError):
    """Raised when a result ID does not match its input sample ID."""


class InvalidLogProbError(DiagnosticBatchError):
    """Raised when a successful result does not contain one scalar logp."""


@dataclass(frozen=True)
class Sample:
    """An explicitly identified input sample."""

    sample_id: Any
    value: Any
    position: Optional[int] = None


@dataclass
class DiagnosticRecord:
    """One aligned log-probability/diagnostic result."""

    sample_id: Any
    position: int
    log_prob: Optional[float]
    diagnostics: Optional[List[Any]]
    status: str
    error_type: Optional[str] = None
    error_message: Optional[str] = None
    shard_id: Optional[Any] = None
    raw: Any = field(default=None, compare=False, repr=False)

    @property
    def ok(self) -> bool:
        return self.status != DiagnosticStatus.FAILED.value

    @property
    def diagnostic_state(self) -> str:
        if self.status == DiagnosticStatus.FAILED.value:
            return DiagnosticStatus.FAILED.value
        if self.diagnostics is None:
            return "absent"
        if len(self.diagnostics) == 0:
            return "empty"
        return "present"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sample_id": self.sample_id,
            "position": self.position,
            "log_prob": self.log_prob,
            "diagnostics": self.diagnostics,
            "status": self.status,
            "error_type": self.error_type,
            "error_message": self.error_message,
            "shard_id": self.shard_id,
        }


@dataclass(frozen=True)
class AlignedSample:
    """An input sample paired with its normalized result."""

    sample_id: Any
    position: int
    value: Any
    record: DiagnosticRecord
    identity_matches: bool


@dataclass
class AlignmentReport:
    """Summary of a one-to-one input/result alignment check."""

    expected_count: int
    actual_count: int
    mismatches: List[Tuple[int, Any, Any]] = field(default_factory=list)
    duplicate_ids: List[Any] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return (
            self.expected_count == self.actual_count
            and not self.mismatches
            and not self.duplicate_ids
        )


@dataclass
class Shard:
    """A contiguous, internally ordered input shard."""

    shard_id: Any
    samples: List[Tuple[Any, Any, int]]
    start: int
    stop: int


@dataclass
class ShardResult:
    """Normalized records produced by one shard."""

    shard_id: Any
    records: List[DiagnosticRecord]

    def __iter__(self) -> Iterator[DiagnosticRecord]:
        return iter(self.records)

    @property
    def sample_ids(self) -> List[Any]:
        return [record.sample_id for record in self.records]


class _ScoringWorker:
    """Picklable per-sample adapter used by pool-style ``map`` calls."""

    __slots__ = ("score_fn", "catch_errors")

    def __init__(
        self,
        score_fn: Callable[[Any], Any],
        catch_errors: bool = True,
    ) -> None:
        self.score_fn = score_fn
        self.catch_errors = catch_errors

    def __call__(
        self, sample: Tuple[Any, Any, int]
    ) -> Tuple[Any, int, Any, Optional[BaseException]]:
        sample_id, value, position = sample
        try:
            return sample_id, position, self.score_fn(value), None
        except Exception as exc:  # noqa: BLE001 - one item must not kill batch
            if not self.catch_errors:
                raise
            return sample_id, position, None, exc


def _first_mapping_value(
    data: Mapping[str, Any], keys: Sequence[str]
) -> Tuple[bool, Any]:
    for key in keys:
        if key in data:
            return True, data[key]
    return False, MISSING


def _normalize_sample_item(item: Any, position: int) -> Tuple[Any, Any, int]:
    if isinstance(item, Sample):
        return (
            item.sample_id,
            item.value,
            position if item.position is None else item.position,
        )

    if isinstance(item, Mapping):
        has_id, sample_id = _first_mapping_value(item, _SAMPLE_ID_KEYS)
        if not has_id:
            sample_id = position
        has_value, value = _first_mapping_value(item, _SAMPLE_VALUE_KEYS)
        if not has_value:
            value = item
        return sample_id, value, position

    if isinstance(item, tuple) and len(item) == 2:
        return item[0], item[1], position

    return position, item, position


def iter_sample_items(
    samples: Iterable[Any],
) -> Iterator[Tuple[Any, Any, int]]:
    """Yield ``(sample_id, value, position)`` triples without buffering."""

    if isinstance(samples, Mapping):
        source: Iterable[Any] = samples.items()
    else:
        source = samples

    for position, item in enumerate(source):
        yield _normalize_sample_item(item, position)


def chunk_samples(samples: Iterable[Any], shard_size: int) -> Iterator[Shard]:
    """Split samples into contiguous shards of at most ``shard_size``."""

    if not isinstance(shard_size, int) or shard_size <= 0:
        raise ValueError("shard_size must be a positive integer")

    if isinstance(samples, Mapping):
        source: Iterator[Any] = iter(samples.items())
    else:
        source = iter(samples)

    position = 0
    shard_id = 0
    while True:
        raw_chunk = list(islice(source, shard_size))
        if not raw_chunk:
            break
        start = position
        chunk: List[Tuple[Any, Any, int]] = []
        for item in raw_chunk:
            normalized = _normalize_sample_item(item, position)
            chunk.append(normalized)
            position += 1
        yield Shard(shard_id, chunk, start, position)
        shard_id += 1


def coerce_log_prob(value: Any) -> Optional[float]:
    """Convert a NumPy/Python scalar log probability to ``float``."""

    if value is None:
        return None

    if hasattr(value, "item"):
        try:
            value = value.item()
        except (TypeError, ValueError) as exc:
            raise InvalidLogProbError("log_prob must be a scalar") from exc

    if isinstance(value, (list, tuple)) and len(value) == 1:
        return coerce_log_prob(value[0])

    try:
        return float(value)
    except (TypeError, ValueError) as exc:
        raise InvalidLogProbError("log_prob must be a scalar") from exc


def coerce_diagnostics(value: Any) -> Optional[List[Any]]:
    """Normalize one item's attached diagnostics to a list or ``None``.

    ``None`` means that the worker did not attach diagnostics.  An empty
    list remains distinct and represents a successful empty diagnostic set.
    """

    if value is None:
        return None
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    if isinstance(value, Mapping):
        return [value]
    if isinstance(value, (str, bytes, bytearray)):
        return [value]
    if hasattr(value, "tolist"):
        converted = value.tolist()
        if isinstance(converted, list):
            return converted
        return [converted]
    try:
        return list(value)
    except TypeError:
        return [value]


def _failed_record(
    sample_id: Any,
    position: int,
    *,
    error_type: str,
    error_message: str,
    shard_id: Optional[Any] = None,
    raw: Any = None,
    log_prob: Optional[float] = None,
    diagnostics: Optional[List[Any]] = None,
) -> DiagnosticRecord:
    return DiagnosticRecord(
        sample_id=sample_id,
        position=position,
        log_prob=log_prob,
        diagnostics=diagnostics,
        status=DiagnosticStatus.FAILED.value,
        error_type=error_type,
        error_message=error_message,
        shard_id=shard_id,
        raw=raw,
    )


def _mapping_failure(data: Mapping[str, Any]) -> Optional[Tuple[str, str]]:
    status = data.get("status")
    if isinstance(status, str) and status.lower() in {
        "failed",
        "error",
        "failure",
    }:
        error_type = (
            data.get("error_type") or data.get("type") or "WorkerError"
        )
        message = (
            data.get("error_message")
            or data.get("message")
            or data.get("error")
            or "worker reported failure"
        )
        return str(error_type), str(message)

    has_error_type, error_type = _first_mapping_value(data, _ERROR_TYPE_KEYS)
    has_message, message = _first_mapping_value(data, _ERROR_MESSAGE_KEYS)
    ok_value = data.get("ok", data.get("success", MISSING))
    if ok_value is False:
        return (
            str(error_type) if has_error_type else "WorkerError",
            str(message) if has_message else "worker reported failure",
        )

    if has_message and message not in (None, False, ""):
        if isinstance(message, BaseException):
            return type(message).__name__, str(message)
        if isinstance(message, Mapping):
            nested_type = message.get("error_type") or "WorkerError"
            nested_message = message.get("message") or message.get("error")
            return str(nested_type), str(nested_message or message)
        return (
            str(error_type) if has_error_type else "WorkerError",
            str(message),
        )

    return None


def _canonical_record_from_dict(
    data: Mapping[str, Any],
    sample_id: Any,
    position: int,
    shard_id: Optional[Any],
) -> Optional[DiagnosticRecord]:
    if "status" not in data:
        return None
    known_statuses = {status.value for status in DiagnosticStatus}
    if str(data["status"]) not in known_statuses:
        return None
    if not any(key in data for key in _LOG_PROB_KEYS + _DIAGNOSTIC_KEYS):
        return None

    record_id = data.get("sample_id", sample_id)
    record_position = data.get("position", position)
    log_prob = data.get("log_prob", data.get("logp"))
    diagnostics = data.get("diagnostics", data.get("diagnostic_list"))
    status = data["status"]
    return DiagnosticRecord(
        sample_id=record_id,
        position=(
            record_position if isinstance(record_position, int) else position
        ),
        log_prob=None if log_prob is None else float(log_prob),
        diagnostics=diagnostics if isinstance(diagnostics, list) else None,
        status=str(status),
        error_type=data.get("error_type"),
        error_message=data.get("error_message"),
        shard_id=data.get("shard_id", shard_id),
        raw=data,
    )


def record_from_result(
    sample_id: Any,
    result: Any,
    position: int = 0,
    *,
    shard_id: Optional[Any] = None,
    strict_identity: bool = False,
    error: Optional[BaseException] = None,
) -> DiagnosticRecord:
    """Normalize one raw worker result into a :class:`DiagnosticRecord`."""

    if isinstance(result, DiagnosticRecord):
        if strict_identity and result.sample_id != sample_id:
            raise SampleIdentityError(
                f"expected sample ID {sample_id!r}, got {result.sample_id!r}"
            )
        if result.sample_id is None:
            result.sample_id = sample_id
        if shard_id is not None:
            result.shard_id = shard_id
        return result

    if isinstance(result, Exception):
        return _failed_record(
            sample_id,
            position,
            error_type=type(result).__name__,
            error_message=str(result),
            shard_id=shard_id,
            raw=result,
        )

    if error is not None:
        return _failed_record(
            sample_id,
            position,
            error_type=type(error).__name__,
            error_message=str(error),
            shard_id=shard_id,
            raw=result,
        )

    if isinstance(result, Mapping):
        canonical = _canonical_record_from_dict(
            result, sample_id, position, shard_id
        )
        if canonical is not None:
            if strict_identity and canonical.sample_id != sample_id:
                raise SampleIdentityError(
                    f"expected sample ID {sample_id!r}, "
                    f"got {canonical.sample_id!r}"
                )
            return canonical

        result_id_present, result_id = _first_mapping_value(
            result, _SAMPLE_ID_KEYS
        )
        if strict_identity and result_id_present and result_id != sample_id:
            raise SampleIdentityError(
                f"expected sample ID {sample_id!r}, got {result_id!r}"
            )

        failure = _mapping_failure(result)
        has_logp, logp_raw = _first_mapping_value(result, _LOG_PROB_KEYS)
        has_diag, diag_raw = _first_mapping_value(result, _DIAGNOSTIC_KEYS)

        diagnostics = coerce_diagnostics(diag_raw) if has_diag else None
        log_prob = coerce_log_prob(logp_raw) if has_logp else None

        if failure is not None:
            return _failed_record(
                sample_id,
                position,
                error_type=failure[0],
                error_message=failure[1],
                shard_id=shard_id,
                raw=result,
                log_prob=log_prob,
                diagnostics=diagnostics,
            )

        if not has_logp:
            raise InvalidLogProbError(
                f"result for sample {sample_id!r} has no log probability"
            )

        status = (
            DiagnosticStatus.NO_DIAGNOSTICS.value
            if diagnostics is None
            else (
                DiagnosticStatus.EMPTY_DIAGNOSTICS.value
                if len(diagnostics) == 0
                else DiagnosticStatus.DIAGNOSTIC_LIST.value
            )
        )
        return DiagnosticRecord(
            sample_id=sample_id,
            position=position,
            log_prob=log_prob,
            diagnostics=diagnostics,
            status=status,
            shard_id=shard_id,
            raw=result,
        )

    if isinstance(result, (tuple, list)):
        if len(result) == 0:
            raise InvalidLogProbError(
                f"result for sample {sample_id!r} is empty"
            )

        log_prob = coerce_log_prob(result[0])
        if len(result) == 1:
            diagnostics = None
        elif len(result) == 2:
            diagnostics = coerce_diagnostics(result[1])
        else:
            diagnostics = [coerce_diagnostics(item) for item in result[1:]]
            diagnostics = [
                item
                for nested in diagnostics
                for item in (nested if isinstance(nested, list) else [nested])
            ]

        if diagnostics is None:
            status = DiagnosticStatus.NO_DIAGNOSTICS.value
        elif len(diagnostics) == 0:
            status = DiagnosticStatus.EMPTY_DIAGNOSTICS.value
        else:
            status = DiagnosticStatus.DIAGNOSTIC_LIST.value

        return DiagnosticRecord(
            sample_id=sample_id,
            position=position,
            log_prob=log_prob,
            diagnostics=diagnostics,
            status=status,
            shard_id=shard_id,
            raw=result,
        )

    log_prob = coerce_log_prob(result)
    return DiagnosticRecord(
        sample_id=sample_id,
        position=position,
        log_prob=log_prob,
        diagnostics=None,
        status=DiagnosticStatus.NO_DIAGNOSTICS.value,
        shard_id=shard_id,
        raw=result,
    )


def _record_from_outcome(
    outcome: Any, shard_id: Optional[Any] = None
) -> DiagnosticRecord:
    if isinstance(outcome, DiagnosticRecord):
        if shard_id is not None:
            outcome.shard_id = shard_id
        return outcome

    if isinstance(outcome, tuple) and len(outcome) == 4:
        sample_id, position, raw, error = outcome
        return record_from_result(
            sample_id,
            raw,
            position if isinstance(position, int) else 0,
            shard_id=shard_id,
            error=error if isinstance(error, BaseException) else None,
        )

    return record_from_result(
        MISSING,
        outcome,
        0,
        shard_id=shard_id,
    )


def iter_diagnostic_records(
    sample_ids: Iterable[Any],
    results: Iterable[Any],
    *,
    strict_identity: bool = False,
    on_error: str = "record",
    shard_id: Optional[Any] = None,
) -> Iterator[DiagnosticRecord]:
    """Pair sample IDs with raw results in input order and yield records.

    The iterator never stores the complete batch.  A normalization or
    worker-stream error is converted into a failed record when
    ``on_error="record"``; use ``on_error="raise"`` to propagate it.
    """

    if on_error not in {"record", "raise"}:
        raise ValueError("on_error must be 'record' or 'raise'")

    id_iterator = iter(sample_ids)
    result_iterator = iter(results)
    position = 0

    while True:
        try:
            sample_id = next(id_iterator)
        except StopIteration:
            break

        try:
            raw_result = next(result_iterator)
        except StopIteration as exc:
            raise DiagnosticBatchError(
                f"result stream ended before sample {position}"
            ) from exc
        except Exception as exc:
            if on_error == "raise":
                raise
            yield _failed_record(
                sample_id,
                position,
                error_type=type(exc).__name__,
                error_message=str(exc),
                shard_id=shard_id,
            )
            position += 1
            continue

        try:
            record = record_from_result(
                sample_id,
                raw_result,
                position,
                shard_id=shard_id,
                strict_identity=strict_identity,
            )
        except SampleIdentityError:
            raise
        except Exception as exc:
            if on_error == "raise":
                raise
            record = _failed_record(
                sample_id,
                position,
                error_type=type(exc).__name__,
                error_message=str(exc),
                shard_id=shard_id,
                raw=raw_result,
            )

        yield record
        position += 1

    try:
        extra_result = next(result_iterator)
    except StopIteration:
        return
    raise DiagnosticBatchError(
        "result stream contains more items than sample IDs: "
        f"{extra_result!r}"
    )


def stream_scored_samples(
    samples: Iterable[Any],
    score_fn: Callable[[Any], Any],
    *,
    map_func: Optional[Callable[..., Iterable[Any]]] = None,
    catch_errors: bool = True,
) -> Iterator[DiagnosticRecord]:
    """Score samples through ``map_func`` and stream normalized records."""

    mapper = map_func if map_func is not None else map
    worker = _ScoringWorker(score_fn, catch_errors)
    outcomes = mapper(worker, iter_sample_items(samples))
    for outcome in outcomes:
        yield _record_from_outcome(outcome)


def score_diagnostic_batch(
    samples: Iterable[Any],
    score_fn: Callable[[Any], Any],
    *,
    map_func: Optional[Callable[..., Iterable[Any]]] = None,
    catch_errors: bool = True,
) -> List[DiagnosticRecord]:
    """Collect all records from :func:`stream_scored_samples`."""

    return list(
        stream_scored_samples(
            samples,
            score_fn,
            map_func=map_func,
            catch_errors=catch_errors,
        )
    )


def score_shard(
    shard: Union[Shard, Iterable[Any]],
    score_fn: Callable[[Any], Any],
    *,
    map_func: Optional[Callable[..., Iterable[Any]]] = None,
    catch_errors: bool = True,
) -> ShardResult:
    """Score one shard and return its aligned :class:`ShardResult`."""

    if isinstance(shard, Shard):
        shard_id = shard.shard_id
        sample_items = shard.samples
    else:
        sample_items = list(iter_sample_items(shard))
        shard_id = None

    mapper = map_func if map_func is not None else map
    worker = _ScoringWorker(score_fn, catch_errors)
    outcomes = mapper(worker, sample_items)
    records = [
        _record_from_outcome(outcome, shard_id=shard_id)
        for outcome in outcomes
    ]
    return ShardResult(shard_id=shard_id, records=records)


def iter_sharded_scores(
    samples: Iterable[Any],
    score_fn: Callable[[Any], Any],
    *,
    shard_size: int,
    map_func: Optional[Callable[..., Iterable[Any]]] = None,
    catch_errors: bool = True,
) -> Iterator[DiagnosticRecord]:
    """Score contiguous shards one at a time and yield global-order records."""

    mapper = map_func if map_func is not None else map
    worker = _ScoringWorker(score_fn, catch_errors)

    for shard in chunk_samples(samples, shard_size):
        outcomes = mapper(worker, shard.samples)
        for outcome in outcomes:
            yield _record_from_outcome(outcome, shard_id=shard.shard_id)


def _record_order_key(record: DiagnosticRecord) -> Tuple[int, int, str]:
    position = record.position
    if position is None:
        return (1, 0, "")
    return (0, int(position), str(record.sample_id))


def _shard_record_iterator(shard: Any) -> Iterator[DiagnosticRecord]:
    if isinstance(shard, ShardResult):
        return iter(shard.records)
    if isinstance(shard, DiagnosticRecord):
        return iter((shard,))
    return iter(shard)


def merge_shard_results(
    shards: Iterable[Any], *, sort_by_position: bool = True
) -> Iterator[DiagnosticRecord]:
    """Merge shard records into original input-position order.

    Each shard must itself preserve item order.  The sorted merge uses one
    heap entry per shard and does not accumulate all records.
    """

    if not sort_by_position:
        for shard in shards:
            yield from _shard_record_iterator(shard)
        return

    heap: List[Tuple[Any, int, int, DiagnosticRecord, Iterator[Any]]] = []
    serial = 0

    for shard_index, shard in enumerate(shards):
        iterator = _shard_record_iterator(shard)
        try:
            record = next(iterator)
        except StopIteration:
            continue
        heapq.heappush(
            heap,
            (
                _record_order_key(record),
                shard_index,
                serial,
                record,
                iterator,
            ),
        )
        serial += 1

    while heap:
        _, shard_index, _, record, iterator = heapq.heappop(heap)
        yield record
        try:
            next_record = next(iterator)
        except StopIteration:
            continue
        heapq.heappush(
            heap,
            (
                _record_order_key(next_record),
                shard_index,
                serial,
                next_record,
                iterator,
            ),
        )
        serial += 1


merge_shards = merge_shard_results


def align_records(
    samples: Iterable[Any],
    records: Iterable[DiagnosticRecord],
    *,
    strict: bool = True,
) -> Iterator[AlignedSample]:
    """Yield input/record pairs and enforce count and ID alignment."""

    record_iterator = iter(records)

    for sample_id, value, position in iter_sample_items(samples):
        try:
            record = next(record_iterator)
        except StopIteration as exc:
            raise DiagnosticBatchError(
                f"missing result for sample {sample_id!r} at position {position}"
            ) from exc

        identity_matches = record.sample_id == sample_id
        if strict and not identity_matches:
            raise SampleIdentityError(
                f"sample {sample_id!r} at position {position} was paired "
                f"with result ID {record.sample_id!r}"
            )

        yield AlignedSample(
            sample_id=sample_id,
            position=position,
            value=value,
            record=record,
            identity_matches=identity_matches,
        )

    try:
        extra_record = next(record_iterator)
    except StopIteration:
        return
    raise DiagnosticBatchError(
        f"unexpected extra result for sample {extra_record.sample_id!r}"
    )


def check_alignment(
    samples: Iterable[Any], records: Iterable[DiagnosticRecord]
) -> AlignmentReport:
    """Consume a stream and report count, ID mismatches, and duplicate IDs."""

    expected = list(iter_sample_items(samples))
    expected_count = len(expected)
    mismatches: List[Tuple[int, Any, Any]] = []
    duplicate_ids: List[Any] = []
    seen_ids = set()
    actual_count = 0

    record_iterator = iter(records)

    for position, (sample_id, value, _) in enumerate(expected):
        try:
            record = next(record_iterator)
        except StopIteration as exc:
            raise DiagnosticBatchError(
                f"missing result for sample {sample_id!r} at position {position}"
            ) from exc

        actual_count += 1
        identity_matches = record.sample_id == sample_id
        if not identity_matches:
            mismatches.append((position, sample_id, record.sample_id))
        if sample_id in seen_ids:
            duplicate_ids.append(sample_id)
        seen_ids.add(sample_id)

    try:
        extra_record = next(record_iterator)
    except StopIteration:
        pass
    else:
        raise DiagnosticBatchError(
            f"unexpected extra result for sample {extra_record.sample_id!r}"
        )

    return AlignmentReport(
        expected_count=expected_count,
        actual_count=actual_count,
        mismatches=mismatches,
        duplicate_ids=duplicate_ids,
    )


def record_signature(record: DiagnosticRecord) -> Tuple[Any, ...]:
    """Return a comparable value tuple for item-by-item equivalence checks."""

    return (
        record.sample_id,
        record.position,
        record.log_prob,
        record.status,
        record.diagnostics,
        record.error_type,
        record.error_message,
    )
