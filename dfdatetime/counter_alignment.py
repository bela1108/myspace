"""Offline wrap-alignment layer for cyclic terminal time counters.

An old terminal export can contain two mirror time fields whose values are
free-running cyclic counters of a fixed bit width (for example a 16-bit
seconds counter that wraps every ``2 ** 16`` ticks).  When the acquisition
window crosses one wrap, decoding each field with a ordinary linear time
conversion produces a discontinuity: the samples after the wrap look like a
second, much earlier session.  This module provides an *offline alignment
layer* that is independent of the :mod:`dfdatetime` conversion API: it only
uses the Python standard library and never imports the other dfdatetime time
implementations.

The layer preserves the three pieces of metadata that a plain conversion
loses:

* the counter bit width (and therefore the modulus ``2 ** bits``);
* the sampling source (the mirror field / channel every sample came from);
* the allowed time drift (the slack used when comparing counter-derived
  spans with the trusted acquisition anchors).

Alignment procedure
-------------------

1. Each source trace is wrap-unwrapped into monotonic tick coordinates.
   The observed wrap crossings are recorded as evidence.
2. The two trusted acquisition anchors give two trusted calendar times and
   raw counter readings on every source.  Their time difference, enlarged by
   the allowed drift and anchor uncertainties, defines a *feasible interval*
   for the counter-implied anchor-to-anchor span.
3. Period (wrap-correction) choices for each source are enumerated.  A
   choice is only kept when its corrected tick delta maps into the feasible
   interval; choices without anchor evidence are rejected and the rejection
   reason is retained.
4. Joint choices over the two mirror sources form traceable candidates.
   Candidates are ranked by anchor residual (tightest evidence first), then
   by the number of unsupported extra periods.  The report lists every
   candidate with its evidence chain; only the first (highest-ranked)
   candidate is materialized into the sorted calendar timeline.
5. When no joint candidate survives, the case is reported as contradictory
   with the per-source rejection evidence and an empty timeline.

The module can be used as a library (see :func:`align_case`) or as a command
line report generator (``python -m dfdatetime.counter_alignment --help``).
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import math
import pathlib
import sys
from collections.abc import Mapping, Sequence
from typing import Any

SCHEMA_VERSION = "counter-alignment/1"

STATUS_UNIQUE = "unique"
STATUS_MULTIPLE = "multiple"
STATUS_CONTRADICTORY = "contradictory"

_STATUS_LABELS = {
    STATUS_UNIQUE: "unique wrap explanation",
    STATUS_MULTIPLE: "multiple explanations",
    STATUS_CONTRADICTORY: "contradictory evidence",
}

_FLOAT_EPSILON = 1e-9


def _format_clock_time(value: float) -> str:
    """Format an absolute POSIX time with millisecond precision."""
    return f"{value:.3f}"


def _quantize_seconds(value: float) -> float:
    """Round second-valued quantities to microsecond precision.

    Absolute epoch times are large floats, so subtracting two anchors can
    leave rounding noise (for example 0.8 - 1700000100.0 + 1700000100.0).
    Microsecond quantization keeps reports auditable without affecting the
    second-level drift decisions.
    """
    return round(float(value), 6)


class CounterAlignmentError(ValueError):
    """Raised when a counter alignment case or report request is invalid."""


@dataclasses.dataclass(frozen=True)
class CounterSample:
    """One raw cyclic counter reading from a sampling source.

    Attributes:
        seq: Acquisition order of the sample within its source.  The value
            is preserved on every decoded timeline event.
        counter: Raw masked counter value in ``[0, 2 ** bits)``.
    """

    seq: int
    counter: int


@dataclasses.dataclass(frozen=True)
class CounterSource:
    """A cyclic counter mirror field.

    Attributes:
        source_id: Stable identifier of the sampling source / mirror field.
        bits: Counter bit width.  The modulus is ``2 ** bits`` and is
            preserved through unwrapping and reporting.
        tick_seconds: Nominal duration of one counter tick in seconds.
        samples: Ordered raw samples exported from this source.
    """

    source_id: str
    bits: int
    tick_seconds: float
    samples: tuple[CounterSample, ...]

    @property
    def modulus(self) -> int:
        """Number of distinct raw counter values (the wrap period)."""
        return 1 << self.bits


@dataclasses.dataclass(frozen=True)
class TrustedAnchor:
    """A trusted acquisition anchor.

    An anchor pairs a trusted calendar time (POSIX seconds as a plain
    number, keeping the layer independent of the dfdatetime conversion API)
    with the raw counter readings observed on each mirror source at that
    moment.

    Attributes:
        anchor_id: Stable identifier used in evidence chains.
        time_seconds: Trusted calendar time in POSIX seconds.
        readings: Mapping of ``source_id`` to the raw counter reading.
        uncertainty_seconds: Optional one-sided time uncertainty of the
            trusted timestamp; added to the drift budget.
    """

    anchor_id: str
    time_seconds: float
    readings: Mapping[str, int]
    uncertainty_seconds: float = 0.0


@dataclasses.dataclass(frozen=True)
class AlignmentCase:
    """A complete offline alignment input: two mirrors and two anchors."""

    case_id: str
    title: str
    drift_tolerance_seconds: float
    anchors: tuple[TrustedAnchor, ...]
    sources: tuple[CounterSource, ...]
    description: str = ""


@dataclasses.dataclass(frozen=True)
class WrapEvent:
    """Evidence that the cyclic counter crossed its modulus boundary."""

    wrap_index: int
    from_seq: int
    to_seq: int
    raw_before: int
    raw_after: int
    forward_delta_ticks: int
    modulus: int


@dataclasses.dataclass(frozen=True)
class CounterTrace:
    """Wrap-unwrapped trace for one source."""

    source: CounterSource
    modulus: int
    unwrapped_ticks: tuple[int, ...]
    wrap_events: tuple[WrapEvent, ...]
    span_ticks: int
    endpoint_correction: int


@dataclasses.dataclass(frozen=True)
class FeasibleInterval:
    """Feasible interval for the counter-implied anchor-to-anchor span."""

    start_anchor_id: str
    end_anchor_id: str
    start_time_seconds: float
    end_time_seconds: float
    trusted_span_seconds: float
    drift_budget_seconds: float
    lower_span_seconds: float
    upper_span_seconds: float


@dataclasses.dataclass(frozen=True)
class PeriodHypothesis:
    """One enumerated wrap-correction (period) choice for one source."""

    source_id: str
    wrap_choice: int
    corrected_delta_ticks: int
    implied_span_seconds: float
    residual_seconds: float
    feasible: bool
    structural_wrap_choice: int
    matches_witnessed_trace: bool
    extra_periods: int
    rejection_reason: str | None


@dataclasses.dataclass(frozen=True)
class SourceAlignment:
    """Per-source trace evidence and period-hypothesis classification."""

    source_id: str
    bits: int
    modulus: int
    tick_seconds: float
    trace: CounterTrace
    feasible_hypotheses: tuple[PeriodHypothesis, ...]
    rejected_hypotheses: tuple[PeriodHypothesis, ...]


@dataclasses.dataclass(frozen=True)
class TimelineEvent:
    """One decoded sample placed on the shared calendar timeline."""

    time_seconds: float
    source_id: str
    source_bits: int
    seq: int
    raw_counter: int
    unwrapped_ticks: int
    decoded_ticks: int
    wrap_crossing: bool
    wrap_event_id: int | None


@dataclasses.dataclass(frozen=True)
class AlignmentCandidate:
    """A traceable joint wrap explanation for all mirror sources."""

    candidate_id: str
    rank: int
    choices: Mapping[str, int]
    total_abs_residual_seconds: float
    max_abs_residual_seconds: float
    extra_periods: int
    evidence: tuple[str, ...]
    events: tuple[TimelineEvent, ...]


@dataclasses.dataclass(frozen=True)
class AlignmentReport:
    """Full alignment result: candidates, evidence and the chosen timeline."""

    schema_version: str
    case_id: str
    title: str
    status: str
    drift_tolerance_seconds: float
    input_case: AlignmentCase
    feasible_interval: FeasibleInterval
    source_alignments: tuple[SourceAlignment, ...]
    candidates: tuple[AlignmentCandidate, ...]
    timeline: tuple[TimelineEvent, ...]
    timeline_candidate_id: str | None
    timeline_summary: Mapping[str, Any]
    contradiction_reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of the report."""
        return dataclasses.asdict(self)


def _as_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise CounterAlignmentError(f"Field {field_name!r} must be an integer")
    return value


def _as_float(value: Any, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise CounterAlignmentError(f"Field {field_name!r} must be a number")
    result = float(value)
    if not math.isfinite(result):
        raise CounterAlignmentError(f"Field {field_name!r} must be finite")
    return result


def _as_text(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CounterAlignmentError(f"Field {field_name!r} must be a non-empty string")
    return value


def counter_source_from_dict(data: Mapping[str, Any]) -> CounterSource:
    """Parse a :class:`CounterSource` from a JSON-friendly mapping."""
    source_id = _as_text(data.get("source_id"), "source_id")
    bits = _as_int(data.get("bits"), f"sources[{source_id}].bits")
    if not 1 <= bits <= 64:
        raise CounterAlignmentError(
            f"Source {source_id!r}: bits must be in [1, 64], got {bits}"
        )
    tick_seconds = _as_float(
        data.get("tick_seconds"), f"sources[{source_id}].tick_seconds"
    )
    if tick_seconds <= 0.0:
        raise CounterAlignmentError(
            f"Source {source_id!r}: tick_seconds must be positive, got {tick_seconds}"
        )
    raw_samples = data.get("samples")
    if not isinstance(raw_samples, Sequence) or isinstance(raw_samples, (str, bytes)):
        raise CounterAlignmentError(f"Source {source_id!r}: samples must be a list")
    samples: list[CounterSample] = []
    seen_seqs: set[int] = set()
    modulus = 1 << bits
    for index, raw_sample in enumerate(raw_samples):
        if not isinstance(raw_sample, Mapping):
            raise CounterAlignmentError(
                f"Source {source_id!r}: sample #{index} must be an object"
            )
        seq = _as_int(
            raw_sample.get("seq"), f"sources[{source_id}].samples[{index}].seq"
        )
        counter = _as_int(
            raw_sample.get("counter"),
            f"sources[{source_id}].samples[{index}].counter",
        )
        if seq in seen_seqs:
            raise CounterAlignmentError(
                f"Source {source_id!r}: duplicate sample seq {seq}"
            )
        seen_seqs.add(seq)
        if not 0 <= counter < modulus:
            raise CounterAlignmentError(
                f"Source {source_id!r}: counter {counter} outside [0, {modulus - 1}]"
            )
        samples.append(CounterSample(seq=seq, counter=counter))
    if not samples:
        raise CounterAlignmentError(f"Source {source_id!r}: samples must not be empty")
    return CounterSource(
        source_id=source_id,
        bits=bits,
        tick_seconds=tick_seconds,
        samples=tuple(samples),
    )


def trusted_anchor_from_dict(data: Mapping[str, Any], index: int) -> TrustedAnchor:
    """Parse a :class:`TrustedAnchor` from a JSON-friendly mapping."""
    anchor_id = _as_text(data.get("anchor_id"), f"anchors[{index}].anchor_id")
    time_seconds = _as_float(data.get("time_seconds"), f"anchors[{index}].time_seconds")
    uncertainty = _as_float(
        data.get("uncertainty_seconds", 0.0),
        f"anchors[{index}].uncertainty_seconds",
    )
    if uncertainty < 0.0:
        raise CounterAlignmentError(
            f"Anchor {anchor_id!r}: uncertainty_seconds must be non-negative"
        )
    raw_readings = data.get("readings")
    if not isinstance(raw_readings, Mapping) or not raw_readings:
        raise CounterAlignmentError(
            f"Anchor {anchor_id!r}: readings must be a non-empty object of source counters"
        )
    readings: dict[str, int] = {}
    for source_id, counter in raw_readings.items():
        readings[str(source_id)] = _as_int(
            counter, f"anchors[{index}].readings[{source_id}]"
        )
    return TrustedAnchor(
        anchor_id=anchor_id,
        time_seconds=time_seconds,
        readings=readings,
        uncertainty_seconds=uncertainty,
    )


def case_from_dict(data: Mapping[str, Any]) -> AlignmentCase:
    """Parse an :class:`AlignmentCase` from a mapping.

    Accepts either a flat case document or a fixture wrapper of the form
    ``{"case": {...}, "expect": {...}}``.
    """
    if not isinstance(data, Mapping):
        raise CounterAlignmentError("Case document must be a JSON object")
    case_data = data.get("case")
    if isinstance(case_data, Mapping):
        data = case_data

    case_id = _as_text(data.get("case_id"), "case_id")
    title = _as_text(data.get("title", case_id), "title")
    drift = _as_float(data.get("drift_tolerance_seconds"), "drift_tolerance_seconds")
    if drift < 0.0:
        raise CounterAlignmentError(
            f"Case {case_id!r}: drift_tolerance_seconds must be non-negative"
        )

    raw_anchors = data.get("anchors")
    if not isinstance(raw_anchors, Sequence) or isinstance(raw_anchors, (str, bytes)):
        raise CounterAlignmentError("Case {case_id!r}: anchors must be a list")
    anchors = tuple(
        trusted_anchor_from_dict(anchor_data, index)
        for index, anchor_data in enumerate(raw_anchors)
        if isinstance(anchor_data, Mapping)
    )
    if len(anchors) != len(raw_anchors):
        raise CounterAlignmentError(f"Case {case_id!r}: every anchor must be an object")
    if len(anchors) != 2:
        raise CounterAlignmentError(
            f"Case {case_id!r}: exactly two trusted acquisition anchors are required, "
            f"got {len(anchors)}"
        )

    raw_sources = data.get("sources")
    if not isinstance(raw_sources, Sequence) or isinstance(raw_sources, (str, bytes)):
        raise CounterAlignmentError(f"Case {case_id!r}: sources must be a list")
    sources = tuple(
        counter_source_from_dict(source_data)
        for source_data in raw_sources
        if isinstance(source_data, Mapping)
    )
    if len(sources) != len(raw_sources) or len(sources) < 2:
        raise CounterAlignmentError(
            f"Case {case_id!r}: at least two mirror sources are required"
        )

    source_ids = {source.source_id for source in sources}
    if len(source_ids) != len(sources):
        raise CounterAlignmentError(
            f"Case {case_id!r}: source_id values must be unique"
        )

    ordered_anchors = sorted(anchors, key=lambda anchor: anchor.time_seconds)
    if ordered_anchors[0].time_seconds == ordered_anchors[1].time_seconds:
        raise CounterAlignmentError(
            f"Case {case_id!r}: the two anchors must have distinct trusted times"
        )
    for anchor in anchors:
        unknown = set(anchor.readings) - source_ids
        if unknown:
            raise CounterAlignmentError(
                f"Case {case_id!r}: anchor {anchor.anchor_id!r} references unknown "
                f"source(s): {sorted(unknown)}"
            )
        for source in sources:
            if source.source_id not in anchor.readings:
                raise CounterAlignmentError(
                    f"Case {case_id!r}: anchor {anchor.anchor_id!r} has no reading "
                    f"for source {source.source_id!r}"
                )
            counter = anchor.readings[source.source_id]
            if not 0 <= counter < source.modulus:
                raise CounterAlignmentError(
                    f"Case {case_id!r}: anchor {anchor.anchor_id!r} reading {counter} "
                    f"for source {source.source_id!r} outside [0, {source.modulus - 1}]"
                )

    description = data.get("description", "")
    if not isinstance(description, str):
        raise CounterAlignmentError(f"Case {case_id!r}: description must be a string")

    return AlignmentCase(
        case_id=case_id,
        title=title,
        drift_tolerance_seconds=drift,
        anchors=anchors,
        sources=sources,
        description=description,
    )


def load_case(path: str | pathlib.Path) -> AlignmentCase:
    """Load and parse an alignment case from a JSON file."""
    case_path = pathlib.Path(path)
    try:
        document = json.loads(case_path.read_text(encoding="utf-8"))
    except OSError as exception:
        raise CounterAlignmentError(
            f"Unable to read case file {case_path}: {exception}"
        ) from exception
    except json.JSONDecodeError as exception:
        raise CounterAlignmentError(
            f"Invalid JSON in {case_path}: {exception}"
        ) from exception
    return case_from_dict(document)


def build_trace(source: CounterSource) -> CounterTrace:
    """Wrap-unwrap one source's raw sample sequence into monotonic ticks.

    The forward cyclic step between two consecutive raw readings is the
    modular difference ``(current - previous) mod modulus``.  A raw
    backward jump records a witnessed modulus crossing (a wrap event).
    """
    modulus = source.modulus
    raw_counters = [sample.counter for sample in source.samples]

    unwrapped: list[int] = [raw_counters[0]]
    wrap_events: list[WrapEvent] = []
    wrap_index = 0

    for index in range(1, len(raw_counters)):
        previous = raw_counters[index - 1]
        current = raw_counters[index]
        forward_delta = (current - previous) % modulus
        unwrapped.append(unwrapped[-1] + forward_delta)

        if current < previous:
            wrap_index += 1
            wrap_events.append(
                WrapEvent(
                    wrap_index=wrap_index,
                    from_seq=source.samples[index - 1].seq,
                    to_seq=source.samples[index].seq,
                    raw_before=previous,
                    raw_after=current,
                    forward_delta_ticks=forward_delta,
                    modulus=modulus,
                )
            )

    span_ticks = unwrapped[-1] - unwrapped[0]
    signed_endpoint_delta = raw_counters[-1] - raw_counters[0]
    correction_numerator = span_ticks - signed_endpoint_delta
    if correction_numerator % modulus != 0:
        raise CounterAlignmentError(
            f"Source {source.source_id!r}: internal wrap arithmetic is inconsistent"
        )
    endpoint_correction = correction_numerator // modulus

    return CounterTrace(
        source=source,
        modulus=modulus,
        unwrapped_ticks=tuple(unwrapped),
        wrap_events=tuple(wrap_events),
        span_ticks=span_ticks,
        endpoint_correction=endpoint_correction,
    )


def compute_feasible_interval(
    case: AlignmentCase, start_anchor: TrustedAnchor, end_anchor: TrustedAnchor
) -> FeasibleInterval:
    """Compute the anchor-derived feasible interval for the span.

    The trusted span is the difference of the two trusted calendar times.
    The drift budget is the case's allowed time drift plus both anchor
    uncertainties.  The interval is expressed in seconds of counter-implied
    elapsed time.
    """
    trusted_span = end_anchor.time_seconds - start_anchor.time_seconds
    budget = (
        case.drift_tolerance_seconds
        + start_anchor.uncertainty_seconds
        + end_anchor.uncertainty_seconds
    )
    return FeasibleInterval(
        start_anchor_id=start_anchor.anchor_id,
        end_anchor_id=end_anchor.anchor_id,
        start_time_seconds=start_anchor.time_seconds,
        end_time_seconds=end_anchor.time_seconds,
        trusted_span_seconds=_quantize_seconds(trusted_span),
        drift_budget_seconds=_quantize_seconds(budget),
        lower_span_seconds=_quantize_seconds(max(0.0, trusted_span - budget)),
        upper_span_seconds=_quantize_seconds(trusted_span + budget),
    )


def _hypothesis_for_choice(
    source: CounterSource,
    trace: CounterTrace,
    interval: FeasibleInterval,
    wrap_choice: int,
    start_reading: int,
    end_reading: int,
) -> PeriodHypothesis:
    """Evaluate one wrap-correction choice against the feasible interval."""
    modulus = source.modulus
    signed_delta = end_reading - start_reading
    corrected_delta = signed_delta + wrap_choice * modulus
    implied_span = corrected_delta * source.tick_seconds
    residual = implied_span - interval.trusted_span_seconds

    matches_trace = corrected_delta == trace.span_ticks
    extra_periods = 0
    if corrected_delta > trace.span_ticks:
        excess = corrected_delta - trace.span_ticks
        if excess % modulus == 0:
            extra_periods = excess // modulus

    rejection_reason: str | None = None
    feasible = corrected_delta > 0 and (
        interval.lower_span_seconds - _FLOAT_EPSILON
        <= implied_span
        <= interval.upper_span_seconds + _FLOAT_EPSILON
    )
    if not feasible:
        if corrected_delta <= 0:
            rejection_reason = (
                f"wrap choice w={wrap_choice} gives non-positive corrected delta "
                f"({corrected_delta} ticks); a forward counter cannot run backward"
            )
        else:
            rejection_reason = (
                f"implied span {implied_span:.6g}s outside feasible interval "
                f"[{interval.lower_span_seconds:.6g}, {interval.upper_span_seconds:.6g}] "
                f"(residual {residual:+.6g}s vs trusted span {interval.trusted_span_seconds:.6g}s)"
            )

    return PeriodHypothesis(
        source_id=source.source_id,
        wrap_choice=wrap_choice,
        corrected_delta_ticks=corrected_delta,
        implied_span_seconds=_quantize_seconds(implied_span),
        residual_seconds=_quantize_seconds(residual),
        feasible=feasible,
        structural_wrap_choice=trace.endpoint_correction,
        matches_witnessed_trace=matches_trace,
        extra_periods=extra_periods,
        rejection_reason=rejection_reason,
    )


def analyze_source(
    source: CounterSource,
    case: AlignmentCase,
    interval: FeasibleInterval,
    start_anchor: TrustedAnchor,
    end_anchor: TrustedAnchor,
) -> SourceAlignment:
    """Enumerate and classify period choices for one mirror source."""
    trace = build_trace(source)
    start_reading = start_anchor.readings[source.source_id]
    end_reading = end_anchor.readings[source.source_id]
    modulus = source.modulus
    signed_delta = end_reading - start_reading

    tick_lower = interval.lower_span_seconds / source.tick_seconds
    tick_upper = interval.upper_span_seconds / source.tick_seconds
    interval_low_choice = math.ceil(
        (tick_lower - signed_delta) / modulus - _FLOAT_EPSILON
    )
    interval_high_choice = math.floor(
        (tick_upper - signed_delta) / modulus + _FLOAT_EPSILON
    )

    choices: set[int] = set(range(interval_low_choice, interval_high_choice + 1))
    # Always evaluate the structurally witnessed correction and its immediate
    # neighbors so rejected explanations remain traceable.
    choices.update(
        {
            trace.endpoint_correction - 1,
            trace.endpoint_correction,
            trace.endpoint_correction + 1,
        }
    )

    hypotheses = [
        _hypothesis_for_choice(
            source,
            trace,
            interval,
            choice,
            start_reading,
            end_reading,
        )
        for choice in sorted(choices)
    ]
    feasible = tuple(
        sorted(
            (hypothesis for hypothesis in hypotheses if hypothesis.feasible),
            key=lambda item: (abs(item.residual_seconds), item.wrap_choice),
        )
    )
    rejected = tuple(
        sorted(
            (hypothesis for hypothesis in hypotheses if not hypothesis.feasible),
            key=lambda item: item.wrap_choice,
        )
    )
    return SourceAlignment(
        source_id=source.source_id,
        bits=source.bits,
        modulus=modulus,
        tick_seconds=source.tick_seconds,
        trace=trace,
        feasible_hypotheses=feasible,
        rejected_hypotheses=rejected,
    )


def _build_events(
    case: AlignmentCase,
    source: CounterSource,
    alignment: SourceAlignment,
    hypothesis: PeriodHypothesis,
    interval: FeasibleInterval,
) -> tuple[TimelineEvent, ...]:
    """Decode one candidate's events for a single source."

    The witnessed trace supplies relative tick positions with the observed
    wrap removed.  A period choice differing from the structurally witnessed
    correction places the whole trace at an alternative cycle offset by the
    corresponding number of modulus periods; the resulting anchor residual is
    recorded on the hypothesis and used for ranking.
    """
    trace = alignment.trace
    shift_ticks = (
        hypothesis.wrap_choice - hypothesis.structural_wrap_choice
    ) * alignment.modulus
    wrap_targets = {event.to_seq: event for event in trace.wrap_events}

    events: list[TimelineEvent] = []
    for index, sample in enumerate(source.samples):
        relative_ticks = trace.unwrapped_ticks[index] - trace.unwrapped_ticks[0]
        decoded_ticks = relative_ticks + shift_ticks
        wrap_event = wrap_targets.get(sample.seq)
        events.append(
            TimelineEvent(
                time_seconds=_quantize_seconds(
                    interval.start_time_seconds + decoded_ticks * source.tick_seconds
                ),
                source_id=source.source_id,
                source_bits=source.bits,
                seq=sample.seq,
                raw_counter=sample.counter,
                unwrapped_ticks=trace.unwrapped_ticks[index],
                decoded_ticks=decoded_ticks,
                wrap_crossing=wrap_event is not None,
                wrap_event_id=wrap_event.wrap_index if wrap_event else None,
            )
        )
    return tuple(events)


def _candidate_evidence(
    case: AlignmentCase,
    interval: FeasibleInterval,
    alignments: Mapping[str, SourceAlignment],
    choices: Mapping[str, int],
) -> tuple[str, ...]:
    """Build the human-auditable evidence chain for one candidate."""
    evidence: list[str] = [
        "trusted anchors: "
        f"{interval.start_anchor_id} t={_format_clock_time(interval.start_time_seconds)}s -> "
        f"{interval.end_anchor_id} t={_format_clock_time(interval.end_time_seconds)}s; "
        f"trusted span {interval.trusted_span_seconds:.6g}s; "
        f"drift budget {interval.drift_budget_seconds:.6g}s; "
        f"feasible span interval [{interval.lower_span_seconds:.6g}, "
        f"{interval.upper_span_seconds:.6g}] seconds"
    ]
    for source in case.sources:
        alignment = alignments[source.source_id]
        choice = choices[source.source_id]
        hypothesis = next(
            item for item in alignment.feasible_hypotheses if item.wrap_choice == choice
        )
        start_anchor = next(
            anchor
            for anchor in case.anchors
            if anchor.anchor_id == interval.start_anchor_id
        )
        end_anchor = next(
            anchor
            for anchor in case.anchors
            if anchor.anchor_id == interval.end_anchor_id
        )
        start_reading = start_anchor.readings[source.source_id]
        end_reading = end_anchor.readings[source.source_id]
        evidence.append(
            f"source {source.source_id!r}: {source.bits}-bit counter "
            f"(modulus {alignment.modulus}), tick {source.tick_seconds:.6g}s; "
            f"anchor readings raw {start_reading} -> {end_reading}; "
            f"period choice w={choice} corrects the signed delta to "
            f"{hypothesis.corrected_delta_ticks} ticks = "
            f"{hypothesis.implied_span_seconds:.6g}s "
            f"(residual {hypothesis.residual_seconds:+.6g}s); "
            f"the sample trace witnesses {len(alignment.trace.wrap_events)} "
            f"wrap event(s) with structural correction w="
            f"{alignment.trace.endpoint_correction}"
        )
        for wrap_event in alignment.trace.wrap_events:
            evidence.append(
                f"source {source.source_id!r} wrap #{wrap_event.wrap_index}: "
                f"seq {wrap_event.from_seq} -> {wrap_event.to_seq}, raw "
                f"{wrap_event.raw_before} -> {wrap_event.raw_after} across "
                f"modulus {wrap_event.modulus} (forward step "
                f"{wrap_event.forward_delta_ticks} ticks)"
            )
    return tuple(evidence)


def align_case(case: AlignmentCase) -> AlignmentReport:
    """Align the two mirror counters and produce a traceable report.

    The report contains every evidence-backed candidate; the sorted
    timeline only contains the events of the highest-ranked candidate.
    """
    ordered_anchors = sorted(case.anchors, key=lambda anchor: anchor.time_seconds)
    start_anchor, end_anchor = ordered_anchors[0], ordered_anchors[1]
    interval = compute_feasible_interval(case, start_anchor, end_anchor)

    source_alignments = tuple(
        analyze_source(source, case, interval, start_anchor, end_anchor)
        for source in case.sources
    )
    alignment_by_id = {item.source_id: item for item in source_alignments}
    source_by_id = {source.source_id: source for source in case.sources}

    choice_lists = [
        tuple(hypothesis.wrap_choice for hypothesis in alignment.feasible_hypotheses)
        for alignment in source_alignments
    ]

    drafts: list[dict[str, Any]] = []
    if all(choice_lists):

        def _enumerate(index: int, choices: dict[str, int]) -> None:
            if index == len(source_alignments):
                total_residual = 0.0
                max_residual = 0.0
                extra_periods = 0
                events: list[TimelineEvent] = []
                for alignment in source_alignments:
                    choice = choices[alignment.source_id]
                    hypothesis = next(
                        item
                        for item in alignment.feasible_hypotheses
                        if item.wrap_choice == choice
                    )
                    source = source_by_id[alignment.source_id]
                    events.extend(
                        _build_events(case, source, alignment, hypothesis, interval)
                    )
                    total_residual += abs(hypothesis.residual_seconds)
                    max_residual = max(max_residual, abs(hypothesis.residual_seconds))
                    extra_periods += hypothesis.extra_periods
                drafts.append(
                    {
                        "choices": dict(choices),
                        "total_residual": total_residual,
                        "max_residual": max_residual,
                        "extra_periods": extra_periods,
                        "events": tuple(events),
                    }
                )
                return
            alignment = source_alignments[index]
            for choice in choice_lists[index]:
                choices[alignment.source_id] = choice
                _enumerate(index + 1, choices)
                del choices[alignment.source_id]

        _enumerate(0, {})

    drafts.sort(
        key=lambda draft: (
            draft["total_residual"],
            draft["max_residual"],
            draft["extra_periods"],
            tuple(draft["choices"][item.source_id] for item in source_alignments),
        )
    )

    candidates: list[AlignmentCandidate] = []
    for rank, draft in enumerate(drafts, start=1):
        candidate_id = f"C{rank}"
        candidates.append(
            AlignmentCandidate(
                candidate_id=candidate_id,
                rank=rank,
                choices=dict(draft["choices"]),
                total_abs_residual_seconds=_quantize_seconds(draft["total_residual"]),
                max_abs_residual_seconds=_quantize_seconds(draft["max_residual"]),
                extra_periods=draft["extra_periods"],
                evidence=_candidate_evidence(
                    case, interval, alignment_by_id, draft["choices"]
                ),
                events=draft["events"],
            )
        )

    if len(candidates) == 1:
        status = STATUS_UNIQUE
    elif len(candidates) > 1:
        status = STATUS_MULTIPLE
    else:
        status = STATUS_CONTRADICTORY

    contradiction_reasons: list[str] = []
    if status == STATUS_CONTRADICTORY:
        for alignment in source_alignments:
            if not alignment.feasible_hypotheses:
                rejected = alignment.rejected_hypotheses
                witnessed = next(
                    (
                        item
                        for item in rejected
                        if item.wrap_choice == alignment.trace.endpoint_correction
                    ),
                    None,
                )
                detail = (
                    witnessed.rejection_reason
                    if witnessed is not None and witnessed.rejection_reason
                    else "no period choice falls inside the feasible interval"
                )
                contradiction_reasons.append(
                    f"source {alignment.source_id!r}: {detail}"
                )
        contradiction_reasons.append(
            "No joint wrap explanation satisfies the two trusted anchors within "
            f"the allowed drift budget of {case.drift_tolerance_seconds:.6g}s"
        )

    timeline: tuple[TimelineEvent, ...] = ()
    timeline_candidate_id: str | None = None
    timeline_summary: dict[str, Any] = {
        "event_count": 0,
        "source_counts": {},
        "wrap_crossing_count": 0,
        "start_time_seconds": None,
        "end_time_seconds": None,
        "candidate_id": None,
    }
    if candidates:
        chosen = candidates[0]
        timeline = tuple(
            sorted(
                chosen.events,
                key=lambda event: (
                    event.time_seconds,
                    event.source_id,
                    event.seq,
                ),
            )
        )
        timeline_candidate_id = chosen.candidate_id
        source_counts: dict[str, int] = {}
        wrap_count = 0
        for event in timeline:
            source_counts[event.source_id] = source_counts.get(event.source_id, 0) + 1
            if event.wrap_crossing:
                wrap_count += 1
        timeline_summary = {
            "event_count": len(timeline),
            "source_counts": source_counts,
            "wrap_crossing_count": wrap_count,
            "start_time_seconds": timeline[0].time_seconds if timeline else None,
            "end_time_seconds": timeline[-1].time_seconds if timeline else None,
            "candidate_id": timeline_candidate_id,
        }

    return AlignmentReport(
        schema_version=SCHEMA_VERSION,
        case_id=case.case_id,
        title=case.title,
        status=status,
        drift_tolerance_seconds=case.drift_tolerance_seconds,
        input_case=case,
        feasible_interval=interval,
        source_alignments=source_alignments,
        candidates=tuple(candidates),
        timeline=timeline,
        timeline_candidate_id=timeline_candidate_id,
        timeline_summary=timeline_summary,
        contradiction_reasons=tuple(contradiction_reasons),
    )


def render_text_report(report: AlignmentReport) -> str:
    """Render a concise human-readable traceable report."""
    lines: list[str] = []
    lines.append(f"=== Counter alignment report: {report.case_id} ({report.title}) ===")
    lines.append(
        f"Status: {report.status} - {_STATUS_LABELS.get(report.status, report.status)}"
    )
    interval = report.feasible_interval
    lines.append(
        "Feasible interval: "
        f"trusted span {interval.trusted_span_seconds:.6g}s between "
        f"{interval.start_anchor_id} and {interval.end_anchor_id}; "
        f"drift budget {interval.drift_budget_seconds:.6g}s; "
        f"allowed counter span [{interval.lower_span_seconds:.6g}, "
        f"{interval.upper_span_seconds:.6g}]s"
    )
    for alignment in report.source_alignments:
        trace = alignment.trace
        wrap_summary = (
            ", ".join(
                f"#{event.wrap_index} {event.raw_before}->{event.raw_after} at seq "
                f"{event.from_seq}->{event.to_seq}"
                for event in trace.wrap_events
            )
            or "none"
        )
        lines.append(
            f"Source {alignment.source_id}: {alignment.bits}-bit "
            f"(modulus {alignment.modulus}), tick {alignment.tick_seconds:.6g}s, "
            f"{len(trace.source.samples)} samples, unwrapped span "
            f"{trace.span_ticks} ticks, witnessed wraps: {wrap_summary}"
        )
        feasible = (
            ", ".join(
                f"w={item.wrap_choice} (span {item.implied_span_seconds:.6g}s, "
                f"residual {item.residual_seconds:+.6g}s)"
                for item in alignment.feasible_hypotheses
            )
            or "none"
        )
        lines.append(f"  evidence-backed period choices: {feasible}")
        for item in alignment.rejected_hypotheses:
            lines.append(f"  rejected w={item.wrap_choice}: {item.rejection_reason}")
    lines.append(f"Candidates: {len(report.candidates)}")
    for candidate in report.candidates:
        choices = ", ".join(
            f"{source_id}=w{choice}" for source_id, choice in candidate.choices.items()
        )
        lines.append(
            f"  [{candidate.candidate_id}] rank {candidate.rank}: {choices}; "
            f"total residual {candidate.total_abs_residual_seconds:.6g}s, "
            f"max residual {candidate.max_abs_residual_seconds:.6g}s, "
            f"extra periods {candidate.extra_periods}, events {len(candidate.events)}"
        )
        for evidence_line in candidate.evidence:
            lines.append(f"      evidence: {evidence_line}")
    if report.timeline:
        summary = report.timeline_summary
        lines.append(
            f"Sorted timeline (only {report.timeline_candidate_id} enters): "
            f"{summary['event_count']} events, sources {summary['source_counts']}, "
            f"wrap crossings {summary['wrap_crossing_count']}, "
            f"range [{_format_clock_time(summary['start_time_seconds'])}, "
            f"{_format_clock_time(summary['end_time_seconds'])}]s"
        )
        for event in report.timeline:
            marker = " [WRAP]" if event.wrap_crossing else ""
            lines.append(
                f"  t={_format_clock_time(event.time_seconds)}s {event.source_id} "
                f"seq={event.seq} "
                f"raw={event.raw_counter} bits={event.source_bits}{marker}"
            )
    else:
        lines.append("Sorted timeline: empty (no evidence-backed candidate)")
    for reason in report.contradiction_reasons:
        lines.append(f"Contradiction: {reason}")
    return "\n".join(lines)


def default_fixtures_dir() -> pathlib.Path:
    """Return the bundled directory of canonical three-input fixtures."""
    return (
        pathlib.Path(__file__).resolve().parent.parent
        / "tests"
        / "fixtures"
        / "counter_alignment"
    )


def write_report_json(report: AlignmentReport, output_path: str | pathlib.Path) -> None:
    """Write a report as pretty JSON."""
    output = pathlib.Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(report.to_dict(), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def build_argument_parser() -> argparse.ArgumentParser:
    """Build the command line argument parser."""
    parser = argparse.ArgumentParser(
        prog="python -m dfdatetime.counter_alignment",
        description="Offline cyclic-counter wrap alignment with traceable candidates.",
    )
    parser.add_argument(
        "--input",
        help="Path to a single case JSON document (flat or {case, expect} wrapper).",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Process every *.json fixture in the cases directory.",
    )
    parser.add_argument(
        "--cases-dir",
        default=None,
        help="Directory of case JSON files for --all (default: bundled fixtures).",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Write the single-case JSON report to this path.",
    )
    parser.add_argument(
        "--output-dir",
        default=None,
        help="Directory for per-case JSON reports and the combined report (--all).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the single-case report as JSON to stdout instead of text.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Return exit code 1 when a case has no feasible candidate.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Command line entry point."""
    parser = build_argument_parser()
    args = parser.parse_args(argv)

    if args.input:
        try:
            case = load_case(args.input)
            report = align_case(case)
        except CounterAlignmentError as exception:
            print(f"error: {exception}", file=sys.stderr)
            return 2
        if args.output:
            write_report_json(report, args.output)
        if args.json:
            print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
        else:
            print(render_text_report(report))
            if args.output:
                print(f"JSON report written to {args.output}")
        if args.strict and report.status == STATUS_CONTRADICTORY:
            return 1
        return 0

    cases_dir = (
        pathlib.Path(args.cases_dir) if args.cases_dir else default_fixtures_dir()
    )
    if not cases_dir.is_dir():
        print(f"error: cases directory not found: {cases_dir}", file=sys.stderr)
        return 2
    case_paths = sorted(cases_dir.glob("*.json"))
    if not case_paths:
        print(f"error: no *.json cases found in {cases_dir}", file=sys.stderr)
        return 2

    reports: list[tuple[pathlib.Path, AlignmentReport]] = []
    for case_path in case_paths:
        try:
            case = load_case(case_path)
            report = align_case(case)
        except CounterAlignmentError as exception:
            print(f"error while processing {case_path}: {exception}", file=sys.stderr)
            return 2
        reports.append((case_path, report))
        print(render_text_report(report))
        print()

    if args.output_dir:
        output_dir = pathlib.Path(args.output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        combined: list[dict[str, Any]] = []
        for _, report in reports:
            report_path = output_dir / f"{report.case_id}.report.json"
            write_report_json(report, report_path)
            combined.append(report.to_dict())
        combined_path = output_dir / "counter_alignment_reports.json"
        combined_path.write_text(
            json.dumps(combined, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        print(f"Wrote {len(reports)} traceable report(s) to {output_dir}")
        print(f"Combined report: {combined_path}")

    if args.strict and any(
        report.status == STATUS_CONTRADICTORY for _, report in reports
    ):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
