from __future__ import annotations

import csv
import io
import math
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from fractions import Fraction
from typing import TYPE_CHECKING, Any

from dissect.etl.exceptions import TimestampPrecisionError
from dissect.etl.headers.logfile import ReservedFlags

if TYPE_CHECKING:
    from collections.abc import Iterable

    from dissect.etl.headers.logfile import LogfileHeader

FILETIME_TICKS_PER_SECOND = 10_000_000
NANOSECONDS_PER_FILETIME_TICK = 100
NANOSECONDS_PER_MICROSECOND = 1_000
NANOSECONDS_PER_SECOND = 1_000_000_000
UNIX_EPOCH_OFFSET_SECONDS = 11_644_473_600
UNKNOWN_PRECISION_MARKER = "unknown"
FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)

MODE_NAMES = {
    ReservedFlags.PERFORMANCE_FREQ: "performance_freq",
    ReservedFlags.FILETIME: "filetime",
    ReservedFlags.CPU_FREQ: "cpu_freq",
}


@dataclass(frozen=True, slots=True)
class ClockPrecision:
    """The exact precision model shared by all supported ETW clock sources.

    ``filetime_per_tick`` is the exact number of 100 ns FILETIME units that one
    raw ``TimeDelta`` tick represents. ``None`` is a deliberate marker for an
    unknown clock source; it must never be treated as a zero-sized quantum.
    """

    mode: ReservedFlags | None
    raw_flags: int
    name: str
    filetime_per_tick: Fraction | None
    ticks_per_second: Fraction | None
    perf_freq: int
    cpu_speed_mhz: int
    timer_resolution_ns: int
    confidence: str
    reason: str | None = None

    @property
    def known(self) -> bool:
        """Whether the clock source and its scale are known."""
        return self.filetime_per_tick is not None

    @property
    def marker(self) -> str | None:
        """The retained marker for an unknown precision, otherwise ``None``."""
        return None if self.known else UNKNOWN_PRECISION_MARKER

    @property
    def nanoseconds_per_tick(self) -> Fraction | None:
        """The exact raw-clock quantum in nanoseconds."""
        if self.filetime_per_tick is None:
            return None
        return self.filetime_per_tick * NANOSECONDS_PER_FILETIME_TICK

    @property
    def microseconds_per_tick(self) -> Fraction | None:
        """The exact raw-clock quantum in microseconds."""
        nanoseconds = self.nanoseconds_per_tick
        return None if nanoseconds is None else nanoseconds / NANOSECONDS_PER_MICROSECOND

    def as_dict(self) -> dict[str, Any]:
        """Return the shared clock evidence as JSON-compatible values."""
        quantum = self.nanoseconds_per_tick
        return {
            "mode": self.name,
            "raw_flags": self.raw_flags,
            "known": self.known,
            "marker": self.marker,
            "confidence": self.confidence,
            "confidence_note": _confidence_note(self.confidence),
            "reason": self.reason,
            "filetime_per_tick_exact": _fraction_exact(self.filetime_per_tick),
            "filetime_per_tick_float64": _fraction_float(self.filetime_per_tick),
            "ticks_per_second_exact": _fraction_exact(self.ticks_per_second),
            "nanoseconds_per_tick_exact": _fraction_exact(quantum),
            "nanoseconds_per_tick_float64": _fraction_float(quantum),
            "microseconds_per_tick_exact": _fraction_exact(self.microseconds_per_tick),
            "microseconds_per_tick_float64": _fraction_float(self.microseconds_per_tick),
            "perf_freq": self.perf_freq,
            "cpu_speed_mhz": self.cpu_speed_mhz,
            "timer_resolution_ns": self.timer_resolution_ns,
            "timer_resolution_note": (
                "System timer period recorded in the header; the raw timestamp quantum above is "
                "what this export uses to bound its rounding interval."
            ),
        }


@dataclass(frozen=True, slots=True)
class TimestampEstimate:
    """A precision-aware interpretation of one raw ``TimeDelta`` value."""

    label: str
    time_delta: int
    precision: ClockPrecision
    filetime: Fraction | None
    nanoseconds: Fraction | None
    interval_start_ns: Fraction | None
    interval_end_ns: Fraction | None
    microsecond_lo: int | None
    microsecond_hi: int | None
    containment: bool | None
    legacy_nanoseconds: Fraction | None

    @property
    def known(self) -> bool:
        """Whether an absolute timestamp and interval could be derived."""
        return self.nanoseconds is not None and self.containment is not None

    @property
    def marker(self) -> str | None:
        """The retained marker for an unknown precision, otherwise ``None``."""
        return None if self.known else UNKNOWN_PRECISION_MARKER

    @property
    def resolution_ns(self) -> Fraction | None:
        """The raw timestamp quantum in nanoseconds."""
        return self.precision.nanoseconds_per_tick

    @property
    def is_range(self) -> bool:
        """Whether the honest microsecond display needs more than one value."""
        return (
            self.microsecond_lo is not None
            and self.microsecond_hi is not None
            and self.microsecond_hi > self.microsecond_lo
        )

    @property
    def display_microseconds(self) -> str:
        """The microsecond value or inclusive microsecond range to display."""
        if self.microsecond_lo is None or self.microsecond_hi is None:
            return "?"
        if self.microsecond_lo == self.microsecond_hi:
            return str(self.microsecond_lo)
        return f"{self.microsecond_lo}\u2013{self.microsecond_hi}"

    @property
    def utc_display(self) -> str:
        """The UTC timestamp at microsecond resolution, or a range marker."""
        if self.microsecond_lo is None:
            return "?"
        low = _utc_from_microseconds(self.microsecond_lo)
        if self.microsecond_hi is None or self.microsecond_hi == self.microsecond_lo:
            return low
        high = _utc_from_microseconds(self.microsecond_hi)
        return f"{low} \u2013 {high}"

    @property
    def float64_nanoseconds(self) -> float | None:
        """The exact nanosecond value rounded to the nearest IEEE-754 binary64."""
        return None if self.nanoseconds is None else float(self.nanoseconds)

    @property
    def float64_error_ns(self) -> Fraction | None:
        """The exact error introduced by storing the value as binary64."""
        if self.nanoseconds is None or self.float64_nanoseconds is None:
            return None
        return Fraction(self.float64_nanoseconds) - self.nanoseconds

    @property
    def double_precision_view(self) -> dict[str, Any] | None:
        """Describe what a consumer of only the binary64 value can safely claim.

        At modern FILETIME magnitudes one binary64 ULP is larger than one
        microsecond, so the microsecond range derived from the double is wider
        than the range derived from the exact raw tick.
        """
        if self.nanoseconds is None:
            return None
        return _double_precision_view(self.nanoseconds)

    def as_dict(self) -> dict[str, Any]:
        """Return this row as JSON-compatible values."""
        float64_ns = self.float64_nanoseconds
        float64_error = self.float64_error_ns
        return {
            "label": self.label,
            "time_delta": self.time_delta,
            "precision_known": self.known,
            "precision_marker": self.marker,
            "resolution_ns_exact": _fraction_exact(self.resolution_ns),
            "resolution_us_float64": _fraction_float(
                None if self.resolution_ns is None else self.resolution_ns / NANOSECONDS_PER_MICROSECOND
            ),
            "filetime_exact": _fraction_exact(self.filetime),
            "filetime_float64": _fraction_float(self.filetime),
            "nanoseconds_exact": _fraction_exact(self.nanoseconds),
            "nanoseconds_float64": float64_ns,
            "nanoseconds_float64_hex": None if float64_ns is None else float64_ns.hex(),
            "nanoseconds_float64_error_exact": _fraction_exact(float64_error),
            "nanoseconds_float64_error_float64": _fraction_float(float64_error),
            "nanoseconds_float64_roundtrip": (None if float64_error is None else float64_error == 0),
            "interval_start_ns_exact": _fraction_exact(self.interval_start_ns),
            "interval_end_ns_exact": _fraction_exact(self.interval_end_ns),
            "microsecond_lo": self.microsecond_lo,
            "microsecond_hi": self.microsecond_hi,
            "microsecond_display": self.display_microseconds,
            "microsecond_is_range": self.is_range,
            "utc_display": self.utc_display,
            "containment": self.containment,
            "legacy_nanoseconds_exact": _fraction_exact(self.legacy_nanoseconds),
            "legacy_error_ns_exact": (
                None
                if self.legacy_nanoseconds is None or self.nanoseconds is None
                else _fraction_exact(self.legacy_nanoseconds - self.nanoseconds)
            ),
            "double_precision_view": self.double_precision_view,
        }


@dataclass(frozen=True, slots=True)
class TimestampExport:
    """One shared clock-evidence block plus the rows that use it."""

    source: str | None
    clock: ClockPrecision
    rows: tuple[TimestampEstimate, ...]

    def verify_containment(self) -> None:
        """Raise if any rounded microsecond range does not contain its raw tick interval."""
        for row in self.rows:
            if row.containment is False:
                raise TimestampPrecisionError(
                    f"rounded microsecond range for {row.label!r} does not contain its raw tick interval"
                )

    @property
    def has_unknown_precision(self) -> bool:
        """Whether any row retains the unknown-precision marker."""
        return any(not row.known for row in self.rows)

    def as_dict(self) -> dict[str, Any]:
        """Return the complete export as JSON-compatible values."""
        return {
            "source": self.source,
            "clock": self.clock.as_dict(),
            "rows": [row.as_dict() for row in self.rows],
        }

    def to_csv(self) -> str:
        """Render the microsecond table as CSV."""
        output = io.StringIO()
        writer = csv.writer(output, lineterminator="\n")
        writer.writerow(
            [
                "record",
                "time_delta",
                "precision",
                "resolution_ns",
                "microsecond_lo",
                "microsecond_hi",
                "microsecond_display",
                "utc_display",
                "containment",
                "marker",
            ]
        )
        for row in self.rows:
            writer.writerow(
                [
                    row.label,
                    row.time_delta,
                    row.precision.name,
                    _fraction_exact(row.resolution_ns),
                    row.microsecond_lo,
                    row.microsecond_hi,
                    row.display_microseconds,
                    row.utc_display,
                    row.containment,
                    row.marker,
                ]
            )
        return output.getvalue()

    def to_markdown(self) -> str:
        """Render the microsecond table as a Markdown table."""
        lines = [
            "| record | time_delta | clock | resolution | microseconds | double64 \u00b5s | UTC "
            "| containment | marker |",
            "| --- | ---: | --- | ---: | ---: | ---: | --- | --- | --- |",
        ]
        for row in self.rows:
            resolution = _fraction_float(row.resolution_ns)
            resolution_text = "unknown" if resolution is None else f"{resolution:.6g} ns"
            double_view = row.double_precision_view
            double_text = "unknown" if double_view is None else str(double_view["microsecond_display"])
            lines.append(
                f"| {row.label} | {row.time_delta} | {row.precision.name} | {resolution_text} | "
                f"{row.display_microseconds} | {double_text} | {row.utc_display} | "
                f"{_containment_text(row.containment)} | {row.marker or ''} |"
            )
        return "\n".join(lines) + "\n"


def resolve_clock_precision(logfile_header: LogfileHeader) -> ClockPrecision:
    """Resolve the raw-clock quantum from a logfile header.

    All supported normal ETW timing types use the same evidence structure. An
    unrecognised flag, or a zero/missing frequency, produces a ``known=False``
    model with :data:`UNKNOWN_PRECISION_MARKER` instead of a fabricated scale.
    """
    raw_flags = int(logfile_header.header.ReservedFlags)
    perf_freq = int(logfile_header.perf_freq)
    cpu_speed_mhz = int(logfile_header.cpu_speed_in_MHz)
    timer_resolution_ns = int(logfile_header.timer_resolution) * NANOSECONDS_PER_FILETIME_TICK

    try:
        mode = ReservedFlags(raw_flags)
    except ValueError:
        mode = None

    def unknown(reason: str) -> ClockPrecision:
        return ClockPrecision(
            mode=mode,
            raw_flags=raw_flags,
            name=MODE_NAMES.get(mode, "unknown"),
            filetime_per_tick=None,
            ticks_per_second=None,
            perf_freq=perf_freq,
            cpu_speed_mhz=cpu_speed_mhz,
            timer_resolution_ns=timer_resolution_ns,
            confidence="unknown",
            reason=reason,
        )

    if mode is ReservedFlags.PERFORMANCE_FREQ:
        if perf_freq <= 0:
            return unknown("performance frequency is missing or zero")
        filetime_per_tick = Fraction(FILETIME_TICKS_PER_SECOND, perf_freq)
        ticks_per_second = Fraction(perf_freq, 1)
        confidence = "measured_frequency"
    elif mode is ReservedFlags.FILETIME:
        filetime_per_tick = Fraction(1, 1)
        ticks_per_second = Fraction(FILETIME_TICKS_PER_SECOND, 1)
        confidence = "exact_filetime"
    elif mode is ReservedFlags.CPU_FREQ:
        if cpu_speed_mhz <= 0:
            return unknown("CPU frequency is missing or zero")
        filetime_per_tick = Fraction(10, cpu_speed_mhz)
        ticks_per_second = Fraction(cpu_speed_mhz * 1_000_000, 1)
        confidence = "nominal_cpu_frequency"
    else:
        return unknown(f"unrecognised ReservedFlags value {raw_flags}")

    return ClockPrecision(
        mode=mode,
        raw_flags=raw_flags,
        name=MODE_NAMES[mode],
        filetime_per_tick=filetime_per_tick,
        ticks_per_second=ticks_per_second,
        perf_freq=perf_freq,
        cpu_speed_mhz=cpu_speed_mhz,
        timer_resolution_ns=timer_resolution_ns,
        confidence=confidence,
    )


def exact_timestamp_nanoseconds(logfile_header: LogfileHeader, time_delta: int) -> Fraction | None:
    """Compute the absolute timestamp in nanoseconds using exact arithmetic."""
    scale = logfile_header.timestamp_scale_exact
    base = logfile_header.timestamp_base_exact
    if scale is None or base is None:
        return None
    return (base + scale * time_delta) * NANOSECONDS_PER_FILETIME_TICK


def estimate_timestamp(logfile_header: LogfileHeader, time_delta: int, label: str = "") -> TimestampEstimate:
    """Estimate a timestamp and the microsecond range that honestly contains it.

    The raw tick is a half-open bucket ``[t, t + quantum)``. Rounding is
    outward: the returned microsecond range is the smallest set of whole
    microsecond cells whose union contains that whole bucket. Consequently the
    displayed value never claims more precision than the raw clock provides.
    """
    precision = resolve_clock_precision(logfile_header)
    nanoseconds = exact_timestamp_nanoseconds(logfile_header, time_delta) if precision.known else None

    if nanoseconds is None:
        return TimestampEstimate(
            label=label,
            time_delta=time_delta,
            precision=precision,
            filetime=None,
            nanoseconds=None,
            interval_start_ns=None,
            interval_end_ns=None,
            microsecond_lo=None,
            microsecond_hi=None,
            containment=None,
            legacy_nanoseconds=None,
        )

    quantum = precision.nanoseconds_per_tick
    if quantum is None or quantum <= 0:
        raise TimestampPrecisionError("known clock source produced a non-positive quantum")

    interval_start = nanoseconds
    interval_end = nanoseconds + quantum
    microsecond_lo = math.floor(nanoseconds / NANOSECONDS_PER_MICROSECOND)
    # ``interval_end`` is exclusive, so the last touched cell is one before the
    # cell whose start is at or beyond ``interval_end``.
    microsecond_hi = max(microsecond_lo, math.ceil(interval_end / NANOSECONDS_PER_MICROSECOND) - 1)

    containment = (
        microsecond_lo * NANOSECONDS_PER_MICROSECOND <= interval_start
        and interval_end <= (microsecond_hi + 1) * NANOSECONDS_PER_MICROSECOND
    )
    if not containment:
        raise TimestampPrecisionError(f"microsecond range does not contain the raw interval for {label!r}")

    scale = logfile_header.timestamp_scale_exact
    base = logfile_header.timestamp_base_exact
    if scale is None or base is None:
        raise TimestampPrecisionError("known clock source lost its exact scale or base")
    filetime = base + scale * time_delta

    legacy_nanoseconds = (
        Fraction(logfile_header.timestamp_base + int(logfile_header.timestamp_scale * time_delta))
        * NANOSECONDS_PER_FILETIME_TICK
    )

    return TimestampEstimate(
        label=label,
        time_delta=time_delta,
        precision=precision,
        filetime=filetime,
        nanoseconds=nanoseconds,
        interval_start_ns=interval_start,
        interval_end_ns=interval_end,
        microsecond_lo=microsecond_lo,
        microsecond_hi=microsecond_hi,
        containment=containment,
        legacy_nanoseconds=legacy_nanoseconds,
    )


def build_export(
    logfile_header: LogfileHeader,
    records: Iterable[tuple[str, int]],
    source: str | None = None,
) -> TimestampExport:
    """Build one microsecond export that shares a single clock-evidence block."""
    export = TimestampExport(
        source=source,
        clock=resolve_clock_precision(logfile_header),
        rows=tuple(estimate_timestamp(logfile_header, time_delta, label) for label, time_delta in records),
    )
    export.verify_containment()
    return export


def _fraction_exact(value: Fraction | None) -> str | None:
    return None if value is None else str(value)


def _confidence_note(confidence: str) -> str:
    return {
        "exact_filetime": "FILETIME ticks are exactly 100 ns.",
        "measured_frequency": (
            "Scale follows the recorded performance-counter frequency; one tick is one FILETIME quantum."
        ),
        "nominal_cpu_frequency": (
            "Scale follows the nominal CpuSpeedInMHz recorded in the header. CPU cycle counters can vary with "
            "P-state/turbo, so this quantum is nominal rather than independently validated wall-clock precision."
        ),
        "unknown": "The clock source or its scale is unknown; no precision is claimed.",
    }.get(confidence, confidence)


def _fraction_float(value: Fraction | None) -> float | None:
    return None if value is None else float(value)


def _containment_text(value: bool | None) -> str:
    if value is None:
        return "unknown"
    return "yes" if value else "NO"


def _utc_from_microseconds(microseconds: int) -> str:
    timestamp = FILETIME_EPOCH + timedelta(microseconds=microseconds)
    return timestamp.strftime("%Y-%m-%d %H:%M:%S.%f")


def _microsecond_span(start_ns: Fraction, end_ns: Fraction) -> tuple[int, int]:
    """Return the smallest inclusive microsecond cell range covering ``[start_ns, end_ns]``."""
    low = math.floor(start_ns / NANOSECONDS_PER_MICROSECOND)
    high = math.floor(end_ns / NANOSECONDS_PER_MICROSECOND)
    return low, max(low, high)


def _format_microsecond_pair(low: int, high: int) -> str:
    return str(low) if low == high else f"{low}\u2013{high}"


def _double_rounding_interval(value: Fraction) -> tuple[Fraction, Fraction]:
    """Return the real interval that rounds to ``float(value)`` under IEEE-754."""
    nearest = float(value)
    below = math.nextafter(nearest, -math.inf)
    above = math.nextafter(nearest, math.inf)
    return (Fraction(nearest) + Fraction(below)) / 2, (Fraction(nearest) + Fraction(above)) / 2


def _double_precision_view(nanoseconds: Fraction) -> dict[str, Any]:
    nearest_ns = float(nanoseconds)
    interval_lo, interval_hi = _double_rounding_interval(nanoseconds)
    us_lo, us_hi = _microsecond_span(interval_lo, interval_hi)

    seconds = nanoseconds / NANOSECONDS_PER_SECOND - UNIX_EPOCH_OFFSET_SECONDS
    nearest_s = float(seconds)
    seconds_lo, seconds_hi = _double_rounding_interval(seconds)
    seconds_us_lo = math.floor(seconds_lo * NANOSECONDS_PER_SECOND / NANOSECONDS_PER_MICROSECOND)
    seconds_us_hi = math.floor(seconds_hi * NANOSECONDS_PER_SECOND / NANOSECONDS_PER_MICROSECOND)

    return {
        "nanoseconds_float64": nearest_ns,
        "nanoseconds_float64_hex": nearest_ns.hex(),
        "nanoseconds_exact_error": _fraction_exact(Fraction(nearest_ns) - nanoseconds),
        "nanoseconds_ulp_float64": math.ulp(nearest_ns),
        "nanoseconds_rounding_interval_exact": [
            _fraction_exact(interval_lo),
            _fraction_exact(interval_hi),
        ],
        "microsecond_lo": us_lo,
        "microsecond_hi": us_hi,
        "microsecond_display": _format_microsecond_pair(us_lo, us_hi),
        "microsecond_is_range": us_hi > us_lo,
        "unix_seconds_float64": nearest_s,
        "unix_seconds_float64_hex": nearest_s.hex(),
        "unix_seconds_exact_error": _fraction_exact(Fraction(nearest_s) - seconds),
        "unix_seconds_ulp_float64": math.ulp(nearest_s),
        "unix_seconds_microsecond_lo": seconds_us_lo,
        "unix_seconds_microsecond_hi": max(seconds_us_lo, seconds_us_hi),
        "unix_seconds_microsecond_display": _format_microsecond_pair(seconds_us_lo, max(seconds_us_lo, seconds_us_hi)),
        "note": (
            "Ranges reflect the binary64 rounding interval only; the exact integer/Fraction fields "
            "above remain authoritative. A double alone is coarser than the raw 100 ns FILETIME clock "
            "at contemporary epoch magnitudes."
        ),
    }


__all__ = [
    "ClockPrecision",
    "TimestampEstimate",
    "TimestampExport",
    "build_export",
    "estimate_timestamp",
    "exact_timestamp_nanoseconds",
    "resolve_clock_precision",
]
