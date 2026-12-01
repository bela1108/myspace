"""Offline forensic time-slice analysis with competing clock explanations.

This module implements the offline time analysis interface for a pair of
forensic snapshots taken around a device power loss.  The raw monotonic
counter readings (ticks) are treated as faithful, immutable evidence.  The
only unresolved state is whether the wall clock was restored from an
archived clock state after the power loss:

* archive_restored (时钟自存档恢复): the post-outage clock coordinate is
  continuous with the archived pre-outage clock coordinate.  True time still
  advanced through the outage, so post-outage clock timestamps may lag the
  real timeline by the outage duration.
* clock_continuous (时钟连续走时): the post-outage clock kept correct time
  (battery-backed RTC or synchronization), so its offset from true time is
  bounded by an explicit state uncertainty.

The analyzer accepts explicit BootGeneration definitions and optional
ClockCalibration records (authoritative clock anchors).  Under monotonicity,
ordering and clock-state constraints it computes the possible TimeSlice of
every event for each feasible explanation.  When the evidence cannot
distinguish the two explanations, both are retained in the AnalysisResult.

Evidence is stored append-only in EvidenceStore.  Every analyze call on
OfflineTimeAnalyzer produces a versioned AnalysisResult.  Adding a new clock
anchor may prune one explanation in the new version, while the raw ticks and
the pre-exclusion result remain queryable through the store and the analysis
history.

All internal time coordinates are integer nanoseconds since
1970-01-01T00:00:00Z.  Use TimePoint helpers to convert seconds, ISO 8601
strings or datetime.datetime values.
"""

from __future__ import annotations

import dataclasses
import datetime
import json
import re
import types
from typing import Any, Mapping

NANOSECONDS_PER_SECOND = 1_000_000_000

#: One raw counter tick lasts one nanosecond (the default tick unit).
DEFAULT_TICK_UNIT_NANOSECONDS = 1

#: Hypothesis identifier: the post-outage clock was restored from archive.
HYPOTHESIS_ARCHIVE_RESTORED = "archive_restored"

#: Hypothesis identifier: the post-outage clock remained correct/continuous.
HYPOTHESIS_CLOCK_CONTINUOUS = "clock_continuous"

#: Canonical evaluation order of the two built-in explanations.
HYPOTHESIS_IDS = (
    HYPOTHESIS_ARCHIVE_RESTORED,
    HYPOTHESIS_CLOCK_CONTINUOUS,
)

#: Human-readable Chinese titles for the built-in explanations.
HYPOTHESIS_TITLES = {
    HYPOTHESIS_ARCHIVE_RESTORED: "解释一：断电后时钟从存档恢复",
    HYPOTHESIS_CLOCK_CONTINUOUS: "解释二：断电后时钟连续走时（未恢复存档）",
}

#: Hypothesis status: the constraint system is feasible.
HYPOTHESIS_STATUS_FEASIBLE = "feasible"

#: Hypothesis status: a new anchor/constraint contradicts the explanation.
HYPOTHESIS_STATUS_EXCLUDED = "excluded"

_ISO8601_PATTERN = re.compile(
    r"^([0-9]{4})-([0-9]{2})-([0-9]{2})"
    r"[T ]([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(?:\.([0-9]{1,9}))?"
    r"(Z|[+-][0-9]{2}:?[0-9]{2})?$"
)

_EPOCH_DATE = datetime.date(1970, 1, 1)
_EPOCH_ORDINAL = _EPOCH_DATE.toordinal()
_UTC = datetime.timezone.utc


# ---------------------------------------------------------------------------
# Time coordinate helpers
# ---------------------------------------------------------------------------


def iso8601_to_nanoseconds(time_string: str) -> int:
    """Converts an ISO 8601 time string to integer UTC nanoseconds.

    Args:
      time_string (str): ISO 8601 value, optionally with fractional seconds
          (up to 9 digits) and a Z or +HH:MM offset.  A value without an
          offset is interpreted as UTC.

    Returns:
      int: number of nanoseconds since 1970-01-01T00:00:00Z.

    Raises:
      ValueError: if the string is not a supported ISO 8601 time.
    """
    if not isinstance(time_string, str):
        raise TypeError("ISO 8601 time must be a string")

    match = _ISO8601_PATTERN.match(time_string.strip())
    if match is None:
        raise ValueError(f"Unsupported ISO 8601 time value: {time_string!r}")

    year, month, day = (int(match.group(i)) for i in range(1, 4))
    hour, minute, second = (int(match.group(i)) for i in range(4, 7))
    fraction = match.group(7) or ""
    offset = match.group(8)

    try:
        date_value = datetime.date(year, month, day)
        datetime.time(hour, minute, second)
    except ValueError as exception:
        raise ValueError(f"Invalid ISO 8601 time value: {time_string!r}") from exception

    seconds = (
        (date_value.toordinal() - _EPOCH_ORDINAL) * 86_400
        + hour * 3_600
        + minute * 60
        + second
    )
    fraction_nanoseconds = int(fraction.ljust(9, "0")[:9]) if fraction else 0

    offset_seconds = 0
    if offset and offset != "Z":
        sign = 1 if offset[0] == "+" else -1
        digits = offset[1:].replace(":", "")
        offset_hours = int(digits[0:2])
        offset_minutes = int(digits[2:4]) if len(digits) >= 4 else 0
        offset_seconds = sign * (offset_hours * 3_600 + offset_minutes * 60)

    return (seconds - offset_seconds) * NANOSECONDS_PER_SECOND + fraction_nanoseconds


def datetime_to_nanoseconds(value: datetime.datetime) -> int:
    """Converts a datetime.datetime to integer UTC nanoseconds.

    Naive datetimes are interpreted as UTC.  Microsecond resolution is
    preserved; the nanosecond remainder is zero.

    Args:
      value (datetime.datetime): date and time value.

    Returns:
      int: UTC nanoseconds since the epoch.
    """
    if value.tzinfo is None:
        value = value.replace(tzinfo=_UTC)
    delta = value.astimezone(_UTC) - datetime.datetime(1970, 1, 1, tzinfo=_UTC)
    return (
        delta.days * 86_400 + delta.seconds
    ) * NANOSECONDS_PER_SECOND + delta.microseconds * 1_000


def format_iso8601_nanoseconds(nanoseconds: int | None) -> str | None:
    """Formats integer UTC nanoseconds as an ISO 8601 string.

    Args:
      nanoseconds (Optional[int]): UTC nanoseconds since the epoch, or None
          for an unbounded bound.

    Returns:
      Optional[str]: ISO 8601 representation with a trailing Z, or None when
          the bound is unbounded.
    """
    if nanoseconds is None:
        return None
    if isinstance(nanoseconds, bool) or not isinstance(nanoseconds, int):
        raise TypeError("nanoseconds must be an integer")

    seconds, remainder = divmod(nanoseconds, NANOSECONDS_PER_SECOND)
    moment = datetime.datetime(1970, 1, 1, tzinfo=_UTC) + datetime.timedelta(
        seconds=seconds, microseconds=remainder // 1_000
    )
    result = moment.strftime("%Y-%m-%dT%H:%M:%S")
    if remainder:
        fraction = f"{remainder:09d}".rstrip("0")
        result = f"{result}.{fraction}"
    return f"{result}Z"


def coerce_time_nanoseconds(value: Any) -> int:
    """Coerces a time value to integer UTC nanoseconds.

    Accepted inputs: TimePoint; int (interpreted as nanoseconds since the
    epoch, the internal coordinate); ISO 8601 strings; datetime.datetime.

    Args:
      value (object): time value to coerce.

    Returns:
      int: UTC nanoseconds since the epoch.

    Raises:
      TypeError: if the value cannot be interpreted as a time coordinate.
    """
    if isinstance(value, TimePoint):
        return value.nanoseconds
    if isinstance(value, bool):
        raise TypeError("boolean is not a valid time value")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        return iso8601_to_nanoseconds(value)
    if isinstance(value, datetime.datetime):
        return datetime_to_nanoseconds(value)
    raise TypeError(
        f"Unsupported time value {value!r}; expected int nanoseconds, "
        "an ISO 8601 string, datetime.datetime or TimePoint"
    )


def coerce_optional_time_nanoseconds(value: Any) -> int | None:
    """Coerces an optional time bound to integer nanoseconds."""
    if value is None:
        return None
    return coerce_time_nanoseconds(value)


@dataclasses.dataclass(frozen=True, order=True)
class TimePoint:
    """An exact point in time represented as integer UTC nanoseconds.

    Attributes:
      nanoseconds (int): nanoseconds since 1970-01-01T00:00:00Z.
    """

    nanoseconds: int

    def __post_init__(self) -> None:
        if isinstance(self.nanoseconds, bool) or not isinstance(self.nanoseconds, int):
            raise TypeError("TimePoint.nanoseconds must be an integer")

    @classmethod
    def from_nanoseconds(cls, nanoseconds: int) -> "TimePoint":
        """Creates a time point from integer nanoseconds."""
        return cls(nanoseconds)

    @classmethod
    def from_seconds(cls, seconds: Any) -> "TimePoint":
        """Creates a time point from seconds since the epoch.

        Args:
          seconds (Union[int, float, decimal.Decimal, str]): seconds, may
              contain a fractional part.  Decimal/string inputs are converted
              exactly.
        """
        import decimal

        if isinstance(seconds, int) and not isinstance(seconds, bool):
            nanoseconds = seconds * NANOSECONDS_PER_SECOND
        else:
            nanoseconds = int(
                (
                    decimal.Decimal(str(seconds)) * NANOSECONDS_PER_SECOND
                ).to_integral_value()
            )
        return cls(nanoseconds)

    @classmethod
    def from_iso8601(cls, time_string: str) -> "TimePoint":
        """Creates a time point from an ISO 8601 string."""
        return cls(iso8601_to_nanoseconds(time_string))

    @classmethod
    def from_datetime(cls, value: datetime.datetime) -> "TimePoint":
        """Creates a time point from a datetime.datetime."""
        return cls(datetime_to_nanoseconds(value))

    @property
    def seconds(self) -> int:
        """int: whole seconds since the epoch (floor for negative times)."""
        return divmod(self.nanoseconds, NANOSECONDS_PER_SECOND)[0]

    def to_iso8601(self) -> str:
        """Returns the ISO 8601 UTC representation of this time point."""
        return format_iso8601_nanoseconds(self.nanoseconds)  # type: ignore[return-value]

    def to_datetime(self) -> datetime.datetime:
        """Returns a timezone-aware UTC datetime.datetime."""
        return datetime.datetime.fromtimestamp(
            self.nanoseconds / NANOSECONDS_PER_SECOND, tz=_UTC
        )

    def __str__(self) -> str:
        return self.to_iso8601()


@dataclasses.dataclass(frozen=True)
class TimeSlice:
    """A possible time interval (time slice) for an event.

    Bounds are inclusive integer UTC nanoseconds.  None means the bound is
    unbounded (no evidence constrains that side).

    Attributes:
      lower_ns (Optional[int]): lower bound in nanoseconds, or None.
      upper_ns (Optional[int]): upper bound in nanoseconds, or None.
    """

    lower_ns: int | None
    upper_ns: int | None

    def __post_init__(self) -> None:
        lower = coerce_optional_time_nanoseconds(self.lower_ns)
        upper = coerce_optional_time_nanoseconds(self.upper_ns)
        object.__setattr__(self, "lower_ns", lower)
        object.__setattr__(self, "upper_ns", upper)
        if lower is not None and upper is not None and lower > upper:
            raise ValueError(
                f"Invalid time slice: lower {lower}ns is after upper {upper}ns"
            )

    @classmethod
    def unbounded(cls) -> "TimeSlice":
        """Creates a slice with no bounds."""
        return cls(None, None)

    @property
    def lower(self) -> TimePoint | None:
        """Optional TimePoint: lower bound."""
        if self.lower_ns is None:
            return None
        return TimePoint(self.lower_ns)

    @property
    def upper(self) -> TimePoint | None:
        """Optional TimePoint: upper bound."""
        if self.upper_ns is None:
            return None
        return TimePoint(self.upper_ns)

    @property
    def is_bounded(self) -> bool:
        """bool: True if both bounds are finite."""
        return self.lower_ns is not None and self.upper_ns is not None

    @property
    def width_ns(self) -> int | None:
        """Optional[int]: width in nanoseconds, or None if unbounded."""
        if not self.is_bounded:
            return None
        return self.upper_ns - self.lower_ns  # type: ignore[operator]

    def contains_nanoseconds(self, nanoseconds: int) -> bool:
        """Checks whether an instant falls inside the slice."""
        if self.lower_ns is not None and nanoseconds < self.lower_ns:
            return False
        if self.upper_ns is not None and nanoseconds > self.upper_ns:
            return False
        return True

    def intersect(self, other: "TimeSlice") -> "TimeSlice | None":
        """Returns the intersection with another slice, or None if disjoint."""
        lower_candidates = [
            bound for bound in (self.lower_ns, other.lower_ns) if bound is not None
        ]
        upper_candidates = [
            bound for bound in (self.upper_ns, other.upper_ns) if bound is not None
        ]
        lower = max(lower_candidates) if lower_candidates else None
        upper = min(upper_candidates) if upper_candidates else None
        if lower is not None and upper is not None and lower > upper:
            return None
        return TimeSlice(lower, upper)

    def hull(self, other: "TimeSlice") -> "TimeSlice":
        """Returns the enclosing interval covering both slices.

        An unbounded side in either slice keeps the hull unbounded on that
        side.
        """
        if self.lower_ns is None or other.lower_ns is None:
            lower = None
        else:
            lower = min(self.lower_ns, other.lower_ns)
        if self.upper_ns is None or other.upper_ns is None:
            upper = None
        else:
            upper = max(self.upper_ns, other.upper_ns)
        return TimeSlice(lower, upper)

    def to_dict(self) -> dict[str, Any]:
        """Returns a JSON-serializable dictionary representation."""
        return {
            "lower_ns": self.lower_ns,
            "upper_ns": self.upper_ns,
            "lower_iso8601": format_iso8601_nanoseconds(self.lower_ns),
            "upper_iso8601": format_iso8601_nanoseconds(self.upper_ns),
        }


# ---------------------------------------------------------------------------
# Immutable evidence records
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class BootGeneration:
    """An explicit boot generation of the device.

    A boot generation owns one monotonic counter (tick) domain.  Tick values
    are faithful raw counter readings and are never reinterpreted.  One tick
    lasts tick_unit_ns nanoseconds; counter_zero_tick is the raw tick value
    corresponding to the generation time origin (normally the boot instant,
    when the counter reads zero).

    Attributes:
      generation_id (str): unique generation identifier.
      tick_unit_ns (int): duration of one raw tick in nanoseconds.
      counter_zero_tick (int): raw tick at the generation origin.
      label (Optional[str]): human-readable label.
    """

    generation_id: str
    tick_unit_ns: int = DEFAULT_TICK_UNIT_NANOSECONDS
    counter_zero_tick: int = 0
    label: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.generation_id, str) or not self.generation_id:
            raise ValueError("BootGeneration.generation_id must be a non-empty string")
        if (
            isinstance(self.tick_unit_ns, bool)
            or not isinstance(self.tick_unit_ns, int)
            or self.tick_unit_ns <= 0
        ):
            raise ValueError("BootGeneration.tick_unit_ns must be a positive integer")
        if isinstance(self.counter_zero_tick, bool) or not isinstance(
            self.counter_zero_tick, int
        ):
            raise ValueError("BootGeneration.counter_zero_tick must be an integer")

    @classmethod
    def with_ticks_per_second(
        cls,
        generation_id: str,
        ticks_per_second: int,
        counter_zero_tick: int = 0,
        label: str | None = None,
    ) -> "BootGeneration":
        """Creates a generation whose counter ticks at ticks_per_second."""
        if ticks_per_second <= 0:
            raise ValueError("ticks_per_second must be positive")
        unit = NANOSECONDS_PER_SECOND // ticks_per_second
        if unit * ticks_per_second != NANOSECONDS_PER_SECOND:
            raise ValueError(
                "ticks_per_second must divide 1_000_000_000 for exact "
                "nanosecond conversion"
            )
        return cls(
            generation_id,
            tick_unit_ns=unit,
            counter_zero_tick=counter_zero_tick,
            label=label,
        )

    def elapsed_nanoseconds(self, tick: int) -> int:
        """Returns the elapsed nanoseconds from the generation origin to tick."""
        if isinstance(tick, bool) or not isinstance(tick, int):
            raise TypeError("tick must be an integer raw counter value")
        return (tick - self.counter_zero_tick) * self.tick_unit_ns


@dataclasses.dataclass(frozen=True)
class Snapshot:
    """A forensic snapshot that preserves counter and clock evidence.

    Attributes:
      snapshot_id (str): unique snapshot identifier (e.g. snapshot-1).
      sequence (Optional[int]): optional forensic acquisition order.
      label (Optional[str]): human-readable label.
      acquired_at_ns (Optional[int]): known acquisition time as UTC ns.
    """

    snapshot_id: str
    sequence: int | None = None
    label: str | None = None
    acquired_at_ns: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.snapshot_id, str) or not self.snapshot_id:
            raise ValueError("Snapshot.snapshot_id must be a non-empty string")
        object.__setattr__(
            self,
            "acquired_at_ns",
            coerce_optional_time_nanoseconds(self.acquired_at_ns),
        )


@dataclasses.dataclass(frozen=True)
class Event:
    """A timeline event with its faithful raw counter reading.

    Attributes:
      event_id (str): unique event identifier.
      generation_id (str): boot generation the tick belongs to.
      tick (int): original raw monotonic counter value, stored verbatim.
      snapshot_id (Optional[str]): snapshot that preserved the event.
      label (Optional[str]): human-readable label.
    """

    event_id: str
    generation_id: str
    tick: int
    snapshot_id: str | None = None
    label: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.event_id, str) or not self.event_id:
            raise ValueError("Event.event_id must be a non-empty string")
        if not isinstance(self.generation_id, str) or not self.generation_id:
            raise ValueError("Event.generation_id must be a non-empty string")
        if isinstance(self.tick, bool) or not isinstance(self.tick, int):
            raise TypeError("Event.tick must be the original integer counter value")


@dataclasses.dataclass(frozen=True)
class ClockReading:
    """A wall-clock value claimed by the device at a raw counter tick.

    This is evidence about the (possibly suspect) device clock coordinate,
    not an authoritative true-time anchor.

    Attributes:
      reading_id (str): unique reading identifier.
      generation_id (str): boot generation of the counter tick.
      tick (int): raw counter tick at which the clock was read.
      clock_time_ns (int): clock-claimed time as UTC nanoseconds.
      uncertainty_ns (int): optional symmetric reading uncertainty.
      snapshot_id (Optional[str]): snapshot that preserved the reading.
      label (Optional[str]): human-readable label.
    """

    reading_id: str
    generation_id: str
    tick: int
    clock_time_ns: int
    uncertainty_ns: int = 0
    snapshot_id: str | None = None
    label: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.reading_id, str) or not self.reading_id:
            raise ValueError("ClockReading.reading_id must be a non-empty string")
        if isinstance(self.tick, bool) or not isinstance(self.tick, int):
            raise TypeError("ClockReading.tick must be an integer counter value")
        object.__setattr__(
            self,
            "clock_time_ns",
            coerce_time_nanoseconds(self.clock_time_ns),
        )
        if (
            isinstance(self.uncertainty_ns, bool)
            or not isinstance(self.uncertainty_ns, int)
            or self.uncertainty_ns < 0
        ):
            raise ValueError("ClockReading.uncertainty_ns must be a non-negative int")


@dataclasses.dataclass(frozen=True)
class ClockCalibration:
    """A clock calibration record (校时记录) or authoritative clock anchor.

    A calibration pairs a raw counter tick with an authoritative true time
    (for example an NTP-synced observation or an external trusted log).  It
    directly constrains the true-time origin of the corresponding boot
    generation.  A record added after the initial analysis acts as a new
    clock anchor and may exclude one competing explanation.

    Attributes:
      calibration_id (str): unique calibration/anchor identifier.
      generation_id (str): boot generation of the counter tick.
      tick (int): raw counter tick the calibration applies to.
      reference_time_ns (int): authoritative true time at the tick, UTC ns.
      uncertainty_ns (int): optional symmetric anchor uncertainty.
      kind (str): "anchor" for a new clock anchor or "calibration".
      source (Optional[str]): provenance of the authoritative time.
      label (Optional[str]): human-readable label.
    """

    calibration_id: str
    generation_id: str
    tick: int
    reference_time_ns: int
    uncertainty_ns: int = 0
    kind: str = "calibration"
    source: str | None = None
    label: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.calibration_id, str) or not self.calibration_id:
            raise ValueError(
                "ClockCalibration.calibration_id must be a non-empty string"
            )
        if isinstance(self.tick, bool) or not isinstance(self.tick, int):
            raise TypeError("ClockCalibration.tick must be an integer counter value")
        object.__setattr__(
            self,
            "reference_time_ns",
            coerce_time_nanoseconds(self.reference_time_ns),
        )
        if (
            isinstance(self.uncertainty_ns, bool)
            or not isinstance(self.uncertainty_ns, int)
            or self.uncertainty_ns < 0
        ):
            raise ValueError(
                "ClockCalibration.uncertainty_ns must be a non-negative int"
            )
        if self.kind not in ("calibration", "anchor"):
            raise ValueError("ClockCalibration.kind must be 'calibration' or 'anchor'")

    @classmethod
    def anchor(
        cls,
        anchor_id: str,
        generation_id: str,
        tick: int,
        reference_time: Any,
        uncertainty_ns: int = 0,
        source: str | None = None,
        label: str | None = None,
    ) -> "ClockCalibration":
        """Creates a calibration record marked as a new clock anchor."""
        return cls(
            calibration_id=anchor_id,
            generation_id=generation_id,
            tick=tick,
            reference_time_ns=coerce_time_nanoseconds(reference_time),
            uncertainty_ns=uncertainty_ns,
            kind="anchor",
            source=source,
            label=label,
        )


#: Alias for callers that prefer the calibration-record terminology.
CalibrationRecord = ClockCalibration

#: Alias for a newly added authoritative clock anchor.
ClockAnchor = ClockCalibration


@dataclasses.dataclass(frozen=True)
class TimeAnalysisOptions:
    """State constraints and hypothesis parameters for one analysis run.

    The two analyzed generations are the pre-outage and post-outage boot
    generations.  When both ids are None and exactly two generations are
    registered, registration order is used (first = pre-outage).

    Attributes:
      pre_outage_generation_id (Optional[str]): generation before power loss.
      post_outage_generation_id (Optional[str]): generation after reboot.
      archive_tick (Optional[int]): raw tick in the pre-outage generation whose
          clock state was archived; defaults to the largest observed pre tick.
      archive_uncertainty_ns (int): archive granularity/staleness uncertainty.
      pre_outage_clock_uncertainty_ns (int): bounded offset of the trusted
          pre-outage clock from true time (state constraint).
      post_outage_clock_uncertainty_ns (int): bounded offset of the post-outage
          clock under the continuous-clock explanation.
      minimum_outage_ns (int): minimum power-off gap between the last pre
          counter point and the post-outage origin.
    """

    pre_outage_generation_id: str | None = None
    post_outage_generation_id: str | None = None
    archive_tick: int | None = None
    archive_uncertainty_ns: int = 0
    pre_outage_clock_uncertainty_ns: int = 0
    post_outage_clock_uncertainty_ns: int = 0
    minimum_outage_ns: int = 0

    def __post_init__(self) -> None:
        for field_name in (
            "archive_uncertainty_ns",
            "pre_outage_clock_uncertainty_ns",
            "post_outage_clock_uncertainty_ns",
            "minimum_outage_ns",
        ):
            value = getattr(self, field_name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(
                    f"TimeAnalysisOptions.{field_name} must be a non-negative int"
                )
        if self.archive_tick is not None and (
            isinstance(self.archive_tick, bool)
            or not isinstance(self.archive_tick, int)
        ):
            raise TypeError("TimeAnalysisOptions.archive_tick must be an integer")


# ---------------------------------------------------------------------------
# Difference-constraint solver
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class _ConstraintEdge:
    """A difference constraint encoding x_v <= x_u + weight."""

    u: str
    v: str
    weight: int
    label: str = ""


@dataclasses.dataclass(frozen=True)
class _SolverOutcome:
    feasible: bool
    bounds: dict[str, tuple[int | None, int | None]]
    conflict: list[str]


class _DifferenceConstraintSolver:
    """Exact bound propagation for a small difference-constraint network.

    Each edge (u, v, w) encodes x_v - x_u <= w.  Tight intervals are
    obtained with Bellman-Ford shortest paths against a fixed zero node;
    negative cycles are contradictions and their edges yield a conflict
    explanation.
    """

    ZERO_NODE = "__const_zero__"

    def __init__(self) -> None:
        self._edges: list[_ConstraintEdge] = []
        self._nodes: set[str] = set()

    def add_node(self, node: str) -> None:
        """Registers a variable node."""
        self._nodes.add(node)

    def add_edge(self, u: str, v: str, weight: int, label: str = "") -> None:
        """Adds the constraint x_v <= x_u + weight."""
        if isinstance(weight, bool) or not isinstance(weight, int):
            raise TypeError("constraint weight must be an integer")
        self._nodes.add(u)
        self._nodes.add(v)
        self._edges.append(_ConstraintEdge(u, v, weight, label))

    def add_unary_interval(
        self,
        variable: str,
        lower_ns: int | None,
        upper_ns: int | None,
        label: str,
    ) -> None:
        """Constrains lower <= x_variable <= upper against the zero node."""
        self.add_node(variable)
        if upper_ns is not None:
            self.add_edge(self.ZERO_NODE, variable, upper_ns, f"{label} (upper bound)")
        if lower_ns is not None:
            self.add_edge(variable, self.ZERO_NODE, -lower_ns, f"{label} (lower bound)")

    def add_within(
        self,
        first: str,
        second: str,
        center_delta_ns: int,
        tolerance_ns: int,
        label: str,
    ) -> None:
        """Constrains x_first - x_second to center +/- tolerance."""
        if tolerance_ns < 0:
            raise ValueError("tolerance must be non-negative")
        self.add_edge(
            second,
            first,
            center_delta_ns + tolerance_ns,
            label,
        )
        self.add_edge(
            first,
            second,
            -(center_delta_ns - tolerance_ns),
            label,
        )

    @staticmethod
    def _shortest_from(
        source: str,
        edges: list[_ConstraintEdge],
        nodes: set[str],
    ) -> dict[str, int | None]:
        distances: dict[str, int | None] = {node: None for node in nodes}
        distances[source] = 0
        for _ in range(max(0, len(nodes) - 1)):
            changed = False
            for edge in edges:
                if distances[edge.u] is None:
                    continue
                candidate = distances[edge.u] + edge.weight
                current = distances[edge.v]
                if current is None or candidate < current:
                    distances[edge.v] = candidate
                    changed = True
            if not changed:
                break
        return distances

    @staticmethod
    def _extract_cycle_edges(
        predecessor: Mapping[str, tuple[str, int]],
        start: str,
        nodes: set[str],
    ) -> list[int]:
        current = start
        for _ in range(len(nodes)):
            if current not in predecessor:
                return []
            current = predecessor[current][0]
        cycle_start = current
        edge_indices: list[int] = []
        current = cycle_start
        while True:
            if current not in predecessor:
                return []
            _, edge_index = predecessor[current]
            edge_indices.append(edge_index)
            current = predecessor[current][0]
            if current == cycle_start:
                break
            if len(edge_indices) > len(nodes) + 1:
                return []
        return edge_indices

    def solve(self) -> _SolverOutcome:
        """Solves the network and returns tight bounds or a conflict cycle."""
        nodes = set(self._nodes)
        nodes.add(self.ZERO_NODE)
        edges = list(self._edges)
        node_count = len(nodes)

        # Global negative-cycle check, equivalent to adding a zero-weight
        # super-source connected to every node.
        distances: dict[str, int] = {node: 0 for node in nodes}
        predecessor: dict[str, tuple[str, int]] = {}
        violating_node: str | None = None
        for pass_index in range(node_count):
            updated_nodes: list[str] = []
            for edge_index, edge in enumerate(edges):
                candidate = distances[edge.u] + edge.weight
                if candidate < distances[edge.v]:
                    distances[edge.v] = candidate
                    predecessor[edge.v] = (edge.u, edge_index)
                    updated_nodes.append(edge.v)
            if pass_index == node_count - 1 and updated_nodes:
                violating_node = updated_nodes[0]

        if violating_node is not None:
            cycle_indices = self._extract_cycle_edges(
                predecessor, violating_node, nodes
            )
            conflict: list[str] = []
            seen: set[str] = set()
            for edge_index in cycle_indices:
                label = edges[edge_index].label
                if label and label not in seen:
                    seen.add(label)
                    conflict.append(label)
            if not conflict:
                conflict.append(
                    "contradictory clock-state constraints (negative "
                    "constraint cycle)"
                )
            return _SolverOutcome(False, {}, conflict)

        upper_distances = self._shortest_from(self.ZERO_NODE, edges, nodes)
        reversed_edges = [
            _ConstraintEdge(edge.v, edge.u, edge.weight, edge.label) for edge in edges
        ]
        lower_distances_reversed = self._shortest_from(
            self.ZERO_NODE, reversed_edges, nodes
        )

        bounds: dict[str, tuple[int | None, int | None]] = {}
        for node in self._nodes:
            upper = upper_distances.get(node)
            reversed_distance = lower_distances_reversed.get(node)
            lower = -reversed_distance if reversed_distance is not None else None
            bounds[node] = (lower, upper)
        return _SolverOutcome(True, bounds, [])


# ---------------------------------------------------------------------------
# Evidence store (append-only raw tick archive)
# ---------------------------------------------------------------------------


class EvidenceStore:
    """Append-only archive of generations, snapshots and raw evidence.

    Records are frozen value objects and every addition bumps the evidence
    revision.  Raw counter ticks are stored exactly as received and are
    never converted in place; derived nanosecond coordinates are computed
    only by the analysis engine.
    """

    def __init__(self) -> None:
        self._generations: dict[str, BootGeneration] = {}
        self._snapshots: dict[str, Snapshot] = {}
        self._events: list[Event] = []
        self._clock_readings: list[ClockReading] = []
        self._calibrations: list[ClockCalibration] = []
        self._revision = 0

    def _bump_revision(self) -> None:
        self._revision += 1

    @property
    def revision(self) -> int:
        """int: current evidence revision (monotonic append counter)."""
        return self._revision

    @property
    def generations(self) -> Mapping[str, BootGeneration]:
        """Mapping of generation id to BootGeneration (insertion order)."""
        return types.MappingProxyType(self._generations)

    @property
    def snapshots(self) -> Mapping[str, Snapshot]:
        """Mapping of snapshot id to Snapshot."""
        return types.MappingProxyType(self._snapshots)

    @property
    def events(self) -> tuple[Event, ...]:
        """Tuple of registered events in registration order."""
        return tuple(self._events)

    @property
    def clock_readings(self) -> tuple[ClockReading, ...]:
        """Tuple of registered clock readings in registration order."""
        return tuple(self._clock_readings)

    @property
    def calibrations(self) -> tuple[ClockCalibration, ...]:
        """Tuple of registered calibration/anchor records."""
        return tuple(self._calibrations)

    def add_generation(self, generation: BootGeneration) -> BootGeneration:
        """Registers an explicit boot generation."""
        if not isinstance(generation, BootGeneration):
            raise TypeError("generation must be a BootGeneration instance")
        if generation.generation_id in self._generations:
            raise ValueError(
                f"Duplicate boot generation id: {generation.generation_id!r}"
            )
        self._generations[generation.generation_id] = generation
        self._bump_revision()
        return generation

    def add_snapshot(self, snapshot: Snapshot) -> Snapshot:
        """Registers a forensic snapshot."""
        if not isinstance(snapshot, Snapshot):
            raise TypeError("snapshot must be a Snapshot instance")
        if snapshot.snapshot_id in self._snapshots:
            raise ValueError(f"Duplicate snapshot id: {snapshot.snapshot_id!r}")
        self._snapshots[snapshot.snapshot_id] = snapshot
        self._bump_revision()
        return snapshot

    def add_event(self, event: Event) -> Event:
        """Registers an event with its faithful raw tick."""
        if not isinstance(event, Event):
            raise TypeError("event must be an Event instance")
        if event.generation_id not in self._generations:
            raise ValueError(
                f"Event {event.event_id!r} references unknown boot generation "
                f"{event.generation_id!r}"
            )
        self._events.append(event)
        self._bump_revision()
        return event

    def add_clock_reading(self, reading: ClockReading) -> ClockReading:
        """Registers a device clock reading preserved by a snapshot."""
        if not isinstance(reading, ClockReading):
            raise TypeError("reading must be a ClockReading instance")
        if reading.generation_id not in self._generations:
            raise ValueError(
                f"ClockReading {reading.reading_id!r} references unknown boot "
                f"generation {reading.generation_id!r}"
            )
        self._clock_readings.append(reading)
        self._bump_revision()
        return reading

    def add_calibration(self, calibration: ClockCalibration) -> ClockCalibration:
        """Registers a calibration record or a new clock anchor."""
        if not isinstance(calibration, ClockCalibration):
            raise TypeError("calibration must be a ClockCalibration instance")
        if calibration.generation_id not in self._generations:
            raise ValueError(
                f"ClockCalibration {calibration.calibration_id!r} references "
                f"unknown boot generation {calibration.generation_id!r}"
            )
        self._calibrations.append(calibration)
        self._bump_revision()
        return calibration

    def get_event(self, event_id: str) -> Event:
        """Returns the raw event record with the given id."""
        for event in self._events:
            if event.event_id == event_id:
                return event
        raise KeyError(f"Unknown event id: {event_id!r}")

    def get_clock_reading(self, reading_id: str) -> ClockReading:
        """Returns the clock reading record with the given id."""
        for reading in self._clock_readings:
            if reading.reading_id == reading_id:
                return reading
        raise KeyError(f"Unknown clock reading id: {reading_id!r}")

    def get_calibration(self, calibration_id: str) -> ClockCalibration:
        """Returns the calibration/anchor record with the given id."""
        for calibration in self._calibrations:
            if calibration.calibration_id == calibration_id:
                return calibration
        raise KeyError(f"Unknown calibration id: {calibration_id!r}")

    def raw_tick(self, event_id: str) -> int:
        """Returns the original raw counter tick of an event, verbatim."""
        return self.get_event(event_id).tick

    def raw_ticks(self) -> dict[str, int]:
        """Returns a copy of every event id mapped to its original raw tick."""
        return {event.event_id: event.tick for event in self._events}

    def to_dict(self) -> dict[str, Any]:
        """Returns a JSON-serializable export of the raw evidence archive."""
        return {
            "revision": self._revision,
            "generations": [
                dataclasses.asdict(generation)
                for generation in self._generations.values()
            ],
            "snapshots": [
                dataclasses.asdict(snapshot) for snapshot in self._snapshots.values()
            ],
            "events": [dataclasses.asdict(event) for event in self._events],
            "clock_readings": [
                dataclasses.asdict(reading) for reading in self._clock_readings
            ],
            "calibrations": [
                dataclasses.asdict(calibration) for calibration in self._calibrations
            ],
        }


#: Alias emphasizing the append-only raw-tick archive role.
EvidenceVault = EvidenceStore


# ---------------------------------------------------------------------------
# Analysis results
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class HypothesisResult:
    """The time slices computed under one clock-state explanation.

    Attributes:
      hypothesis_id (str): one of the HYPOTHESIS_* constants.
      title (str): human-readable explanation title.
      status (str): feasible or excluded.
      event_slices (dict[str, TimeSlice]): per-event possible slices.
      origin_slices (dict[str, TimeSlice]): true-time slices of generation
          counter origins, keyed by generation id.
      constraints (tuple[str, ...]): state constraints applied.
      conflict (tuple[str, ...]): conflicting evidence labels when excluded.
    """

    hypothesis_id: str
    title: str
    status: str
    event_slices: Mapping[str, TimeSlice]
    origin_slices: Mapping[str, TimeSlice]
    constraints: tuple[str, ...]
    conflict: tuple[str, ...]

    @property
    def feasible(self) -> bool:
        """bool: True if the explanation remains consistent with evidence."""
        return self.status == HYPOTHESIS_STATUS_FEASIBLE

    def get_slice(self, event_id: str) -> TimeSlice:
        """Returns the possible slice of an event under this explanation."""
        return self.event_slices[event_id]

    def to_dict(self) -> dict[str, Any]:
        """Returns a JSON-serializable dictionary representation."""
        return {
            "hypothesis_id": self.hypothesis_id,
            "title": self.title,
            "status": self.status,
            "feasible": self.feasible,
            "constraints": list(self.constraints),
            "conflict": list(self.conflict),
            "origin_slices": {
                generation_id: slice_value.to_dict()
                for generation_id, slice_value in self.origin_slices.items()
            },
            "event_slices": {
                event_id: slice_value.to_dict()
                for event_id, slice_value in self.event_slices.items()
            },
        }


class AnalysisResult:
    """Versioned outcome of one offline time analysis run.

    A result is immutable once produced: later anchor additions and later
    analysis versions do not modify its slices or hypothesis set.
    """

    def __init__(
        self,
        version: int,
        evidence_revision: int,
        hypotheses: list[HypothesisResult],
        event_ids: list[str],
        options: TimeAnalysisOptions,
        inferred_generation_pair: bool = False,
    ) -> None:
        self.version = version
        self.evidence_revision = evidence_revision
        self.hypotheses = tuple(hypotheses)
        self.event_ids = tuple(event_ids)
        self.options = options
        self.inferred_generation_pair = inferred_generation_pair

    @property
    def active_hypotheses(self) -> tuple[HypothesisResult, ...]:
        """Tuple of explanations still consistent with the evidence."""
        return tuple(h for h in self.hypotheses if h.feasible)

    @property
    def excluded_hypotheses(self) -> tuple[HypothesisResult, ...]:
        """Tuple of explanations ruled out by the current evidence."""
        return tuple(h for h in self.hypotheses if not h.feasible)

    def get_hypothesis(self, hypothesis_id: str) -> HypothesisResult:
        """Returns the result for a hypothesis id."""
        for hypothesis in self.hypotheses:
            if hypothesis.hypothesis_id == hypothesis_id:
                return hypothesis
        raise KeyError(f"Unknown hypothesis id: {hypothesis_id!r}")

    def get_slice(self, event_id: str, hypothesis_id: str | None = None) -> TimeSlice:
        """Returns an event slice, optionally restricted to one explanation.

        When hypothesis_id is omitted and exactly one explanation is feasible,
        that explanation slice is returned.  With multiple feasible
        explanations use get_event_slices or pass the hypothesis id.
        """
        if hypothesis_id is not None:
            return self.get_hypothesis(hypothesis_id).get_slice(event_id)
        active = self.active_hypotheses
        if len(active) == 1:
            return active[0].get_slice(event_id)
        raise ValueError(
            f"Event {event_id!r} has {len(active)} feasible explanations; "
            "pass hypothesis_id or use get_event_slices"
        )

    def get_event_slices(self, event_id: str) -> dict[str, TimeSlice]:
        """Maps every hypothesis id to its slice for one event."""
        return {
            hypothesis.hypothesis_id: hypothesis.get_slice(event_id)
            for hypothesis in self.hypotheses
            if event_id in hypothesis.event_slices
        }

    def conservative_slice(self, event_id: str) -> TimeSlice:
        """Returns the enclosing hull of all feasible explanation slices.

        This is the single most conservative time slice for the event while
        evidence leaves multiple explanations open.  The per-explanation
        slices remain available via get_event_slices.
        """
        active = self.active_hypotheses
        if not active:
            raise ValueError(f"No feasible explanation for event {event_id!r}")
        hull = active[0].get_slice(event_id)
        for hypothesis in active[1:]:
            hull = hull.hull(hypothesis.get_slice(event_id))
        return hull

    def to_dict(self) -> dict[str, Any]:
        """Returns a JSON-serializable dictionary representation."""
        return {
            "version": self.version,
            "evidence_revision": self.evidence_revision,
            "inferred_generation_pair": self.inferred_generation_pair,
            "event_ids": list(self.event_ids),
            "options": dataclasses.asdict(self.options),
            "hypotheses": [h.to_dict() for h in self.hypotheses],
            "active_hypothesis_ids": [h.hypothesis_id for h in self.active_hypotheses],
        }

    def to_json(self, indent: int | None = 2) -> str:
        """Serializes the result to a JSON string."""
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)


# ---------------------------------------------------------------------------
# Analysis engine
# ---------------------------------------------------------------------------

_NODE_TRUE_PRE = "true_origin_pre"
_NODE_TRUE_POST = "true_origin_post"
_NODE_CLOCK_PRE = "clock_origin_pre"
_NODE_CLOCK_POST = "clock_origin_post"


def _resolve_generation_pair(
    store: EvidenceStore, options: TimeAnalysisOptions
) -> tuple[BootGeneration, BootGeneration, bool]:
    generation_ids = list(store.generations.keys())
    pre_id = options.pre_outage_generation_id
    post_id = options.post_outage_generation_id
    inferred = False
    if pre_id is None and post_id is None:
        if len(generation_ids) == 2:
            pre_id, post_id = generation_ids[0], generation_ids[1]
            inferred = True
        else:
            raise ValueError(
                "The outage pair must be given explicitly via "
                "TimeAnalysisOptions(pre_outage_generation_id=..., "
                "post_outage_generation_id=...); registered generations: "
                f"{generation_ids}"
            )
    if pre_id not in store.generations:
        raise ValueError(f"Unknown pre-outage generation id: {pre_id!r}")
    if post_id not in store.generations:
        raise ValueError(f"Unknown post-outage generation id: {post_id!r}")
    if pre_id == post_id:
        raise ValueError("pre-outage and post-outage generations must be distinct")
    return store.generations[pre_id], store.generations[post_id], inferred


def _generation_tick_values(store: EvidenceStore, generation_id: str) -> list[int]:
    ticks: list[int] = []
    ticks.extend(
        event.tick for event in store.events if event.generation_id == generation_id
    )
    ticks.extend(
        reading.tick
        for reading in store.clock_readings
        if reading.generation_id == generation_id
    )
    ticks.extend(
        calibration.tick
        for calibration in store.calibrations
        if calibration.generation_id == generation_id
    )
    return ticks


def _add_common_constraints(
    solver: _DifferenceConstraintSolver,
    store: EvidenceStore,
    pre_generation: BootGeneration,
    post_generation: BootGeneration,
    options: TimeAnalysisOptions,
) -> tuple[int, int, int]:
    """Adds evidence and state constraints shared by both explanations.

    Returns the last observed pre-outage tick, the archive tick and the
    archive elapsed nanoseconds.
    """
    pre_id = pre_generation.generation_id
    post_id = post_generation.generation_id

    for reading in store.clock_readings:
        generation = store.generations.get(reading.generation_id)
        if generation is None:
            raise ValueError(
                f"ClockReading {reading.reading_id!r} references unknown "
                f"generation {reading.generation_id!r}"
            )
        if reading.generation_id == pre_id:
            clock_node = _NODE_CLOCK_PRE
        elif reading.generation_id == post_id:
            clock_node = _NODE_CLOCK_POST
        else:
            continue
        elapsed = generation.elapsed_nanoseconds(reading.tick)
        origin_clock_center = reading.clock_time_ns - elapsed
        solver.add_unary_interval(
            clock_node,
            origin_clock_center - reading.uncertainty_ns,
            origin_clock_center + reading.uncertainty_ns,
            f"clock reading {reading.reading_id} at "
            f"{reading.generation_id} tick {reading.tick}",
        )

    for calibration in store.calibrations:
        generation = store.generations.get(calibration.generation_id)
        if generation is None:
            raise ValueError(
                f"ClockCalibration {calibration.calibration_id!r} references "
                f"unknown generation {calibration.generation_id!r}"
            )
        if calibration.generation_id == pre_id:
            true_node = _NODE_TRUE_PRE
        elif calibration.generation_id == post_id:
            true_node = _NODE_TRUE_POST
        else:
            continue
        elapsed = generation.elapsed_nanoseconds(calibration.tick)
        origin_true_center = calibration.reference_time_ns - elapsed
        anchor_suffix = " (new clock anchor)" if calibration.kind == "anchor" else ""
        solver.add_unary_interval(
            true_node,
            origin_true_center - calibration.uncertainty_ns,
            origin_true_center + calibration.uncertainty_ns,
            f"calibration {calibration.calibration_id} at "
            f"{calibration.generation_id} tick {calibration.tick}" + anchor_suffix,
        )

    pre_ticks = _generation_tick_values(store, pre_id)
    if not pre_ticks:
        raise ValueError(f"Pre-outage generation {pre_id!r} has no counter evidence")
    last_pre_tick = max(pre_ticks)
    archive_tick = (
        options.archive_tick if options.archive_tick is not None else last_pre_tick
    )
    last_pre_elapsed = pre_generation.elapsed_nanoseconds(last_pre_tick)

    # State ordering: the post-outage origin is no earlier than the last
    # observed pre-outage counter point plus the minimum outage gap.
    ordering_label = (
        f"state ordering: post-outage boot ({post_id}) follows the last "
        f"pre-outage tick {last_pre_tick} of {pre_id}"
    )
    if options.minimum_outage_ns:
        ordering_label += f" plus minimum outage {options.minimum_outage_ns}ns"
    solver.add_edge(
        _NODE_TRUE_POST,
        _NODE_TRUE_PRE,
        -(last_pre_elapsed + options.minimum_outage_ns),
        ordering_label,
    )

    return (
        last_pre_tick,
        archive_tick,
        pre_generation.elapsed_nanoseconds(archive_tick),
    )


def _evaluate_hypothesis(
    hypothesis_id: str,
    store: EvidenceStore,
    options: TimeAnalysisOptions,
    pre_generation: BootGeneration,
    post_generation: BootGeneration,
    build_extra,
) -> HypothesisResult:
    """Builds and solves the constraint network for one explanation."""
    solver = _DifferenceConstraintSolver()
    solver.add_node(_NODE_TRUE_PRE)
    solver.add_node(_NODE_TRUE_POST)
    solver.add_node(_NODE_CLOCK_PRE)
    solver.add_node(_NODE_CLOCK_POST)

    last_pre_tick, archive_tick, archive_elapsed = _add_common_constraints(
        solver,
        store,
        pre_generation,
        post_generation,
        options,
    )

    constraints: list[str] = [
        f"Explicit boot generations: {pre_generation.generation_id} "
        f"(tick unit {pre_generation.tick_unit_ns}ns) -> "
        f"{post_generation.generation_id} (tick unit "
        f"{post_generation.tick_unit_ns}ns)",
        f"State ordering: {post_generation.generation_id} origin is after "
        f"pre-outage tick {last_pre_tick}; archive tick {archive_tick}",
    ]
    build_extra(solver, constraints, archive_tick, archive_elapsed)

    outcome = solver.solve()
    title = HYPOTHESIS_TITLES[hypothesis_id]

    if not outcome.feasible:
        return HypothesisResult(
            hypothesis_id=hypothesis_id,
            title=title,
            status=HYPOTHESIS_STATUS_EXCLUDED,
            event_slices={},
            origin_slices={},
            constraints=tuple(constraints),
            conflict=tuple(outcome.conflict),
        )

    bounds = outcome.bounds
    origin_slices = {
        pre_generation.generation_id: TimeSlice(*bounds[_NODE_TRUE_PRE]),
        post_generation.generation_id: TimeSlice(*bounds[_NODE_TRUE_POST]),
    }

    event_slices: dict[str, TimeSlice] = {}
    for event in store.events:
        if event.generation_id == pre_generation.generation_id:
            true_node = _NODE_TRUE_PRE
            generation = pre_generation
        elif event.generation_id == post_generation.generation_id:
            true_node = _NODE_TRUE_POST
            generation = post_generation
        else:
            raise ValueError(
                f"Event {event.event_id!r} belongs to generation "
                f"{event.generation_id!r}, which is neither the pre-outage "
                f"({pre_generation.generation_id!r}) nor post-outage "
                f"({post_generation.generation_id!r}) generation"
            )
        origin_lower, origin_upper = bounds[true_node]
        elapsed = generation.elapsed_nanoseconds(event.tick)
        event_slices[event.event_id] = TimeSlice(
            origin_lower + elapsed if origin_lower is not None else None,
            origin_upper + elapsed if origin_upper is not None else None,
        )

    return HypothesisResult(
        hypothesis_id=hypothesis_id,
        title=title,
        status=HYPOTHESIS_STATUS_FEASIBLE,
        event_slices=event_slices,
        origin_slices=origin_slices,
        constraints=tuple(constraints),
        conflict=(),
    )


def run_analysis(
    store: EvidenceStore, options: TimeAnalysisOptions | None = None
) -> AnalysisResult:
    """Runs the two-explanation analysis against an evidence store.

    This is the stateless core: it always evaluates both built-in
    explanations and returns a fresh result (version 0).  Use
    OfflineTimeAnalyzer to keep versioned history across anchor additions.

    Args:
      store (EvidenceStore): append-only evidence with generations/events.
      options (Optional[TimeAnalysisOptions]): state constraints.

    Returns:
      AnalysisResult: slices for every event under each feasible hypothesis.
    """
    analysis_options = options or TimeAnalysisOptions()
    pre_generation, post_generation, inferred = _resolve_generation_pair(
        store, analysis_options
    )

    def build_archive(
        solver: _DifferenceConstraintSolver,
        constraints: list[str],
        archive_tick: int,
        archive_elapsed: int,
    ) -> None:
        archive_label = (
            "archive-restore link: post-outage clock origin equals the "
            f"archived pre-outage clock at tick {archive_tick} "
            f"(elapsed {archive_elapsed}ns"
            + (
                f" +/- {analysis_options.archive_uncertainty_ns}ns archive "
                "granularity"
                if analysis_options.archive_uncertainty_ns
                else ""
            )
            + ")"
        )
        solver.add_within(
            _NODE_CLOCK_POST,
            _NODE_CLOCK_PRE,
            archive_elapsed,
            analysis_options.archive_uncertainty_ns,
            archive_label,
        )
        constraints.append(archive_label)

        pre_accuracy_label = (
            "state constraint: trusted pre-outage clock offset from true "
            f"time within {analysis_options.pre_outage_clock_uncertainty_ns}ns"
        )
        solver.add_within(
            _NODE_CLOCK_PRE,
            _NODE_TRUE_PRE,
            0,
            analysis_options.pre_outage_clock_uncertainty_ns,
            pre_accuracy_label,
        )
        constraints.append(pre_accuracy_label)

    def build_continuous(
        solver: _DifferenceConstraintSolver,
        constraints: list[str],
        archive_tick: int,
        archive_elapsed: int,
    ) -> None:
        pre_accuracy_label = (
            "state constraint: trusted pre-outage clock offset from true "
            f"time within {analysis_options.pre_outage_clock_uncertainty_ns}ns"
        )
        solver.add_within(
            _NODE_CLOCK_PRE,
            _NODE_TRUE_PRE,
            0,
            analysis_options.pre_outage_clock_uncertainty_ns,
            pre_accuracy_label,
        )
        constraints.append(pre_accuracy_label)

        post_accuracy_label = (
            "state constraint: post-outage clock remains correct within "
            f"{analysis_options.post_outage_clock_uncertainty_ns}ns "
            "(clock continuous, no archive restore)"
        )
        solver.add_within(
            _NODE_CLOCK_POST,
            _NODE_TRUE_POST,
            0,
            analysis_options.post_outage_clock_uncertainty_ns,
            post_accuracy_label,
        )
        constraints.append(post_accuracy_label)

    hypotheses = [
        _evaluate_hypothesis(
            HYPOTHESIS_ARCHIVE_RESTORED,
            store,
            analysis_options,
            pre_generation,
            post_generation,
            build_archive,
        ),
        _evaluate_hypothesis(
            HYPOTHESIS_CLOCK_CONTINUOUS,
            store,
            analysis_options,
            pre_generation,
            post_generation,
            build_continuous,
        ),
    ]

    return AnalysisResult(
        version=0,
        evidence_revision=store.revision,
        hypotheses=hypotheses,
        event_ids=[event.event_id for event in store.events],
        options=analysis_options,
        inferred_generation_pair=inferred,
    )


# ---------------------------------------------------------------------------
# Stateful offline interface with versioned conclusions
# ---------------------------------------------------------------------------


class OfflineTimeAnalyzer:
    """Offline time analysis interface with append-only evidence and history.

    Typical usage:

        analyzer = OfflineTimeAnalyzer()
        analyzer.register_boot_generation("gen-1", tick_unit_ns=10**9)
        analyzer.register_boot_generation("gen-2", tick_unit_ns=10**9)
        analyzer.add_event("event-1", "gen-1", tick=1800)
        first = analyzer.analyze()
        analyzer.add_clock_anchor("anchor-2", "gen-2", tick=600, ...)
        second = analyzer.analyze()
        old = analyzer.get_result(1)
        analyzer.get_raw_tick("event-1")

    The pre-exclusion conclusion stays available in get_result(1) after a
    newer anchor prunes one explanation; raw ticks stay available through
    get_raw_tick and the store.

    Attributes:
      store (EvidenceStore): the append-only raw evidence archive.
      options (TimeAnalysisOptions): default state constraints.
    """

    def __init__(
        self,
        store: EvidenceStore | None = None,
        options: TimeAnalysisOptions | None = None,
    ) -> None:
        self.store = store or EvidenceStore()
        self.options = options or TimeAnalysisOptions()
        self._results: list[AnalysisResult] = []

    def register_boot_generation(
        self,
        generation_id: str,
        tick_unit_ns: int = DEFAULT_TICK_UNIT_NANOSECONDS,
        counter_zero_tick: int = 0,
        label: str | None = None,
    ) -> BootGeneration:
        """Accepts an explicit boot generation."""
        generation = BootGeneration(
            generation_id=generation_id,
            tick_unit_ns=tick_unit_ns,
            counter_zero_tick=counter_zero_tick,
            label=label,
        )
        return self.store.add_generation(generation)

    def add_snapshot(
        self,
        snapshot_id: str,
        sequence: int | None = None,
        label: str | None = None,
        acquired_at_ns: Any = None,
    ) -> Snapshot:
        """Registers a forensic snapshot."""
        return self.store.add_snapshot(
            Snapshot(
                snapshot_id=snapshot_id,
                sequence=sequence,
                label=label,
                acquired_at_ns=acquired_at_ns,
            )
        )

    def add_event(
        self,
        event_id: str,
        generation_id: str,
        tick: int,
        snapshot_id: str | None = None,
        label: str | None = None,
    ) -> Event:
        """Adds an event with its faithful raw counter tick."""
        return self.store.add_event(
            Event(
                event_id=event_id,
                generation_id=generation_id,
                tick=tick,
                snapshot_id=snapshot_id,
                label=label,
            )
        )

    def add_clock_reading(
        self,
        reading_id: str,
        generation_id: str,
        tick: int,
        clock_time_ns: Any,
        uncertainty_ns: int = 0,
        snapshot_id: str | None = None,
        label: str | None = None,
    ) -> ClockReading:
        """Adds a device clock reading preserved in a snapshot."""
        return self.store.add_clock_reading(
            ClockReading(
                reading_id=reading_id,
                generation_id=generation_id,
                tick=tick,
                clock_time_ns=clock_time_ns,
                uncertainty_ns=uncertainty_ns,
                snapshot_id=snapshot_id,
                label=label,
            )
        )

    def add_calibration(
        self,
        calibration_id: str,
        generation_id: str,
        tick: int,
        reference_time_ns: Any,
        uncertainty_ns: int = 0,
        kind: str = "calibration",
        source: str | None = None,
        label: str | None = None,
    ) -> ClockCalibration:
        """Adds an optional clock calibration record (校时记录)."""
        return self.store.add_calibration(
            ClockCalibration(
                calibration_id=calibration_id,
                generation_id=generation_id,
                tick=tick,
                reference_time_ns=reference_time_ns,
                uncertainty_ns=uncertainty_ns,
                kind=kind,
                source=source,
                label=label,
            )
        )

    def add_clock_anchor(
        self,
        anchor_id: str,
        generation_id: str,
        tick: int,
        reference_time: Any,
        uncertainty_ns: int = 0,
        source: str | None = None,
        label: str | None = None,
    ) -> ClockCalibration:
        """Adds a new authoritative clock anchor (新时钟锚点)."""
        return self.store.add_calibration(
            ClockCalibration.anchor(
                anchor_id=anchor_id,
                generation_id=generation_id,
                tick=tick,
                reference_time=reference_time,
                uncertainty_ns=uncertainty_ns,
                source=source,
                label=label,
            )
        )

    def load_evidence(
        self,
        boot_generations: list[BootGeneration] | None = None,
        snapshots: list[Snapshot] | None = None,
        events: list[Event] | None = None,
        clock_readings: list[ClockReading] | None = None,
        calibrations: list[ClockCalibration] | None = None,
    ) -> "OfflineTimeAnalyzer":
        """Bulk-loads evidence records into the store."""
        for generation in boot_generations or []:
            self.store.add_generation(generation)
        for snapshot in snapshots or []:
            self.store.add_snapshot(snapshot)
        for event in events or []:
            self.store.add_event(event)
        for reading in clock_readings or []:
            self.store.add_clock_reading(reading)
        for calibration in calibrations or []:
            self.store.add_calibration(calibration)
        return self

    def analyze(self, options: TimeAnalysisOptions | None = None) -> AnalysisResult:
        """Runs the analysis and appends a new versioned result."""
        result = run_analysis(self.store, options or self.options)
        version = len(self._results) + 1
        result.version = version
        result.evidence_revision = self.store.revision
        self._results.append(result)
        return result

    def refine_with_anchor(
        self,
        anchor_id: str,
        generation_id: str,
        tick: int,
        reference_time: Any,
        uncertainty_ns: int = 0,
        source: str | None = None,
        options: TimeAnalysisOptions | None = None,
    ) -> AnalysisResult:
        """Adds a new clock anchor and runs a new analysis version."""
        self.add_clock_anchor(
            anchor_id=anchor_id,
            generation_id=generation_id,
            tick=tick,
            reference_time=reference_time,
            uncertainty_ns=uncertainty_ns,
            source=source,
        )
        return self.analyze(options)

    @property
    def history(self) -> tuple[AnalysisResult, ...]:
        """Tuple of all analysis versions, oldest first."""
        return tuple(self._results)

    @property
    def versions(self) -> list[int]:
        """List of retained analysis version numbers."""
        return [result.version for result in self._results]

    @property
    def latest(self) -> AnalysisResult | None:
        """The most recent analysis result, or None before first analyze."""
        if not self._results:
            return None
        return self._results[-1]

    def get_result(self, version: int) -> AnalysisResult:
        """Returns a retained analysis result by version number.

        The pre-exclusion conclusion remains available even after a newer
        anchor prunes a hypothesis.
        """
        if version < 1 or version > len(self._results):
            raise KeyError(f"Unknown analysis version: {version!r}")
        return self._results[version - 1]

    def get_analysis(self, version: int) -> AnalysisResult:
        """Alias for get_result."""
        return self.get_result(version)

    def get_raw_tick(self, event_id: str) -> int:
        """Returns the original raw counter tick of an event."""
        return self.store.raw_tick(event_id)


#: Aliases for callers that prefer alternative interface names.
TimeAnalyzer = OfflineTimeAnalyzer
TimeAnalysisSession = OfflineTimeAnalyzer
ForensicTimeAnalyzer = OfflineTimeAnalyzer
AnalysisSession = OfflineTimeAnalyzer

#: Alternative terminology aliases.
TimeAnalysis = OfflineTimeAnalyzer
TimeAnalysisResult = AnalysisResult
Hypothesis = HypothesisResult
TimeInterval = TimeSlice
ForensicSnapshot = Snapshot
TimelineEvent = Event


def analyze_timeline(
    *,
    boot_generations: list[BootGeneration],
    events: list[Event],
    snapshots: list[Snapshot] | None = None,
    clock_readings: list[ClockReading] | None = None,
    calibrations: list[ClockCalibration] | None = None,
    options: TimeAnalysisOptions | None = None,
) -> AnalysisResult:
    """One-shot offline time analysis interface.

    Accepts explicit boot generations and optional calibration records and
    returns both feasible explanations with per-event time slices.  For
    repeated refinement with new anchors and version history use
    OfflineTimeAnalyzer.

    Args:
      boot_generations: explicit boot generations (two around the outage when
          no explicit pair is given).
      events: events carrying faithful raw ticks.
      snapshots: optional forensic snapshots provenance records.
      clock_readings: optional device clock readings from the snapshots.
      calibrations: optional 校时记录 / authoritative anchors.
      options: optional state constraints.

    Returns:
      AnalysisResult: version-1 result with all evaluated hypotheses.
    """
    analyzer = OfflineTimeAnalyzer(options=options)
    analyzer.load_evidence(
        boot_generations=boot_generations,
        snapshots=snapshots,
        events=events,
        clock_readings=clock_readings,
        calibrations=calibrations,
    )
    return analyzer.analyze()


#: Functional aliases.
analyze_time_slices = analyze_timeline
reconstruct_time_slices = analyze_timeline
analyze = analyze_timeline
reconstruct = analyze_timeline


__all__ = [
    "AnalysisResult",
    "AnalysisSession",
    "BootGeneration",
    "ClockAnchor",
    "ClockCalibration",
    "ClockReading",
    "CalibrationRecord",
    "EvidenceStore",
    "EvidenceVault",
    "Event",
    "ForensicTimeAnalyzer",
    "HYPOTHESIS_CLOCK_CONTINUOUS",
    "HYPOTHESIS_ARCHIVE_RESTORED",
    "HYPOTHESIS_IDS",
    "HYPOTHESIS_STATUS_EXCLUDED",
    "HYPOTHESIS_STATUS_FEASIBLE",
    "HYPOTHESIS_TITLES",
    "OfflineTimeAnalyzer",
    "Snapshot",
    "TimeAnalysisOptions",
    "TimeAnalysisSession",
    "TimeAnalyzer",
    "TimePoint",
    "TimeSlice",
    "analyze_time_slices",
    "analyze_timeline",
    "coerce_time_nanoseconds",
    "datetime_to_nanoseconds",
    "format_iso8601_nanoseconds",
    "iso8601_to_nanoseconds",
    "reconstruct_time_slices",
    "analyze",
    "reconstruct",
    "ForensicSnapshot",
    "Hypothesis",
    "TimeAnalysis",
    "TimeAnalysisResult",
    "TimeInterval",
    "TimelineEvent",
]
