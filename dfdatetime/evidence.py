"""Evidence-grade time intervals for date and time values.

The concrete dfDateTime implementations describe source encodings such as FAT
date/time (2 second resolution), POSIX timestamps (nanosecond resolution) and
FILETIME host file times (100 nanosecond resolution). The precision attribute
records the source resolution, whereas the number of fractional digits in an
ISO 8601 string is chosen by the formatter and can exceed the resolution
actually supported by the source evidence. The displayed digits must therefore
not be read as proof of precision at that scale.

This module adds an evidence layer that preserves the source resolution, the
rounding direction of the source quantization and the resulting interval
bounds (including unknown bounds) across serialization and deserialization.
Serialized records written by older dfDateTime versions, which only contain a
plain DateTimeValues dictionary, are read as pending-verification evidence with
conservative bounds. The comparison interface returns an explicit
IntervalComparison result that states whether two intervals overlap.
"""

import copy
import json

from dfdatetime import definitions
from dfdatetime import interface
from dfdatetime import posix_time
from dfdatetime import serializer

# The evidence envelope type marker and serialization schema version.
EVIDENCE_TYPE = "TimeEvidence"
EVIDENCE_SCHEMA_VERSION = 1

# Rounding directions used when a source value is quantized to its resolution
# grid. The value is stored as a stable string so it survives serialization.
ROUND_DOWN = "round_down"
ROUND_UP = "round_up"
ROUND_NEAREST = "round_nearest"
ROUND_UNKNOWN = "round_unknown"


class RoundingDirection:
    """Rounding directions of source timestamp quantization."""

    DOWN = ROUND_DOWN
    UP = ROUND_UP
    NEAREST = ROUND_NEAREST
    UNKNOWN = ROUND_UNKNOWN

    VALUES = frozenset((ROUND_DOWN, ROUND_UP, ROUND_NEAREST, ROUND_UNKNOWN))


# Verification status of an evidence time record.
STATUS_VERIFIED = "verified"
STATUS_PENDING_VERIFICATION = "pending_verification"


class EvidenceStatus:
    """Verification status of an evidence time record."""

    VERIFIED = STATUS_VERIFIED
    PENDING_VERIFICATION = STATUS_PENDING_VERIFICATION

    VALUES = frozenset((STATUS_VERIFIED, STATUS_PENDING_VERIFICATION))


# Explicit interval comparison relations.
RELATION_OVERLAP = "overlap"
RELATION_BEFORE = "before"
RELATION_AFTER = "after"
RELATION_UNKNOWN = "unknown"


class IntervalRelation:
    """Relations returned by an interval comparison."""

    OVERLAP = RELATION_OVERLAP
    BEFORE = RELATION_BEFORE
    AFTER = RELATION_AFTER
    UNKNOWN = RELATION_UNKNOWN

    VALUES = frozenset(
        (RELATION_OVERLAP, RELATION_BEFORE, RELATION_AFTER, RELATION_UNKNOWN)
    )


# Resolution grid size in nanoseconds for every supported precision token.
_PRECISION_GRID_NANOSECONDS = {
    definitions.PRECISION_1_DAY: (
        definitions.SECONDS_PER_DAY * definitions.NANOSECONDS_PER_SECOND
    ),
    definitions.PRECISION_1_HOUR: 3600 * definitions.NANOSECONDS_PER_SECOND,
    definitions.PRECISION_1_MINUTE: 60 * definitions.NANOSECONDS_PER_SECOND,
    definitions.PRECISION_1_SECOND: definitions.NANOSECONDS_PER_SECOND,
    definitions.PRECISION_2_SECONDS: 2 * definitions.NANOSECONDS_PER_SECOND,
    definitions.PRECISION_100_MILLISECONDS: (
        100 * definitions.NANOSECONDS_PER_MILLISECOND
    ),
    definitions.PRECISION_10_MILLISECONDS: (
        10 * definitions.NANOSECONDS_PER_MILLISECOND
    ),
    definitions.PRECISION_1_MILLISECOND: definitions.NANOSECONDS_PER_MILLISECOND,
    definitions.PRECISION_100_MICROSECONDS: (
        100 * definitions.NANOSECONDS_PER_MICROSECOND
    ),
    definitions.PRECISION_10_MICROSECONDS: (
        10 * definitions.NANOSECONDS_PER_MICROSECOND
    ),
    definitions.PRECISION_1_MICROSECOND: definitions.NANOSECONDS_PER_MICROSECOND,
    definitions.PRECISION_100_NANOSECONDS: 100,
    definitions.PRECISION_10_NANOSECONDS: 10,
    definitions.PRECISION_1_NANOSECOND: 1,
}

# Number of fractional-second decimal digits the resolution can support.
_PRECISION_FRACTION_DIGITS = {
    definitions.PRECISION_1_DAY: 0,
    definitions.PRECISION_1_HOUR: 0,
    definitions.PRECISION_1_MINUTE: 0,
    definitions.PRECISION_1_SECOND: 0,
    definitions.PRECISION_2_SECONDS: 0,
    definitions.PRECISION_100_MILLISECONDS: 1,
    definitions.PRECISION_10_MILLISECONDS: 2,
    definitions.PRECISION_1_MILLISECOND: 3,
    definitions.PRECISION_100_MICROSECONDS: 4,
    definitions.PRECISION_10_MICROSECONDS: 5,
    definitions.PRECISION_1_MICROSECOND: 6,
    definitions.PRECISION_100_NANOSECONDS: 7,
    definitions.PRECISION_10_NANOSECONDS: 8,
    definitions.PRECISION_1_NANOSECOND: 9,
}

# Human readable source labels keyed by the concrete DateTimeValues class name.
_SOURCE_LABELS = {
    "APFSTime": "APFS",
    "CocoaTime": "COCOA",
    "DelphiDateTime": "DELPHI",
    "DotNetDateTime": "DOTNET",
    "FATDateTime": "FAT",
    "FATTimestamp": "FAT",
    "Filetime": "HOST_FILETIME",
    "GolangTime": "GOLANG",
    "HFSDateTime": "HFS",
    "JavaTime": "JAVA",
    "OLEAutomationDate": "OLE_AUTOMATION",
    "PosixTime": "POSIX",
    "PosixTimeInMilliseconds": "POSIX",
    "PosixTimeInMicroseconds": "POSIX",
    "PosixTimeInNanoseconds": "POSIX_NANOSECOND",
    "RFC2579DateTime": "RFC2579",
    "Systemtime": "HOST_SYSTEMTIME",
    "TimeElements": "TIME_ELEMENTS",
    "TimeElementsInMilliseconds": "TIME_ELEMENTS",
    "TimeElementsInMicroseconds": "TIME_ELEMENTS",
    "TimeElementsInNanoseconds": "TIME_ELEMENTS_NANOSECOND",
    "UUIDTime": "UUID",
    "WebKitTime": "WEBKIT",
}

_ROUNDING_LABELS = {
    ROUND_DOWN: "向下取整/截断，记录值是分辨率区间的起点",
    ROUND_UP: "向上取整，记录值是分辨率区间的终点",
    ROUND_NEAREST: "舍入到最近分辨率刻度",
    ROUND_UNKNOWN: "舍入方向未知，按保守展宽区间处理",
}

_RELATION_LABELS = {
    RELATION_OVERLAP: "OVERLAP（区间重叠）",
    RELATION_BEFORE: "BEFORE（第一条区间完全在第二条之前，不重叠）",
    RELATION_AFTER: "AFTER（第一条区间完全在第二条之后，不重叠）",
    RELATION_UNKNOWN: "UNKNOWN（边界或核验状态不足，无法明确比较）",
}


def format_nanoseconds_as_iso8601(nanoseconds):
    """Formats a POSIX nanosecond timestamp as an ISO 8601 UTC string.

    Args:
      nanoseconds (int): number of nanoseconds since January 1, 1970
          00:00:00 UTC, or None if the bound is unknown.

    Returns:
      str: ISO 8601 string with nine fractional digits and a +00:00 offset,
          or None if nanoseconds is None.
    """
    if nanoseconds is None:
        return None

    date_time_values = posix_time.PosixTimeInNanoseconds(timestamp=nanoseconds)
    date_time_string = date_time_values.CopyToDateTimeString()
    if date_time_string is None:
        return None

    return date_time_string.replace(" ", "T") + "+00:00"


def _date_time_anchor_nanoseconds(date_time_values):
    """Retrieves the represented timestamp anchor in POSIX nanoseconds.

    Uses the public position timestamp API so the result follows the same
    precision remainder scaling as the rest of dfDateTime.

    Args:
      date_time_values (dfdatetime.DateTimeValues): date and time values.

    Returns:
      int: anchor in nanoseconds since the POSIX epoch, or None if the
      timestamp cannot be determined.
    """
    seconds, remainder = date_time_values.CopyToPosixTimestampWithFractionOfSecond()
    if seconds is None:
        return None

    grid_nanoseconds = _PRECISION_GRID_NANOSECONDS.get(date_time_values.precision)
    if remainder is None or grid_nanoseconds is None:
        return seconds * definitions.NANOSECONDS_PER_SECOND

    return seconds * definitions.NANOSECONDS_PER_SECOND + remainder * grid_nanoseconds


def interval_from_date_time_values(date_time_values, rounding_direction=ROUND_DOWN):
    """Builds the uncertainty interval for date and time values.

    Args:
      date_time_values (dfdatetime.DateTimeValues): date and time values.
      rounding_direction (str): rounding direction of the source quantization,
          one of the ROUND_* constants.

    Returns:
      TimeInterval: uncertainty interval in POSIX nanoseconds.
    """
    anchor_nanoseconds = _date_time_anchor_nanoseconds(date_time_values)
    return TimeInterval.FromAnchor(
        anchor_nanoseconds, date_time_values.precision, rounding_direction
    )


class TimeInterval:
    """A half-open time interval [start_ns, end_ns) in POSIX nanoseconds.

    A bound value of None means the bound is not established (unknown), rather
    than infinity. Intervals derived from source resolution cover the range of
    true times consistent with the recorded, quantized value.

    Attributes:
      start_ns (Optional[int]): inclusive lower bound in nanoseconds, or None
          if the lower bound is unknown.
      end_ns (Optional[int]): exclusive upper bound in nanoseconds, or None
          if the upper bound is unknown.
      precision (Optional[str]): source precision token used to derive the
          interval.
      rounding_direction (Optional[str]): rounding direction used to derive
          the interval.
    """

    def __init__(
        self,
        start_ns=None,
        end_ns=None,
        precision=None,
        rounding_direction=None,
    ):
        """Initializes a time interval.

        Args:
          start_ns (Optional[int]): inclusive lower bound in nanoseconds.
          end_ns (Optional[int]): exclusive upper bound in nanoseconds.
          precision (Optional[str]): source precision token.
          rounding_direction (Optional[str]): rounding direction.

        Raises:
          ValueError: if both bounds are known and the start is after the end.
        """
        if start_ns is not None and end_ns is not None and start_ns > end_ns:
            raise ValueError(
                f"Invalid time interval: start {start_ns:d} is after "
                f"end {end_ns:d}."
            )

        self.start_ns = start_ns
        self.end_ns = end_ns
        self.precision = precision
        self.rounding_direction = rounding_direction

    @property
    def start(self):
        """Optional[int]: inclusive lower bound in nanoseconds."""
        return self.start_ns

    @property
    def end(self):
        """Optional[int]: exclusive upper bound in nanoseconds."""
        return self.end_ns

    @property
    def lower_bound_ns(self):
        """Optional[int]: inclusive lower bound in nanoseconds."""
        return self.start_ns

    @property
    def upper_bound_ns(self):
        """Optional[int]: exclusive upper bound in nanoseconds."""
        return self.end_ns

    @property
    def has_known_bounds(self):
        """bool: True if both bounds are established."""
        return self.start_ns is not None and self.end_ns is not None

    @property
    def duration_ns(self):
        """Optional[int]: interval width in nanoseconds."""
        if not self.has_known_bounds:
            return None
        return self.end_ns - self.start_ns

    @classmethod
    def FromAnchor(cls, anchor_nanoseconds, precision, rounding_direction=ROUND_DOWN):
        """Creates an interval around a recorded anchor and resolution.

        Args:
          anchor_nanoseconds (Optional[int]): timestamp represented by the
              record, in POSIX nanoseconds.
          precision (Optional[str]): source precision token from
              definitions.PRECISION_VALUES.
          rounding_direction (str): rounding direction of the source
              quantization.

        Returns:
          TimeInterval: the corresponding uncertainty interval, or an interval
          with unknown bounds if the anchor or resolution is not available.

        Raises:
          ValueError: if the rounding direction is unsupported.
        """
        if rounding_direction not in RoundingDirection.VALUES:
            raise ValueError(f"Unsupported rounding direction: {rounding_direction!s}.")

        grid_nanoseconds = _PRECISION_GRID_NANOSECONDS.get(precision)
        if anchor_nanoseconds is None or grid_nanoseconds is None:
            return cls(
                None,
                None,
                precision=precision,
                rounding_direction=rounding_direction,
            )

        if rounding_direction == ROUND_UP:
            # The encoded value is the upper grid edge after ceiling.
            start_ns = anchor_nanoseconds - grid_nanoseconds
            end_ns = anchor_nanoseconds
        elif rounding_direction == ROUND_NEAREST:
            half_grid = grid_nanoseconds // 2
            start_ns = anchor_nanoseconds - half_grid
            end_ns = anchor_nanoseconds + (grid_nanoseconds - half_grid)
        elif rounding_direction == ROUND_UNKNOWN:
            # Union of the floor, ceiling and nearest bins that could produce
            # the grid-aligned recorded value.
            start_ns = anchor_nanoseconds - grid_nanoseconds
            end_ns = anchor_nanoseconds + grid_nanoseconds
        else:
            # ROUND_DOWN: truncation/floor to the grid, the recorded value is
            # the start of the resolution bin.
            start_ns = anchor_nanoseconds
            end_ns = anchor_nanoseconds + grid_nanoseconds

        return cls(
            start_ns,
            end_ns,
            precision=precision,
            rounding_direction=rounding_direction,
        )

    @classmethod
    def Unknown(cls, precision=None, rounding_direction=ROUND_UNKNOWN):
        """Creates an interval with unknown bounds.

        Args:
          precision (Optional[str]): source precision token, if known.
          rounding_direction (str): rounding direction, defaulting to unknown.

        Returns:
          TimeInterval: interval whose bounds are not established.
        """
        return cls(
            None,
            None,
            precision=precision,
            rounding_direction=rounding_direction,
        )

    def contains_nanoseconds(self, nanoseconds):
        """Determines whether a timestamp lies inside the interval.

        Args:
          nanoseconds (int): timestamp in POSIX nanoseconds.

        Returns:
          Optional[bool]: True if contained, False if outside, or None if the
          interval bounds are unknown.
        """
        if not self.has_known_bounds:
            return None
        return self.start_ns <= nanoseconds < self.end_ns

    def overlaps(self, other):
        """Determines whether this interval overlaps another.

        Args:
          other (TimeInterval): interval to compare against.

        Returns:
          Optional[bool]: True if the intervals overlap, False if they are
          disjoint (including adjacent boundaries), or None if either interval
          has unknown bounds.
        """
        comparison = compare_intervals(self, other)
        return comparison.overlap

    def intersection(self, other):
        """Calculates the intersection with another interval.

        Args:
          other (TimeInterval): interval to intersect with.

        Returns:
          TimeInterval: overlapping interval, or None if the intervals do not
          overlap or bounds are unknown.
        """
        comparison = compare_intervals(self, other)
        return comparison.intersection

    def compare(self, other):
        """Compares this interval with another interval.

        Args:
          other (TimeInterval): interval to compare against.

        Returns:
          IntervalComparison: explicit comparison result.
        """
        return compare_intervals(self, other)

    def ToSerializableDict(self):
        """Copies the interval to a serializable dictionary.

        Returns:
          dict[str, object]: serializable dictionary.
        """
        return {
            "start_ns": self.start_ns,
            "end_ns": self.end_ns,
            "precision": self.precision,
            "rounding_direction": self.rounding_direction,
        }

    CopyToSerializableDict = ToSerializableDict

    @classmethod
    def FromSerializableDict(cls, json_dict):
        """Creates an interval from a serializable dictionary.

        Args:
          json_dict (dict[str, object]): serialized interval dictionary.

        Returns:
          TimeInterval: interval.

        Raises:
          TypeError: if the input is not a dictionary.
        """
        if not isinstance(json_dict, dict):
            raise TypeError("Interval serialized value must be a dictionary.")

        start_ns = json_dict.get("start_ns")
        if start_ns is None:
            start_ns = json_dict.get("lower_bound_ns", json_dict.get("start"))
        end_ns = json_dict.get("end_ns")
        if end_ns is None:
            end_ns = json_dict.get("upper_bound_ns", json_dict.get("end"))

        return cls(
            start_ns,
            end_ns,
            precision=json_dict.get("precision"),
            rounding_direction=json_dict.get("rounding_direction"),
        )

    def ToISO8601Bounds(self):
        """Formats the bounds as ISO 8601 UTC strings.

        Returns:
          tuple[Optional[str], Optional[str]]: start and end ISO strings.
        """
        return (
            format_nanoseconds_as_iso8601(self.start_ns),
            format_nanoseconds_as_iso8601(self.end_ns),
        )

    def __eq__(self, other):
        """Determines if the interval is equal to another interval."""
        if not isinstance(other, TimeInterval):
            return False
        return (
            self.start_ns == other.start_ns
            and self.end_ns == other.end_ns
            and self.precision == other.precision
            and self.rounding_direction == other.rounding_direction
        )

    def __repr__(self):
        """Returns a representation of the interval."""
        return (
            "TimeInterval("
            f"start_ns={self.start_ns!r}, end_ns={self.end_ns!r}, "
            f"precision={self.precision!r}, "
            f"rounding_direction={self.rounding_direction!r})"
        )


class IntervalComparison:
    """Explicit result of comparing two time intervals.

    Attributes:
      relation (str): one of the IntervalRelation constants.
      overlap (Optional[bool]): True if the intervals overlap, False if they
          are disjoint and None when the relation cannot be determined.
      conclusive (bool): True if the comparison is based on established,
          verified bounds.
      pending (bool): True if the comparison is blocked by pending evidence.
      reason (str): human readable explanation of the result.
      intersection (Optional[TimeInterval]): the overlapping interval, when
          the relation is OVERLAP.
    """

    def __init__(
        self,
        relation,
        overlap=None,
        reason="",
        conclusive=True,
        pending=False,
        intersection=None,
    ):
        """Initializes an interval comparison result."""
        self.relation = relation
        self.overlap = overlap
        self.reason = reason
        self.conclusive = conclusive
        self.pending = pending
        self.intersection = intersection

    @property
    def is_overlap(self):
        """bool: True if the comparison relation is OVERLAP."""
        return self.relation == RELATION_OVERLAP

    def ToSerializableDict(self):
        """Copies the comparison result to a serializable dictionary."""
        return {
            "relation": self.relation,
            "overlap": self.overlap,
            "conclusive": self.conclusive,
            "pending": self.pending,
            "reason": self.reason,
            "intersection": (
                self.intersection.ToSerializableDict()
                if self.intersection is not None
                else None
            ),
        }

    def __bool__(self):
        """Returns True only for a definitive overlap."""
        return self.is_overlap

    def __repr__(self):
        """Returns a representation of the comparison result."""
        return (
            "IntervalComparison("
            f"relation={self.relation!r}, overlap={self.overlap!r})"
        )


def _coerce_interval(value):
    """Coerces an evidence, interval or date-time value to a TimeInterval."""
    if isinstance(value, TimeInterval):
        return value
    if isinstance(value, TimeEvidence):
        return value.interval
    if isinstance(value, interface.DateTimeValues):
        return interval_from_date_time_values(value)
    raise TypeError(
        "Comparison expects a TimeInterval, TimeEvidence or DateTimeValues "
        f"instance, got {type(value).__name__}."
    )


def compare_intervals(first, second):
    """Compares two intervals and explicitly reports overlap.

    Args:
      first (TimeInterval|TimeEvidence|DateTimeValues): first value.
      second (TimeInterval|TimeEvidence|DateTimeValues): second value.

    Returns:
      IntervalComparison: comparison result. For two known half-open
      intervals [a_start, a_end) and [b_start, b_end) the relation is OVERLAP
      when a_start < b_end and b_start < a_end, BEFORE when the first interval
      ends at or before the second starts and AFTER in the opposite case.
      Adjacent boundaries are treated as disjoint. UNKNOWN is returned when
      either interval has unknown bounds.
    """
    first_interval = _coerce_interval(first)
    second_interval = _coerce_interval(second)

    if not first_interval.has_known_bounds:
        return IntervalComparison(
            RELATION_UNKNOWN,
            overlap=None,
            reason="First interval has unknown bounds.",
            conclusive=False,
        )
    if not second_interval.has_known_bounds:
        return IntervalComparison(
            RELATION_UNKNOWN,
            overlap=None,
            reason="Second interval has unknown bounds.",
            conclusive=False,
        )

    first_start = first_interval.start_ns
    first_end = first_interval.end_ns
    second_start = second_interval.start_ns
    second_end = second_interval.end_ns

    if first_start < second_end and second_start < first_end:
        intersection = TimeInterval(
            max(first_start, second_start),
            min(first_end, second_end),
            precision=first_interval.precision,
            rounding_direction=first_interval.rounding_direction,
        )
        return IntervalComparison(
            RELATION_OVERLAP,
            overlap=True,
            reason="The two uncertainty intervals share at least one instant.",
            intersection=intersection,
        )

    if first_end <= second_start:
        adjacent = first_end == second_start
        reason = (
            "The first interval ends at the second interval start; the "
            "half-open bins are adjacent and do not overlap."
            if adjacent
            else "The first interval is entirely before the second interval."
        )
        return IntervalComparison(RELATION_BEFORE, overlap=False, reason=reason)

    return IntervalComparison(
        RELATION_AFTER,
        overlap=False,
        reason="The first interval is entirely after the second interval.",
    )


class TimeEvidence:
    """Evidence-grade date time record with preserved resolution and bounds.

    Wraps a concrete DateTimeValues instance and carries the source resolution
    (precision), rounding direction, verification status and the derived
    uncertainty TimeInterval.

    Attributes:
      date_time (dfdatetime.DateTimeValues): wrapped date and time values.
      precision (Optional[str]): source resolution token.
      rounding_direction (str): rounding direction of the source encoding.
      status (str): EvidenceStatus value.
      source (Optional[str]): short source label such as FAT or
          POSIX_NANOSECOND.
      note (Optional[str]): optional provenance or verification note.
      interval (TimeInterval): uncertainty interval.
    """

    SCHEMA_VERSION = EVIDENCE_SCHEMA_VERSION

    def __init__(
        self,
        date_time_values,
        precision=None,
        rounding_direction=None,
        interval=None,
        status=STATUS_VERIFIED,
        source=None,
        note=None,
    ):
        """Initializes an evidence time record.

        Args:
          date_time_values (dfdatetime.DateTimeValues): date and time values.
          precision (Optional[str]): source resolution token, defaults to the
              precision of the wrapped values.
          rounding_direction (Optional[str]): rounding direction, defaults to
              ROUND_DOWN because the built-in encoders quantize by truncation.
          interval (Optional[TimeInterval]): precomputed interval, or None to
              derive one from the anchor, precision and rounding direction.
          status (str): EvidenceStatus value.
          source (Optional[str]): short source label.
          note (Optional[str]): optional note.

        Raises:
          TypeError: if date_time_values is not a DateTimeValues instance or
              interval is not a TimeInterval.
          ValueError: if the rounding direction or status is unsupported.
        """
        if not isinstance(date_time_values, interface.DateTimeValues):
            raise TypeError(
                "date_time_values must be a dfdatetime.DateTimeValues " "instance."
            )
        if interval is not None and not isinstance(interval, TimeInterval):
            raise TypeError("interval must be a TimeInterval instance.")
        if rounding_direction is not None and (
            rounding_direction not in RoundingDirection.VALUES
        ):
            raise ValueError(f"Unsupported rounding direction: {rounding_direction!s}.")
        if status not in EvidenceStatus.VALUES:
            raise ValueError(f"Unsupported evidence status: {status!s}.")

        self.date_time = date_time_values
        self.precision = precision or date_time_values.precision
        self.rounding_direction = rounding_direction or ROUND_DOWN
        self.status = status
        self.source = source or _SOURCE_LABELS.get(type(date_time_values).__name__)
        self.note = note

        if interval is None:
            anchor_nanoseconds = _date_time_anchor_nanoseconds(date_time_values)
            interval = TimeInterval.FromAnchor(
                anchor_nanoseconds,
                self.precision,
                self.rounding_direction,
            )
        self.interval = interval

        if self.interval.precision is None:
            self.interval.precision = self.precision
        if self.interval.rounding_direction is None:
            self.interval.rounding_direction = self.rounding_direction

    @classmethod
    def FromDateTimeValues(
        cls,
        date_time_values,
        precision=None,
        rounding_direction=ROUND_DOWN,
        source=None,
        status=STATUS_VERIFIED,
        note=None,
    ):
        """Creates verified evidence from date and time values.

        Args:
          date_time_values (dfdatetime.DateTimeValues): date and time values.
          precision (Optional[str]): explicit source resolution token.
          rounding_direction (str): rounding direction of the source encoding.
          source (Optional[str]): short source label.
          status (str): verification status.
          note (Optional[str]): optional note.

        Returns:
          TimeEvidence: evidence record.
        """
        return cls(
            date_time_values,
            precision=precision,
            rounding_direction=rounding_direction,
            status=status,
            source=source,
            note=note,
        )

    @classmethod
    def FromLegacyDateTimeValues(cls, date_time_values, source=None):
        """Creates pending-verification evidence from a legacy record.

        Legacy serialized records predate the evidence envelope and therefore
        do not attest the export-time resolution, rounding direction or bounds.
        The record is kept as pending verification and its interval uses the
        class default resolution with an unknown rounding direction, producing
        a conservative widened interval.

        Args:
          date_time_values (dfdatetime.DateTimeValues): deserialized legacy
              date and time values.
          source (Optional[str]): short source label.

        Returns:
          TimeEvidence: pending-verification evidence record.
        """
        return cls(
            date_time_values,
            precision=date_time_values.precision,
            rounding_direction=ROUND_UNKNOWN,
            status=STATUS_PENDING_VERIFICATION,
            source=source,
            note="Legacy serialized record without evidence metadata.",
        )

    @property
    def is_pending_verification(self):
        """bool: True if the record still needs verification."""
        return self.status == STATUS_PENDING_VERIFICATION

    @property
    def iso8601(self):
        """Optional[str]: native ISO 8601 string of the wrapped values."""
        return self.date_time.CopyToDateTimeStringISO8601()

    @property
    def precision_fraction_digits(self):
        """Optional[int]: fractional digits supported by the resolution."""
        return _PRECISION_FRACTION_DIGITS.get(self.precision)

    def compare(self, other, require_verification=True):
        """Compares this evidence with another evidence or interval.

        Args:
          other (TimeEvidence|TimeInterval|DateTimeValues): value to compare.
          require_verification (bool): if True (the default), a comparison
              involving pending-verification evidence returns UNKNOWN instead
              of adjudicating overlap. Pass False to obtain the geometric
              comparison of the conservative intervals; the result is marked
              non-conclusive.

        Returns:
          IntervalComparison: explicit comparison result.
        """
        other_interval = _coerce_interval(other)
        comparison = compare_intervals(self.interval, other_interval)

        other_evidence = other if isinstance(other, TimeEvidence) else None
        has_pending = self.is_pending_verification or (
            other_evidence is not None and other_evidence.is_pending_verification
        )
        if require_verification and has_pending:
            return IntervalComparison(
                RELATION_UNKNOWN,
                overlap=None,
                conclusive=False,
                pending=True,
                reason=(
                    "At least one record is a legacy/pending-verification "
                    "record; overlap cannot be adjudicated until the source "
                    "resolution and rounding are verified."
                ),
                intersection=comparison.intersection,
            )

        comparison.conclusive = not has_pending
        comparison.pending = has_pending
        return comparison

    def overlaps(self, other):
        """Determines whether the conservative intervals overlap geometrically.

        Unlike the compare method, this does not apply the
        pending-verification gate; use compare for the adjudication-aware
        result.

        Args:
          other (TimeEvidence|TimeInterval|DateTimeValues): value to compare.

        Returns:
          Optional[bool]: True if the intervals overlap, False if disjoint,
          or None when bounds are unknown.
        """
        return compare_intervals(self.interval, _coerce_interval(other)).overlap

    def ToSerializableDict(self):
        """Copies the evidence record to a JSON-serializable dictionary.

        Returns:
          dict[str, object]: evidence envelope containing the original
          DateTimeValues dictionary plus resolution, rounding, status and
          interval metadata.
        """
        serializable_dict = {
            "__type__": EVIDENCE_TYPE,
            "__class_name__": EVIDENCE_TYPE,
            "schema_version": self.SCHEMA_VERSION,
            "status": self.status,
            "source": self.source,
            "precision": self.precision,
            "rounding_direction": self.rounding_direction,
            "interval": self.interval.ToSerializableDict(),
            "date_time": self.date_time.CopyToSerializableDict(),
        }
        if self.note:
            serializable_dict["note"] = self.note
        return serializable_dict

    CopyToSerializableDict = ToSerializableDict

    def ToJSON(self, **json_kwargs):
        """Serializes the evidence record to a JSON string.

        Args:
          **json_kwargs: additional keyword arguments for json.dumps.

        Returns:
          str: JSON representation of the evidence envelope.
        """
        json_kwargs.setdefault("ensure_ascii", False)
        return json.dumps(self.ToSerializableDict(), **json_kwargs)

    @classmethod
    def FromSerializableDict(cls, json_dict):
        """Reads an evidence envelope or a legacy DateTimeValues dictionary.

        Evidence envelopes restore the preserved resolution, rounding
        direction, status and interval bounds. Plain dictionaries produced by
        older serializers are read as pending-verification evidence.

        Args:
          json_dict (dict[str, object]): serialized dictionary.

        Returns:
          TimeEvidence: evidence record.

        Raises:
          TypeError: if the input is not a dictionary.
          ValueError: if an evidence envelope is missing its date_time record.
        """
        if not isinstance(json_dict, dict):
            raise TypeError("Evidence serialized value must be a dictionary.")

        is_envelope = json_dict.get("__type__") == EVIDENCE_TYPE or (
            "date_time" in json_dict
            and "rounding_direction" in json_dict
            and "interval" in json_dict
        )

        if is_envelope:
            inner_dict = json_dict.get("date_time")
            if not isinstance(inner_dict, dict):
                raise ValueError("Evidence envelope is missing the 'date_time' record.")
            date_time_values = serializer.Serializer.ConvertJSONToDateTimeValues(
                copy.deepcopy(inner_dict)
            )

            interval_dict = json_dict.get("interval")
            interval = (
                TimeInterval.FromSerializableDict(interval_dict)
                if isinstance(interval_dict, dict)
                else None
            )
            return cls(
                date_time_values,
                precision=json_dict.get("precision"),
                rounding_direction=(json_dict.get("rounding_direction") or ROUND_DOWN),
                interval=interval,
                status=json_dict.get("status") or STATUS_VERIFIED,
                source=json_dict.get("source"),
                note=json_dict.get("note"),
            )

        date_time_values = serializer.Serializer.ConvertJSONToDateTimeValues(
            copy.deepcopy(json_dict)
        )
        return cls.FromLegacyDateTimeValues(date_time_values)

    @classmethod
    def FromJSONString(cls, json_string):
        """Deserializes a JSON string produced by ToJSON.

        Args:
          json_string (str): JSON representation.

        Returns:
          TimeEvidence: evidence record.
        """
        return cls.FromSerializableDict(json.loads(json_string))

    def __repr__(self):
        """Returns a representation of the evidence record."""
        return (
            "TimeEvidence("
            f"date_time={type(self.date_time).__name__!r}, "
            f"precision={self.precision!r}, "
            f"rounding_direction={self.rounding_direction!r}, "
            f"status={self.status!r})"
        )


class EvidenceSerializer:
    """Serializer for TimeEvidence records.

    Mirrors the interface of dfdatetime.serializer.Serializer and is tolerant
    of legacy DateTimeValues dictionaries.
    """

    @classmethod
    def ConvertEvidenceToDict(cls, evidence):
        """Converts evidence into a JSON dictionary."""
        if not isinstance(evidence, TimeEvidence):
            raise TypeError("evidence must be a TimeEvidence instance.")
        return evidence.ToSerializableDict()

    @classmethod
    def ConvertDictToEvidence(cls, json_dict):
        """Converts a JSON dictionary into an evidence record."""
        return TimeEvidence.FromSerializableDict(json_dict)

    @classmethod
    def ConvertEvidenceToJSON(cls, evidence):
        """Converts evidence into a JSON string."""
        if not isinstance(evidence, TimeEvidence):
            raise TypeError("evidence must be a TimeEvidence instance.")
        return evidence.ToJSON()

    @classmethod
    def ConvertJSONToEvidence(cls, json_value):
        """Converts a JSON string or dictionary into an evidence record."""
        if isinstance(json_value, str):
            return TimeEvidence.FromJSONString(json_value)
        return TimeEvidence.FromSerializableDict(json_value)


def dump_evidence_json(evidence):
    """Serializes an evidence record to a JSON string."""
    return EvidenceSerializer.ConvertEvidenceToJSON(evidence)


def load_evidence_json(json_value):
    """Deserializes an evidence JSON string or dictionary."""
    return EvidenceSerializer.ConvertJSONToEvidence(json_value)


def compare_evidence(first, second, require_verification=True):
    """Compares two evidence records.

    Args:
      first (TimeEvidence): first evidence record.
      second (TimeEvidence|TimeInterval|DateTimeValues): second value.
      require_verification (bool): block definitive overlap for pending
          records when True.

    Returns:
      IntervalComparison: explicit comparison result.
    """
    if isinstance(first, TimeEvidence):
        return first.compare(second, require_verification=require_verification)
    return compare_intervals(first, second)


class OverlapReport:
    """Human readable report for an evidence interval comparison."""

    def __init__(self, first, second, comparison):
        """Initializes an overlap report."""
        self.first = first
        self.second = second
        self.comparison = comparison

    @staticmethod
    def _FormatEvidenceBlock(label, evidence):
        """Formats one evidence record as report lines."""
        lines = [f"  {label}:"]
        class_name = type(evidence.date_time).__name__
        source_text = f" source={evidence.source}" if evidence.source else ""
        lines.append(f"    来源类型: {class_name}{source_text}")

        if evidence.is_pending_verification:
            status_text = f"{evidence.status}（旧序列化记录，待核证据）"
        else:
            status_text = f"{evidence.status}（元数据随记录保留）"
        lines.append(f"    核验状态: {status_text}")

        grid_nanoseconds = _PRECISION_GRID_NANOSECONDS.get(evidence.precision)
        grid_text = f"{grid_nanoseconds} ns" if grid_nanoseconds is not None else "未知"
        lines.append(
            "    来源分辨率: " f"precision={evidence.precision!r}（网格 {grid_text}）"
        )
        rounding_label = _ROUNDING_LABELS.get(evidence.rounding_direction, "")
        lines.append(
            f"    舍入方向: {evidence.rounding_direction}" f"（{rounding_label}）"
        )
        lines.append(f"    原生 ISO: {evidence.iso8601 or '<不可用>'}")

        interval = evidence.interval
        if interval.has_known_bounds:
            start_iso, end_iso = interval.ToISO8601Bounds()
            lines.append(f"    可信区间(UTC, 半开): [{start_iso}, {end_iso})")
            lines.append(f"    区间宽度: {interval.duration_ns} ns")
        else:
            lines.append("    可信区间: 边界未知，不能给出有限区间")

        fraction_digits = evidence.precision_fraction_digits
        anchor_nanoseconds = _date_time_anchor_nanoseconds(evidence.date_time)
        if (
            fraction_digits is not None
            and fraction_digits < 9
            and anchor_nanoseconds is not None
        ):
            padded_iso = format_nanoseconds_as_iso8601(anchor_nanoseconds)
            lines.append(
                "    尾数警示: 若统一导出为 9 位小数，显示为 "
                f"{padded_iso}；来源分辨率只支持 {fraction_digits} 位小数，"
                "超出刻度的尾数是格式补齐，不是原始证据精度。"
            )

        return lines

    def ToText(self):
        """Renders the report as plain text."""
        lines = ["时间证据区间比对报告", "=" * 40]
        lines.extend(self._FormatEvidenceBlock("证据 A", self.first))
        lines.append("")
        lines.extend(self._FormatEvidenceBlock("证据 B", self.second))
        lines.append("")

        comparison = self.comparison
        relation_label = _RELATION_LABELS.get(comparison.relation, comparison.relation)
        lines.append(f"比对结论: {relation_label}")
        if comparison.reason:
            lines.append(f"    依据: {comparison.reason}")
        if comparison.intersection is not None:
            start_iso, end_iso = comparison.intersection.ToISO8601Bounds()
            lines.append(f"    重叠交集: [{start_iso}, {end_iso})")

        if comparison.relation == RELATION_OVERLAP:
            lines.append(
                "    判定提示: 两条证据的可信区间重叠，不能把 ISO 显示的"
                "小数尾数当作精确时刻为事件先后或责任定责；应按来源分辨率、"
                "舍入方向和未知边界继续核验。"
            )
        elif comparison.pending:
            lines.append(
                "    判定提示: 存在待核证据，当前结果为 UNKNOWN；完成来源"
                "分辨率与舍入方向核验前不得据此定责。"
            )

        return "\n".join(lines)

    def to_text(self):
        """snake_case alias for ToText."""
        return self.ToText()

    def __str__(self):
        """Returns the rendered report text."""
        return self.ToText()


def build_overlap_report(first, second, require_verification=True):
    """Builds an OverlapReport for two evidence records.

    Args:
      first (TimeEvidence): first evidence record.
      second (TimeEvidence): second evidence record.
      require_verification (bool): block definitive overlap for pending
          records when True.

    Returns:
      OverlapReport: rendered report and underlying comparison result.
    """
    comparison = compare_evidence(
        first, second, require_verification=require_verification
    )
    return OverlapReport(first, second, comparison)


# Convenience aliases for callers that prefer interval-centric naming.
Evidence = TimeEvidence
EvidenceRecord = TimeEvidence
EvidenceTimeRecord = TimeEvidence
DateTimeInterval = TimeInterval
Interval = TimeInterval
OverlapResult = IntervalComparison
ComparisonResult = IntervalComparison
CompareTimeIntervals = compare_intervals
BuildOverlapReport = build_overlap_report
BuildEvidenceReport = build_overlap_report
