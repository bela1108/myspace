"""Conservative date and time ordering helpers.

These helpers support forensic ordering questions such as: given one group
of events recorded in FAT local time and another group recorded with a
trusted time zone offset, which event could have happened first?

The possible moment of an event is represented as one or more time ranges
in UTC. The ranges account for the precision of the source and the trusted
time zone offsets. Multiple ranges are used where a single local time
reading can map to multiple moments in UTC, for example across a day change
or a time regime (daylight saving) change. Trusted anchors only narrow the
time zone offset candidates of the records they can explain.

If the possible ranges of two events overlap the events are reported as
indeterminate, preserving that they cannot be ordered. A third event with
sufficient precision can still be placed in a proven position relative to
events that cannot be ordered amongst themselves.
"""

import decimal

from dfdatetime import definitions


ORDER_AFTER = "after"
ORDER_BEFORE = "before"
ORDER_INDETERMINATE = "indeterminate"

# The duration of the smallest representable unit per precision, in seconds.
_PRECISION_DURATION_IN_SECONDS = {
    definitions.PRECISION_1_DAY: decimal.Decimal("86400"),
    definitions.PRECISION_1_HOUR: decimal.Decimal("3600"),
    definitions.PRECISION_1_MINUTE: decimal.Decimal("60"),
    definitions.PRECISION_1_SECOND: decimal.Decimal("1"),
    definitions.PRECISION_2_SECONDS: decimal.Decimal("2"),
    definitions.PRECISION_100_MILLISECONDS: decimal.Decimal("0.1"),
    definitions.PRECISION_10_MILLISECONDS: decimal.Decimal("0.01"),
    definitions.PRECISION_1_MILLISECOND: decimal.Decimal("0.001"),
    definitions.PRECISION_100_MICROSECONDS: decimal.Decimal("0.0001"),
    definitions.PRECISION_10_MICROSECONDS: decimal.Decimal("0.00001"),
    definitions.PRECISION_1_MICROSECOND: decimal.Decimal("0.000001"),
    definitions.PRECISION_100_NANOSECONDS: decimal.Decimal("0.0000001"),
    definitions.PRECISION_10_NANOSECONDS: decimal.Decimal("0.00000001"),
    definitions.PRECISION_1_NANOSECOND: decimal.Decimal("0.000000001"),
}


class TimeRange:
    """Time range of the possible moments of an event in UTC.

    Attributes:
      lower_bound (decimal.Decimal): earliest possible moment as a normalized
          timestamp, which contains the number of seconds since January 1,
          1970 00:00:00 and a fraction of second.
      upper_bound (decimal.Decimal): latest possible moment as a normalized
          timestamp.
    """

    def __init__(self, lower_bound, upper_bound):
        """Initializes a time range.

        Args:
          lower_bound (decimal.Decimal): earliest possible moment.
          upper_bound (decimal.Decimal): latest possible moment.

        Raises:
          ValueError: if the lower bound is greater than the upper bound.
        """
        super().__init__()
        if lower_bound > upper_bound:
            raise ValueError("Lower bound greater than upper bound.")

        self.lower_bound = lower_bound
        self.upper_bound = upper_bound

    def IsAfter(self, other):
        """Determines if the time range is fully after another.

        Args:
          other (TimeRange): time range to compare against.

        Returns:
          bool: True if every moment of the time range is later than every
              moment of the other time range.
        """
        return self.lower_bound > other.upper_bound

    def IsBefore(self, other):
        """Determines if the time range is fully before another.

        Args:
          other (TimeRange): time range to compare against.

        Returns:
          bool: True if every moment of the time range is earlier than every
              moment of the other time range.
        """
        return self.upper_bound < other.lower_bound

    def Overlaps(self, other):
        """Determines if the time range overlaps another.

        Args:
          other (TimeRange): time range to compare against.

        Returns:
          bool: True if the time ranges share at least one possible moment.
        """
        return not self.IsBefore(other) and not self.IsAfter(other)


class TrustedAnchor:
    """Trusted anchor that narrows time zone offset candidates.

    A trusted anchor represents corroborated knowledge that local time
    records, within a specific window of local time, were recorded with a
    specific time zone offset. An anchor only narrows the offset candidates
    of the records it can explain, that is records of which the local time
    reading falls within the window of the anchor. Records outside the
    window, for example across a day change or a time regime (daylight
    saving) change, are not affected by the anchor.

    Attributes:
      time_zone_offset (int): trusted time zone offset in minutes from UTC.
      local_lower_bound (decimal.Decimal): start of the window of local time
          the anchor can explain, as a normalized timestamp of the local time
          reading, or None if unbounded.
      local_upper_bound (decimal.Decimal): end of the window of local time
          the anchor can explain, or None if unbounded.
    """

    def __init__(
        self, time_zone_offset, local_lower_bound=None, local_upper_bound=None
    ):
        """Initializes a trusted anchor.

        Args:
          time_zone_offset (int): trusted time zone offset in minutes from
              UTC.
          local_lower_bound (Optional[decimal.Decimal]): start of the window
              of local time the anchor can explain, as a normalized timestamp
              of the local time reading, or None if unbounded.
          local_upper_bound (Optional[decimal.Decimal]): end of the window of
              local time the anchor can explain, or None if unbounded.
        """
        super().__init__()
        self.time_zone_offset = time_zone_offset
        self.local_lower_bound = local_lower_bound
        self.local_upper_bound = local_upper_bound

    def Explains(self, local_time_range):
        """Determines if the anchor can explain a local time reading.

        Args:
          local_time_range (TimeRange): local time reading of a record.

        Returns:
          bool: True if the local time reading falls within the window of
              the anchor.
        """
        if (
            self.local_lower_bound is not None
            and local_time_range.upper_bound < self.local_lower_bound
        ):
            return False

        if (
            self.local_upper_bound is not None
            and local_time_range.lower_bound > self.local_upper_bound
        ):
            return False

        return True


def GetTimeRanges(date_time_values, time_zone_offsets=None, anchors=None):
    """Determines the possible time ranges of date and time values in UTC.

    The ranges account for the precision of the source and the trusted time
    zone offsets. A value with a trusted time zone offset yields a single
    range. A value without a trusted time zone offset, such as a FAT local
    time, yields one range per trusted offset candidate, where trusted
    anchors only narrow the offset candidates of the records they can
    explain.

    Args:
      date_time_values (DateTimeValues): date and time values.
      time_zone_offsets (Optional[list[int]]): trusted time zone offsets in
          minutes from UTC, used for values without a trusted offset.
      anchors (Optional[list[TrustedAnchor]]): trusted anchors.

    Returns:
      list[TimeRange]: possible time ranges in UTC, ordered by lower bound.

    Raises:
      ValueError: if the precision is not supported, if no normalized
          timestamp can be determined, or if no trusted time zone offset is
          available for a value without a trusted offset.
    """
    normalized_timestamp = date_time_values.GetNormalizedTimestamp()
    if normalized_timestamp is None:
        raise ValueError("Unable to determine normalized timestamp.")

    duration = _PRECISION_DURATION_IN_SECONDS.get(date_time_values.precision)
    if duration is None:
        raise ValueError(
            f"Unsupported precision: {date_time_values.precision!s}."
        )

    if date_time_values.time_zone_offset is not None:
        return [TimeRange(normalized_timestamp, normalized_timestamp + duration)]

    offsets = list(time_zone_offsets or [])
    if anchors:
        local_time_range = TimeRange(
            normalized_timestamp, normalized_timestamp + duration
        )
        explained_offsets = set(
            anchor.time_zone_offset
            for anchor in anchors
            if anchor.Explains(local_time_range)
        )
        if explained_offsets:
            if offsets:
                offsets = [
                    offset for offset in offsets if offset in explained_offsets
                ]
            else:
                offsets = list(explained_offsets)

    if not offsets:
        raise ValueError(
            "Missing trusted time zone offset for value without a trusted "
            "time zone offset."
        )

    time_ranges = []
    for offset in sorted(set(offsets)):
        offset_in_seconds = decimal.Decimal(offset * 60)
        lower_bound = normalized_timestamp - offset_in_seconds
        time_ranges.append(TimeRange(lower_bound, lower_bound + duration))

    return sorted(time_ranges, key=lambda time_range: time_range.lower_bound)


def CompareTimeRanges(first_time_ranges, second_time_ranges):
    """Conservatively compares two sets of possible time ranges.

    The order is proven only if every possible moment of one set is earlier
    than every possible moment of the other set. If the ranges overlap the
    order cannot be determined and is reported as indeterminate.

    Args:
      first_time_ranges (list[TimeRange]): possible ranges of the first event.
      second_time_ranges (list[TimeRange]): possible ranges of the second
          event.

    Returns:
      str: ORDER_BEFORE, ORDER_AFTER or ORDER_INDETERMINATE.
    """
    if not first_time_ranges or not second_time_ranges:
        return ORDER_INDETERMINATE

    first_upper_bound = max(
        time_range.upper_bound for time_range in first_time_ranges
    )
    second_lower_bound = min(
        time_range.lower_bound for time_range in second_time_ranges
    )
    if first_upper_bound < second_lower_bound:
        return ORDER_BEFORE

    second_upper_bound = max(
        time_range.upper_bound for time_range in second_time_ranges
    )
    first_lower_bound = min(
        time_range.lower_bound for time_range in first_time_ranges
    )
    if second_upper_bound < first_lower_bound:
        return ORDER_AFTER

    return ORDER_INDETERMINATE


def GetProvenPosition(time_ranges, other_time_ranges):
    """Determines the proven position of an event relative to other events.

    An event with sufficient precision can still be placed in a proven
    position relative to events that cannot be ordered amongst themselves.

    Args:
      time_ranges (list[TimeRange]): possible ranges of the event to place.
      other_time_ranges (list[list[TimeRange]]): possible ranges of the other
          events.

    Returns:
      tuple[list[int], list[int], list[int]]: indexes of the other events
          that are proven to be before, proven to be after, or indeterminate
          relative to the event.
    """
    before = []
    after = []
    indeterminate = []

    for index, other in enumerate(other_time_ranges):
        order = CompareTimeRanges(other, time_ranges)
        if order == ORDER_BEFORE:
            before.append(index)
        elif order == ORDER_AFTER:
            after.append(index)
        else:
            indeterminate.append(index)

    return before, after, indeterminate
