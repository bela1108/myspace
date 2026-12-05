"""Evidence-based date and time boundary implementation."""

import decimal

from dfdatetime import definitions
from dfdatetime import interface
from dfdatetime import posix_time


class EvidenceTimeBoundary:
    """Boundary for a point in time established by evidence.

    A boundary with start_time and end_time represents an interval. A start_time
    of None represents an unknown lower bound and an end_time of None represents
    an unknown upper bound.

    Attributes:
      end_time (interface.DateTimeValues): latest point in the boundary or None.
      start_time (interface.DateTimeValues): earliest point in the boundary or
          None.
    """

    def __init__(self, start_time=None, end_time=None):
        """Initializes an evidence-based time boundary.

        Args:
          start_time (Optional[interface.DateTimeValues]): earliest point in the
              boundary or None if the lower bound is unknown.
          end_time (Optional[interface.DateTimeValues]): latest point in the
              boundary or None if the upper bound is unknown.
        """
        super().__init__()
        self.start_time = start_time
        self.end_time = end_time

    def __eq__(self, other):
        """Determines if the evidence time boundary is equal to other.

        Args:
          other (EvidenceTimeBoundary): evidence time boundary to compare
              against.

        Returns:
          bool: True if the evidence time boundaries are equal.
        """
        if not isinstance(other, EvidenceTimeBoundary):
            return False

        return self.GetTimestamp(self.start_time) == self.GetTimestamp(
            other.start_time
        ) and self.GetTimestamp(self.end_time) == self.GetTimestamp(other.end_time)

    def __repr__(self):
        """Retrieves a developer-facing representation.

        Returns:
          str: developer-facing representation.
        """
        start_timestamp = self.GetTimestamp(self.start_time)
        end_timestamp = self.GetTimestamp(self.end_time)
        return (
            f"{type(self).__name__}(start_time={start_timestamp!r}, "
            f"end_time={end_timestamp!r})"
        )

    @staticmethod
    def GetTimestamp(date_time_values):
        """Retrieves the normalized timestamp of date and time values.

        Args:
          date_time_values (Optional[interface.DateTimeValues]): date and time
              values.

        Returns:
          decimal.Decimal: normalized timestamp or None if no date and time
              values were provided.

        Raises:
          ValueError: if the date and time values do not represent a timestamp.
        """
        if date_time_values is None:
            return None

        normalized_timestamp = (
            date_time_values._GetNormalizedTimestamp()
        )  # pylint: disable=protected-access
        if normalized_timestamp is None:
            raise ValueError("Unable to determine timestamp from date time values.")

        return normalized_timestamp


class EvidenceEvent:
    """Date and time of an event independently established by evidence.

    Attributes:
      date_time (interface.DateTimeValues): date and time at which the event is
          proven to have occurred. If local_time_zone_offset_minutes_from_utc is
          set, this is a local wall-clock value; otherwise it is already a UTC
          value.
      local_time_zone_offset_minutes_from_utc (Optional[int]): local time zone
          offset in minutes from UTC, or None if date_time is already in UTC.
      local_time_zone_uncertainty_minutes (int): uncertainty of the local time
          zone offset in minutes. A value of 60 means the actual UTC offset may
          be between the named offset minus 60 and plus 60 minutes.
    """

    def __init__(
        self,
        date_time,
        local_time_zone_offset_minutes_from_utc=None,
        local_time_zone_uncertainty_minutes=0,
    ):
        """Initializes an evidence event.

        Args:
          date_time (interface.DateTimeValues): date and time at which the event
              is proven to have occurred.
          local_time_zone_offset_minutes_from_utc (Optional[int]): local time
              zone offset in minutes from UTC, or None if date_time is already
              in UTC.
          local_time_zone_uncertainty_minutes (Optional[int]): uncertainty of
              the local time zone offset in minutes.

        Raises:
          ValueError: if an argument is invalid.
        """
        super().__init__()

        if not isinstance(date_time, interface.DateTimeValues):
            raise ValueError("Date time must be an instance of DateTimeValues.")

        if local_time_zone_uncertainty_minutes < 0:
            raise ValueError("Local time zone uncertainty cannot be negative.")

        if (
            local_time_zone_offset_minutes_from_utc is None
            and local_time_zone_uncertainty_minutes
        ):
            raise ValueError(
                "Local time zone uncertainty requires a local time zone offset."
            )

        self.date_time = date_time
        self.local_time_zone_offset_minutes_from_utc = (
            local_time_zone_offset_minutes_from_utc
        )
        self.local_time_zone_uncertainty_minutes = local_time_zone_uncertainty_minutes

    def GetTimeBoundary(self):
        """Retrieves the UTC time boundary represented by this event.

        Returns:
          EvidenceTimeBoundary: UTC time boundary represented by the event.
        """
        normalized_timestamp = EvidenceTimeBoundary.GetTimestamp(self.date_time)

        if (
            self.local_time_zone_offset_minutes_from_utc is not None
            and self.date_time.time_zone_offset is None
        ):
            normalized_timestamp -= decimal.Decimal(
                self.local_time_zone_offset_minutes_from_utc * 60
            )

        if self.local_time_zone_uncertainty_minutes == 0:
            if (
                self.local_time_zone_offset_minutes_from_utc is not None
                and self.date_time.time_zone_offset is None
            ):
                utc_date_time = _CreatePosixTime(normalized_timestamp)
                return EvidenceTimeBoundary(
                    start_time=utc_date_time, end_time=utc_date_time
                )
            return EvidenceTimeBoundary(
                start_time=self.date_time, end_time=self.date_time
            )

        uncertainty = decimal.Decimal(self.local_time_zone_uncertainty_minutes * 60)
        start_timestamp = normalized_timestamp - uncertainty
        end_timestamp = normalized_timestamp + uncertainty

        return EvidenceTimeBoundary(
            start_time=_CreatePosixTime(start_timestamp, decimal.ROUND_FLOOR),
            end_time=_CreatePosixTime(end_timestamp, decimal.ROUND_CEILING),
        )


class DirectoryScan(EvidenceEvent):
    """Reliable local collection time of a directory scan.

    Attributes:
      has_complete_coverage (bool): True if the scan completely covered the
          directory and its listing can therefore prove that an absent entry was
          not present at the scan time.
      observed (bool): True if the scanned entry was observed by the scan and
          therefore the scan proves its presence.
    """

    def __init__(
        self,
        date_time,
        has_complete_coverage=True,
        observed=False,
        local_time_zone_offset_minutes_from_utc=None,
        local_time_zone_uncertainty_minutes=0,
    ):
        """Initializes a directory scan.

        Args:
          date_time (interface.DateTimeValues): reliable local collection time.
          has_complete_coverage (Optional[bool]): True if the scan completely
              covered the directory.
          observed (Optional[bool]): True if the scanned entry was observed.
          local_time_zone_offset_minutes_from_utc (Optional[int]): local time
              zone offset in minutes from UTC.
          local_time_zone_uncertainty_minutes (Optional[int]): uncertainty of
              the local time zone offset in minutes.
        """
        super().__init__(
            date_time,
            local_time_zone_offset_minutes_from_utc=(
                local_time_zone_offset_minutes_from_utc
            ),
            local_time_zone_uncertainty_minutes=(local_time_zone_uncertainty_minutes),
        )
        self.has_complete_coverage = has_complete_coverage
        self.observed = observed


class FirstAppearanceTimeBoundary(EvidenceTimeBoundary):
    """Boundary for the first provable appearance of a file or directory entry."""

    @classmethod
    def FromEvidence(cls, scans, evidence_events=None):
        """Determines the first provable appearance boundary from evidence.

        Scans and independent evidence events must be ordered from earliest to
        latest. File-reported date and time fields are not accepted as evidence
        of first appearance.

        Args:
          scans (list[DirectoryScan]): directory scans ordered from earliest to
              latest. A scan proves absence only when has_complete_coverage is
              True and observed is False. A scan proves presence only when
              observed is True.
          evidence_events (Optional[list[EvidenceEvent]]): independent events
              that prove the entry existed, ordered from earliest to latest.

        Returns:
          FirstAppearanceTimeBoundary: first provable appearance boundary. When
              no complete scan proves prior absence, only the earliest proven
              time is returned and start_time remains None.

        Raises:
          ValueError: if the evidence is invalid or chronologically inconsistent.
        """
        if not scans:
            raise ValueError("At least one directory scan is required.")

        if any(not isinstance(scan, DirectoryScan) for scan in scans):
            raise ValueError("Scans must be instances of DirectoryScan.")

        evidence_events = evidence_events or []
        if any(
            not isinstance(event, EvidenceEvent) or isinstance(event, DirectoryScan)
            for event in evidence_events
        ):
            raise ValueError(
                "Evidence events must be EvidenceEvent instances and not "
                "DirectoryScan instances."
            )

        scan_boundaries = [scan.GetTimeBoundary() for scan in scans]
        event_boundaries = [event.GetTimeBoundary() for event in evidence_events]

        _AssertChronological(scan_boundaries)
        _AssertChronological(event_boundaries)

        presence_boundaries = event_boundaries + [
            boundary for scan, boundary in zip(scans, scan_boundaries) if scan.observed
        ]

        absence_boundaries = [
            boundary
            for scan, boundary in zip(scans, scan_boundaries)
            if scan.has_complete_coverage and not scan.observed
        ]
        if not presence_boundaries:
            raise ValueError("No evidence proves that the entry appeared.")

        if any(
            _IntervalsOverlap(absence_boundary, presence_boundary)
            for absence_boundary in absence_boundaries
            for presence_boundary in presence_boundaries
        ):
            raise ValueError("Evidence intervals overlap and cannot establish order.")

        if not absence_boundaries:
            return cls(end_time=_EarliestStartTime(presence_boundaries))

        earliest_presence = min(
            presence_boundaries,
            key=lambda boundary: EvidenceTimeBoundary.GetTimestamp(boundary.end_time),
        )
        earliest_presence_start = EvidenceTimeBoundary.GetTimestamp(
            earliest_presence.start_time
        )
        qualifying_absence_boundaries = [
            boundary
            for boundary in absence_boundaries
            if EvidenceTimeBoundary.GetTimestamp(boundary.end_time)
            <= earliest_presence_start
        ]
        if not qualifying_absence_boundaries:
            return cls(end_time=_EarliestStartTime(presence_boundaries))

        latest_absence = max(
            qualifying_absence_boundaries,
            key=lambda boundary: EvidenceTimeBoundary.GetTimestamp(boundary.start_time),
        )

        return cls(
            start_time=latest_absence.start_time,
            end_time=earliest_presence.start_time,
        )


def _AssertChronological(time_boundaries):
    """Asserts that time boundaries are chronological.

    Args:
      time_boundaries (list[EvidenceTimeBoundary]): time boundaries ordered from
          earliest to latest.

    Raises:
      ValueError: if two time boundaries are in reverse chronological order.
    """
    previous_end_time = None
    for time_boundary in time_boundaries:
        end_time = EvidenceTimeBoundary.GetTimestamp(time_boundary.end_time)
        if previous_end_time is not None and end_time < previous_end_time:
            raise ValueError("Evidence must be chronological.")
        previous_end_time = end_time


def _EarliestStartTime(time_boundaries):
    """Retrieves the earliest start time among time boundaries.

    Args:
      time_boundaries (list[EvidenceTimeBoundary]): time boundaries.

    Returns:
      interface.DateTimeValues: earliest start time.
    """
    earliest_boundary = min(
        time_boundaries,
        key=lambda boundary: EvidenceTimeBoundary.GetTimestamp(boundary.start_time),
    )
    return earliest_boundary.start_time


def _IntervalsOverlap(first_boundary, second_boundary):
    """Determines whether two time intervals overlap.

    Touching boundaries do not overlap because an entry can appear at the exact
    boundary between two evidence intervals.

    Args:
      first_boundary (EvidenceTimeBoundary): first time interval.
      second_boundary (EvidenceTimeBoundary): second time interval.

    Returns:
      bool: True if the intervals overlap.
    """
    first_start = EvidenceTimeBoundary.GetTimestamp(first_boundary.start_time)
    first_end = EvidenceTimeBoundary.GetTimestamp(first_boundary.end_time)
    second_start = EvidenceTimeBoundary.GetTimestamp(second_boundary.start_time)
    second_end = EvidenceTimeBoundary.GetTimestamp(second_boundary.end_time)

    return first_start < second_end and second_start < first_end


def _CreatePosixTime(timestamp, rounding=decimal.ROUND_FLOOR):
    """Creates POSIX date and time values from a normalized timestamp.

    Args:
      timestamp (decimal.Decimal): normalized POSIX timestamp in seconds.

    Returns:
      posix_time.PosixTime: date and time values.
    """
    timestamp_in_microseconds = (
        timestamp * definitions.MICROSECONDS_PER_SECOND
    ).to_integral_value(rounding=rounding)
    return posix_time.PosixTimeInMicroseconds(timestamp=int(timestamp_in_microseconds))
