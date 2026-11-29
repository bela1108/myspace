"""Offline shift handover audit.

This module supports reconciling two sets of review claims for a batch of
events. Each event is claimed by exactly one of two shifts, while all claims
of a single shift must be consistent with one shared handover point.

An event can have an imprecise timestamp, represented as a closed time
interval. A handover point is itself only constrained to lie within an
allowed interval. The audit derives the interval of handover points that
support every claim so that individual plausibility is never mistaken for a
verified batch.
"""

import argparse
import json
import sys

from dfdatetime import fake_time
from dfdatetime import time_interval
from dfdatetime import time_elements


def _ParseDateTimeValues(date_time_string):
    """Parses a date and time string into date and time values.

    Args:
      date_time_string (str): date and time value formatted as:
          YYYY-MM-DD hh:mm:ss[.######]

    Returns:
      FakeTime: parsed date and time values.

    Raises:
      ValueError: if the date and time string cannot be parsed.
    """
    date_time_values = fake_time.FakeTime()
    try:
        date_time_values.CopyFromDateTimeString(date_time_string)
    except (TypeError, ValueError) as exception:
        raise ValueError(
            f"Invalid date and time string: {date_time_string!s}"
        ) from exception

    return date_time_values


def _ParseInterval(interval_definition):
    """Parses an interval definition.

    Args:
      interval_definition (dict[str, str]): interval definition containing an
          inclusive start and end date and time string.

    Returns:
      TimeInterval: parsed time interval.

    Raises:
      ValueError: if the interval definition is invalid.
    """
    if not isinstance(interval_definition, dict):
        raise ValueError("Interval definition must be a dictionary")

    start_string = interval_definition.get("start")
    end_string = interval_definition.get("end")
    if not start_string or not end_string:
        raise ValueError("Interval definition requires start and end")

    return time_interval.TimeInterval(
        _ParseDateTimeValues(start_string),
        _ParseDateTimeValues(end_string),
    )


def MinutePrecisionInterval(year, month, day_of_month, hours, minutes):
    """Creates the interval covered by a timestamp precise to the minute.

    The returned closed interval covers the full minute, from the first second
    of the minute up to and including the last microsecond of that minute.

    Args:
      year (int): year.
      month (int): month, where 1 represents January.
      day_of_month (int): day of the month, where 1 represents the first day.
      hours (int): hours, where 0 represents midnight.
      minutes (int): minutes, where 0 represents the start of the hour.

    Returns:
      TimeInterval: interval covering the full minute.
    """
    start = time_elements.TimeElements(
        time_elements_tuple=(year, month, day_of_month, hours, minutes, 0)
    )
    end = time_elements.TimeElementsInMicroseconds(
        time_elements_tuple=(
            year,
            month,
            day_of_month,
            hours,
            minutes,
            59,
            999999,
        )
    )
    return time_interval.TimeInterval(start, end)


def SecondPrecisionDateTime(year, month, day_of_month, hours, minutes, seconds):
    """Creates a date and time value precise to the second.

    Args:
      year (int): year.
      month (int): month, where 1 represents January.
      day_of_month (int): day of the month, where 1 represents the first day.
      hours (int): hours, where 0 represents midnight.
      minutes (int): minutes, where 0 represents the start of the hour.
      seconds (int): seconds, where 0 represents the start of the minute.

    Returns:
      TimeElements: date and time value precise to the second.
    """
    return time_elements.TimeElements(
        time_elements_tuple=(
            year,
            month,
            day_of_month,
            hours,
            minutes,
            seconds,
        )
    )


def _IntersectIntervals(intervals):
    """Intersects a sequence of closed time intervals.

    Args:
      intervals (list[TimeInterval]): intervals to intersect.

    Returns:
      TimeInterval: intersection of the intervals, or None if the intersection
          is empty.
    """
    if not intervals:
        return None

    start = intervals[0].start
    end = intervals[0].end

    for interval in intervals[1:]:
        if interval.start > start:
            start = interval.start
        if interval.end < end:
            end = interval.end

    if start > end:
        return None

    return time_interval.TimeInterval(start, end)


def _IntersectWithBoundary(interval, start_boundary=None, end_boundary=None):
    """Intersects an interval with optional inclusive boundaries.

    Args:
      interval (TimeInterval): interval to intersect.
      start_boundary (Optional[DateTimeValues]): inclusive lower boundary, or
          None if the interval start applies.
      end_boundary (Optional[DateTimeValues]): inclusive upper boundary, or
          None if the interval end applies.

    Returns:
      TimeInterval: intersection of the interval and the boundaries, or None
          if the intersection is empty.
    """
    start = interval.start
    end = interval.end

    if start_boundary is not None and start_boundary > start:
        start = start_boundary
    if end_boundary is not None and end_boundary < end:
        end = end_boundary

    if start > end:
        return None

    return time_interval.TimeInterval(start, end)


class HandoverClaim:
    """Shift claim for a single event.

    Attributes:
      event_identifier (str): identifier of the claimed event.
      shift (str): identifier of the claiming shift, such as "A" or "B".
    """

    def __init__(self, event_identifier, shift):
        """Initializes a handover claim.

        Args:
          event_identifier (str): identifier of the claimed event.
          shift (str): identifier of the claiming shift, such as "A" or "B".
        """
        super().__init__()
        self.event_identifier = event_identifier
        self.shift = shift


class ClaimResult:
    """Result of auditing a single claim.

    Attributes:
      claim (HandoverClaim): audited claim.
      individually_feasible (bool): True if the claim can hold for at least one
          handover point inside the allowed interval.
      support_interval (TimeInterval): handover points that support this claim
          on its own, or None if no such handover point exists.
    """

    def __init__(self, claim, support_interval):
        """Initializes a claim result.

        Args:
          claim (HandoverClaim): audited claim.
          support_interval (TimeInterval): handover points that support this
              claim on its own, or None if no such handover point exists.
        """
        super().__init__()
        self.claim = claim
        self.support_interval = support_interval
        self.individually_feasible = support_interval is not None


class BatchReconciliationResult:
    """Result of auditing a batch of claims.

    Attributes:
      claim_results (dict[str, ClaimResult]): per event audit results keyed by
          event identifier.
      conflicting_identifiers (list[str]): identifiers of the claims that make
          the batch infeasible when they have to share one handover point per
          shift. Empty when the batch is feasible.
      handover_support (dict[str, TimeInterval]): per shift interval of
          handover points that support every claim of that shift, or None if
          the shift has no supporting handover point.
      joint_handover_support (TimeInterval): handover points that support every
          claim of both shifts simultaneously, or None if no such handover
          point exists.
      is_batch_verified (bool): True if every event has exactly one claim and
          both shift statements can hold simultaneously.
    """

    def __init__(self):
        """Initializes a batch reconciliation result."""
        super().__init__()
        self.claim_results = {}
        self.conflicting_identifiers = []
        self.handover_support = {}
        self.joint_handover_support = None
        self.is_batch_verified = False


class HandoverAudit:
    """Offline audit of two shift statements against a shared handover point.

    Shift "A" is the outgoing shift and can only claim events occurring at or
    before the handover point. Shift "B" is the incoming shift and can only
    claim events occurring at or after the handover point. All claims of a
    shift must be explained by the same handover point.
    """

    def __init__(self, handover_interval):
        """Initializes a handover audit.

        Args:
          handover_interval (TimeInterval): interval in which the single shared
              handover point must lie. Both boundaries are inclusive.

        Raises:
          ValueError: if handover_interval is not an instance of TimeInterval.
        """
        super().__init__()

        if not isinstance(handover_interval, time_interval.TimeInterval):
            raise ValueError(
                "Handover interval not an instance of TimeInterval"
            )

        self._handover_interval = handover_interval

    def _GetClaimConstraint(self, event_interval, shift):
        """Derives the handover interval implied by a single claim.

        Args:
          event_interval (TimeInterval): interval in which the event actually
              occurred. Both boundaries are inclusive.
          shift (str): identifier of the claiming shift.

        Returns:
          TimeInterval: handover points inside the allowed interval that support
              the claim, or None if no handover point supports it.
        """
        # An outgoing shift (A) requires the handover point to be at or after
        # the latest possible occurrence of the event, while an incoming shift
        # (B) requires it to be at or before the earliest possible occurrence.
        if shift == "A":
            return _IntersectWithBoundary(
                self._handover_interval, start_boundary=event_interval.end
            )

        return _IntersectWithBoundary(
            self._handover_interval, end_boundary=event_interval.start
        )

    def Reconcile(self, events, claims):
        """Reconciles the claims for a batch of events.

        Each event must be claimed by exactly one shift. Claims belonging to
        the same shift are only accepted when they can all be explained by the
        same handover point inside the allowed handover interval.

        Args:
          events (dict[str, TimeInterval]): event intervals keyed by event
              identifier. Each interval covers the possible occurrence time of
              the event and both boundaries are inclusive.
          claims (list[HandoverClaim]): one claim per event.

        Returns:
          BatchReconciliationResult: audit result containing the support
              interval of every still feasible claim, the handover support per
              shift and the identifiers involved when the two shift statements
              cannot hold simultaneously.

        Raises:
          ValueError: if the events or claims do not form a single consistent
              partition of the batch, a shift is unknown, or an event interval
              is not an instance of TimeInterval.
        """
        result = BatchReconciliationResult()

        event_identifiers = set(events.keys())
        claimed_identifiers = set()
        intervals_by_shift = {"A": [], "B": []}
        batch_is_feasible = True

        for claim in claims:
            if claim.shift not in intervals_by_shift:
                raise ValueError(f"Unknown shift: {claim.shift!s}")

            if claim.event_identifier not in event_identifiers:
                raise ValueError(
                    "Claim references unknown event: "
                    f"{claim.event_identifier!s}"
                )

            if claim.event_identifier in claimed_identifiers:
                raise ValueError(
                    "Event claimed by more than one shift: "
                    f"{claim.event_identifier!s}"
                )

            event_interval = events[claim.event_identifier]
            if not isinstance(event_interval, time_interval.TimeInterval):
                raise ValueError(
                    "Event interval not an instance of TimeInterval: "
                    f"{claim.event_identifier!s}"
                )

            claimed_identifiers.add(claim.event_identifier)

            support_interval = self._GetClaimConstraint(
                event_interval, claim.shift
            )
            result.claim_results[claim.event_identifier] = ClaimResult(
                claim, support_interval
            )
            if support_interval is not None:
                intervals_by_shift[claim.shift].append(support_interval)
            else:
                batch_is_feasible = False

        unclaimed_identifiers = event_identifiers.difference(claimed_identifiers)
        if unclaimed_identifiers:
            raise ValueError(
                "Events without a claim: "
                + ", ".join(sorted(unclaimed_identifiers))
            )

        joint_support = None

        for shift in ("A", "B"):
            shift_intervals = intervals_by_shift[shift]
            if not shift_intervals:
                result.handover_support[shift] = None
                continue

            shift_support = _IntersectIntervals(shift_intervals)
            result.handover_support[shift] = shift_support
            if shift_support is None:
                batch_is_feasible = False
            elif joint_support is None:
                joint_support = shift_support
            else:
                joint_support = _IntersectIntervals(
                    [joint_support, shift_support]
                )

        result.joint_handover_support = joint_support
        if joint_support is None:
            batch_is_feasible = False

        if batch_is_feasible:
            result.is_batch_verified = True
        else:
            result.conflicting_identifiers = sorted(
                identifier
                for identifier, claim_result in result.claim_results.items()
                if claim_result.support_interval is None or joint_support is None
            )

        return result


def _IntervalAsDict(interval):
    """Serializes a time interval to a dictionary.

    Args:
      interval (Optional[TimeInterval]): time interval, or None.

    Returns:
      Optional[dict[str, str]]: dictionary with the inclusive boundaries, or
          None for an empty interval.
    """
    if interval is None:
        return None

    return {
        "start": interval.start.CopyToDateTimeString(),
        "end": interval.end.CopyToDateTimeString(),
    }


def AuditFromJSON(json_data):
    """Runs an offline audit from a JSON-compatible dictionary.

    The input format is::

        {
          "handover_interval": {"start": "...", "end": "..."},
          "events": {
            "E1": {"start": "...", "end": "..."}
          },
          "claims": [
            {"event": "E1", "shift": "A"}
          ]
        }

    Every event must have exactly one claim and shifts must be "A" or "B".

    Args:
      json_data (dict[str, object]): JSON-compatible audit input.

    Returns:
      dict[str, object]: JSON-compatible audit output containing the support
          interval of each still feasible claim, the per-shift and joint
          handover support, the verification flag and conflicting identifiers.

    Raises:
      ValueError: if the input is malformed or does not partition the batch.
    """
    if not isinstance(json_data, dict):
        raise ValueError("Audit input must be a dictionary")

    handover_interval = _ParseInterval(
        json_data.get("handover_interval")
    )

    event_definitions = json_data.get("events")
    if not isinstance(event_definitions, dict) or not event_definitions:
        raise ValueError("Audit input requires at least one event")

    events = {
        identifier: _ParseInterval(interval_definition)
        for identifier, interval_definition in event_definitions.items()
    }

    claim_definitions = json_data.get("claims")
    if not isinstance(claim_definitions, list) or not claim_definitions:
        raise ValueError("Audit input requires at least one claim")

    claims = []
    for claim_definition in claim_definitions:
        if not isinstance(claim_definition, dict):
            raise ValueError("Each claim must be a dictionary")

        event_identifier = claim_definition.get("event")
        shift = claim_definition.get("shift")
        if not event_identifier or not shift:
            raise ValueError("Each claim requires an event and a shift")

        claims.append(HandoverClaim(event_identifier, shift))

    result = HandoverAudit(handover_interval).Reconcile(events, claims)

    return {
        "is_batch_verified": result.is_batch_verified,
        "conflicting_identifiers": result.conflicting_identifiers,
        "handover_support": {
            shift: _IntervalAsDict(interval)
            for shift, interval in result.handover_support.items()
        },
        "joint_handover_support": _IntervalAsDict(
            result.joint_handover_support
        ),
        "claims": [
            {
                "event": claim_result.claim.event_identifier,
                "shift": claim_result.claim.shift,
                "individually_feasible": (
                    claim_result.individually_feasible
                ),
                "support_interval": _IntervalAsDict(
                    claim_result.support_interval
                ),
            }
            for claim_result in result.claim_results.values()
        ],
    }


def Main():
    """Runs the offline handover audit command line interface.

    Returns:
      int: process exit code, where 0 indicates a verified batch and 1 an
          unverified batch or invalid input.
    """
    argument_parser = argparse.ArgumentParser(
        description=(
            "Reconcile two shift statements against a shared handover point."
        )
    )
    argument_parser.add_argument(
        "input",
        help=(
            "path of the JSON audit input, or - to read the input from "
            "standard input"
        ),
    )
    arguments = argument_parser.parse_args()

    try:
        if arguments.input == "-":
            json_data = json.load(sys.stdin)
        else:
            with open(arguments.input, encoding="utf-8") as input_file:
                json_data = json.load(input_file)
    except (OSError, json.JSONDecodeError) as exception:
        print(f"Audit input invalid: {exception!s}")
        return 1

    try:
        output = AuditFromJSON(json_data)
    except ValueError as exception:
        print(f"Audit input invalid: {exception!s}")
        return 1

    print(json.dumps(output, indent=2, sort_keys=True))

    if not output["is_batch_verified"]:
        print(
            "Batch not verified; conflicting identifiers: "
            + ", ".join(output["conflicting_identifiers"])
        )
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(Main())
