"""Time projections for different audiences.

A time projection reduces a date and time value to the precision that an
audience is allowed to see, expressed in an approved time zone. Public
projections only contain calendar components (day or hour) and never retain
the more precise internal time. Legal projections preserve the original
precision of the date and time value.
"""

import decimal

from dfdatetime import definitions
from dfdatetime import interface


# Number of seconds per calendar component.
_SECONDS_PER_MINUTE = 60
_SECONDS_PER_HOUR = 3600
_SECONDS_PER_DAY = definitions.SECONDS_PER_DAY


class TimeProjection:
    """Single calendar projection of a date and time value.

    A projection is an immutable value object. Its string representation only
    contains calendar components at the projected precision, so it can be
    shared with the intended audience without revealing finer components.

    Attributes:
      precision (str): precision of the projection, which is one of
          PRECISION_1_DAY or PRECISION_1_HOUR.
      time_elements_tuple (tuple[int, int, int, int]): projected time elements,
          contains year, month, day of month and hours. Hours is None for day
          precision projections.
    """

    def __init__(self, precision, time_elements_tuple):
        """Initializes a time projection.

        Args:
          precision (str): precision of the projection, which should be one of
              PRECISION_1_DAY or PRECISION_1_HOUR.
          time_elements_tuple (tuple[int, int, int, int]): projected time
              elements, contains year, month, day of month and hours. Hours is
              None for day precision projections.

        Raises:
          ValueError: if the precision or time elements are unsupported.
        """
        if precision not in (
            definitions.PRECISION_1_DAY,
            definitions.PRECISION_1_HOUR,
        ):
            raise ValueError(f"Unsupported projection precision: {precision!s}.")

        if len(time_elements_tuple) != 4:
            raise ValueError(
                (
                    "Invalid time elements tuple 4 elements required, got: "
                    f"{len(time_elements_tuple):d}"
                )
            )

        year, month, day_of_month, hours = time_elements_tuple
        for element in (year, month, day_of_month):
            if not isinstance(element, int) or isinstance(element, bool):
                raise ValueError("Invalid calendar component value")

        if month not in range(1, 13) or day_of_month not in range(1, 32):
            raise ValueError("Invalid calendar component value")

        if precision == definitions.PRECISION_1_HOUR and hours is None:
            raise ValueError("Missing hours for an hour precision projection.")

        if precision == definitions.PRECISION_1_DAY and hours is not None:
            raise ValueError("Hours not allowed for a day precision projection.")

        if hours is not None and (
            not isinstance(hours, int)
            or isinstance(hours, bool)
            or hours not in range(0, 24)
        ):
            raise ValueError("Invalid hours value")

        object.__setattr__(self, "precision", precision)
        object.__setattr__(
            self,
            "time_elements_tuple",
            (year, month, day_of_month, hours),
        )

    def __setattr__(self, name, value):
        """Prevents modification of an existing projection."""
        if hasattr(self, name):
            raise AttributeError(
                f"TimeProjection attribute {name!s} is read-only"
            )
        object.__setattr__(self, name, value)

    @property
    def year(self):
        """int: year."""
        return self.time_elements_tuple[0]

    @property
    def month(self):
        """int: month, where 1 represents January."""
        return self.time_elements_tuple[1]

    @property
    def day_of_month(self):
        """int: day of month, where 1 represents the first day."""
        return self.time_elements_tuple[2]

    @property
    def hours(self):
        """int: number of hours or None for day precision projections."""
        return self.time_elements_tuple[3]

    def CopyToDateTimeString(self):
        """Copies the projection to a date and time string.

        Returns:
          str: projection formatted as "YYYY-MM-DD" for day precision or
              "YYYY-MM-DD hh" for hour precision.
        """
        year, month, day_of_month, hours = self.time_elements_tuple

        date_string = f"{year:04d}-{month:02d}-{day_of_month:02d}"
        if self.precision == definitions.PRECISION_1_DAY:
            return date_string

        return f"{date_string:s} {hours:02d}"

    def CopyToSortKey(self):
        """Copies the projection to a value that can be used for sorting.

        Returns:
          tuple[int, int, int, int]: sortable key that only contains the
              calendar components of the projection.
        """
        year, month, day_of_month, hours = self.time_elements_tuple
        return year, month, day_of_month, hours if hours is not None else -1

    def __eq__(self, other):
        """Determines if the projection is equal to other.

        Args:
          other (object): projection to compare against.

        Returns:
          bool: True if the projections are equal.
        """
        if not isinstance(other, TimeProjection):
            return False

        return (
            self.precision == other.precision
            and self.time_elements_tuple == other.time_elements_tuple
        )

    def __hash__(self):
        """Calculates a hash of the projection.

        Returns:
          int: hash value.
        """
        return hash((self.precision, self.time_elements_tuple))

    def __lt__(self, other):
        """Determines if the projection is less than other.

        Args:
          other (TimeProjection): projection to compare against.

        Returns:
          bool: True if the projection is less than other.

        Raises:
          ValueError: if other is not a time projection.
        """
        if not isinstance(other, TimeProjection):
            raise ValueError("Other not an instance of TimeProjection")

        return self.CopyToSortKey() < other.CopyToSortKey()

    def __repr__(self):
        """Retrieves a representation of the projection.

        Returns:
          str: representation that only contains the projected components.
        """
        return (
            f"<TimeProjection({self.precision!s}): "
            f"{self.CopyToDateTimeString():s}>"
        )


class TimeRange:
    """Confirmed range of possible date and time values.

    A time range is used when the exact date and time value cannot be
    determined, such as a value of which only the year and month are known.
    Both boundaries are inclusive.

    Attributes:
      start_date_time_values (DateTimeValues): earliest possible date and time
          value.
      end_date_time_values (DateTimeValues): latest possible date and time
          value.
    """

    def __init__(self, start_date_time_values, end_date_time_values):
        """Initializes a confirmed time range.

        Args:
          start_date_time_values (DateTimeValues): earliest possible date and
              time value.
          end_date_time_values (DateTimeValues): latest possible date and
              time value.

        Raises:
          ValueError: if the boundaries are not date and time values or the
              end precedes the start.
        """
        if not isinstance(start_date_time_values, interface.DateTimeValues):
            raise ValueError("Start not an instance of DateTimeValues")

        if not isinstance(end_date_time_values, interface.DateTimeValues):
            raise ValueError("End not an instance of DateTimeValues")

        start_timestamp = start_date_time_values._GetNormalizedTimestamp()
        end_timestamp = end_date_time_values._GetNormalizedTimestamp()

        if start_timestamp is None or end_timestamp is None:
            raise ValueError("Time range boundaries cannot be determined")

        if start_timestamp > end_timestamp:
            raise ValueError("Time range end precedes start")

        self.start_date_time_values = start_date_time_values
        self.end_date_time_values = end_date_time_values


class _CalendarCalculator(interface.DateTimeValues):
    """Calendar calculator used internally by the time projector."""

    def _GetNormalizedTimestamp(self):
        """Retrieves the normalized timestamp.

        Returns:
          None: a calculator does not represent a date and time value.
        """
        return None

    def CopyFromDateTimeString(self, time_string):
        """Copies a date time value from a date and time string."""

    def CopyToDateTimeString(self):
        """Copies the date time value to a date and time string."""

    def CopyToSerializableDict(self):
        """Copies the date time value to a serializable dictionary."""


class TimeProjector:
    """Projects date and time values onto calendar components.

    The projector uses an approved time zone offset, in number of minutes from
    UTC, to determine the local calendar day or hour. Projections only retain
    day or hour components so finer components of the internal time cannot leak
    through sorting, indexing or error messages.

    Attributes:
      time_zone_offset (int): approved time zone offset in number of minutes
          from UTC.
    """

    _CALENDAR_EPOCH_YEAR = 1970
    _CALENDAR_EPOCH_MONTH = 1
    _CALENDAR_EPOCH_DAY = 1

    def __init__(self, time_zone_offset):
        """Initializes a time projector.

        Args:
          time_zone_offset (int): approved time zone offset in number of
              minutes from UTC.

        Raises:
          ValueError: if the time zone offset is out of bounds.
        """
        if not isinstance(time_zone_offset, int) or isinstance(
            time_zone_offset, bool
        ):
            raise ValueError("Invalid time zone offset value")

        if time_zone_offset not in range(-14 * 60, 14 * 60 + 1):
            raise ValueError(
                f"Time zone offset value: {time_zone_offset:d} out of bounds."
            )

        self._calendar_calculator = _CalendarCalculator()
        self.time_zone_offset = time_zone_offset

    def _ProjectTimestamp(self, normalized_timestamp, precision):
        """Projects a normalized timestamp onto calendar components.

        The timestamp is first shifted into the approved time zone and then
        truncated towards coarser components so no finer component survives.

        Args:
          normalized_timestamp (decimal.Decimal): normalized timestamp in
              seconds since January 1, 1970 00:00:00 UTC.
          precision (str): target precision, which is PRECISION_1_DAY or
              PRECISION_1_HOUR.

        Returns:
          TimeProjection: projection of the timestamp.
        """
        local_timestamp = (
            normalized_timestamp + self.time_zone_offset * _SECONDS_PER_MINUTE
        )
        whole_seconds = int(
            local_timestamp.to_integral_value(rounding=decimal.ROUND_FLOOR)
        )

        number_of_days, number_of_seconds = divmod(whole_seconds, _SECONDS_PER_DAY)

        if precision == definitions.PRECISION_1_HOUR:
            hours, _ = divmod(number_of_seconds, _SECONDS_PER_HOUR)
        else:
            hours = None

        year, month, day_of_month = (
            self._calendar_calculator._GetDateValues(
                number_of_days,
                self._CALENDAR_EPOCH_YEAR,
                self._CALENDAR_EPOCH_MONTH,
                self._CALENDAR_EPOCH_DAY,
            )
        )

        if precision == definitions.PRECISION_1_DAY:
            return TimeProjection(precision, (year, month, day_of_month, None))

        return TimeProjection(precision, (year, month, day_of_month, hours))

    def ProjectDateTimeValues(self, date_time_values, precision):
        """Projects a single date and time value.

        Args:
          date_time_values (DateTimeValues): date and time value to project.
          precision (str): target precision, which is PRECISION_1_DAY or
              PRECISION_1_HOUR.

        Returns:
          list[TimeProjection]: distinct projections, containing a single
              projection for an unambiguous value. Multiple projections
              indicate that more than one interpretation is available.

        Raises:
          ValueError: if the precision is unsupported or the value cannot be
              projected.
        """
        if not isinstance(date_time_values, interface.DateTimeValues):
            raise ValueError("Not an instance of DateTimeValues")

        if precision not in (
            definitions.PRECISION_1_DAY,
            definitions.PRECISION_1_HOUR,
        ):
            raise ValueError(f"Unsupported projection precision: {precision!s}.")

        normalized_timestamp = date_time_values._GetNormalizedTimestamp()
        if normalized_timestamp is None:
            raise ValueError("Unable to determine date and time value")

        projection = self._ProjectTimestamp(normalized_timestamp, precision)
        return [projection]

    def ProjectInterpretations(self, date_time_values_list, precision):
        """Projects the available interpretations of a date and time value.

        Each interpretation is projected independently. Distinct projections
        are preserved so the audience can see that multiple calendar days or
        hours are possible without revealing the internal time that separates
        them.

        Args:
          date_time_values_list (list[DateTimeValues]): available
              interpretations of the same date and time value.
          precision (str): target precision, which is PRECISION_1_DAY or
              PRECISION_1_HOUR.

        Returns:
          list[TimeProjection]: distinct projections sorted in chronological
              order.

        Raises:
          ValueError: if no interpretations are provided or one cannot be
              projected.
        """
        if not date_time_values_list:
            raise ValueError("At least one date and time interpretation required")

        projections = set()
        for date_time_values in date_time_values_list:
            projections.update(
                self.ProjectDateTimeValues(date_time_values, precision)
            )

        return sorted(projections)

    def ProjectRange(self, time_range, precision):
        """Projects a confirmed range of possible date and time values.

        Only the projected boundaries of the range are returned. Values inside
        the range are not enumerated, which prevents a large or unbounded set
        of internal times from being reconstructed.

        Args:
          time_range (TimeRange): confirmed range of possible values.
          precision (str): target precision, which is PRECISION_1_DAY or
              PRECISION_1_HOUR.

        Returns:
          tuple[TimeProjection, TimeProjection]: projections of the inclusive
              start and end of the range.

        Raises:
          ValueError: if the range cannot be projected.
        """
        if not isinstance(time_range, TimeRange):
            raise ValueError("Not an instance of TimeRange")

        start_projection = self.ProjectDateTimeValues(
            time_range.start_date_time_values, precision
        )[0]
        end_projection = self.ProjectDateTimeValues(
            time_range.end_date_time_values, precision
        )[0]

        return start_projection, end_projection
