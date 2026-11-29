"""Time interval implementation."""

import decimal

from dfdatetime import interface


class TimeInterval:
    """Time interval.

    A time interval defines a period of time between a start and end date and
    time value. Both boundaries are inclusive.

    Attributes:
      end (DateTimeValues): end of the interval, which is inclusive.
      start (DateTimeValues): start of the interval, which is inclusive.
    """

    def __init__(self, start, end):
        """Initializes a time interval.

        Args:
          start (DateTimeValues): start of the interval, which is inclusive.
          end (DateTimeValues): end of the interval, which is inclusive.

        Raises:
          ValueError: if start or end is not an instance of DateTimeValues, if
              either boundary does not define a normalized timestamp, or if the
              end is before the start.
        """
        super().__init__()

        if not isinstance(start, interface.DateTimeValues):
            raise ValueError("Start not an instance of DateTimeValues")

        if not isinstance(end, interface.DateTimeValues):
            raise ValueError("End not an instance of DateTimeValues")

        start_timestamp = (
            start._GetNormalizedTimestamp()  # pylint: disable=protected-access
        )
        end_timestamp = (
            end._GetNormalizedTimestamp()  # pylint: disable=protected-access
        )

        if start_timestamp is None:
            raise ValueError("Start does not define a normalized timestamp")

        if end_timestamp is None:
            raise ValueError("End does not define a normalized timestamp")

        if end_timestamp < start_timestamp:
            raise ValueError("End cannot be before start")

        self.end = end
        self.start = start

    @property
    def duration(self):
        """decimal.Decimal: duration of the interval in seconds."""
        start_timestamp = (
            self.start._GetNormalizedTimestamp()  # pylint: disable=protected-access
        )
        end_timestamp = (
            self.end._GetNormalizedTimestamp()  # pylint: disable=protected-access
        )

        return end_timestamp - start_timestamp

    def __eq__(self, other):
        """Determines if the time interval is equal to another.

        Args:
          other (TimeInterval): time interval to compare against.

        Returns:
          bool: True if the time interval is equal to the other.
        """
        if not isinstance(other, TimeInterval):
            return False

        return self.start == other.start and self.end == other.end

    def __ne__(self, other):
        """Determines if the time interval is not equal to another.

        Args:
          other (TimeInterval): time interval to compare against.

        Returns:
          bool: True if the time interval is not equal to the other.
        """
        return not self.__eq__(other)

    def __repr__(self):
        """Retrieves a string representation of the time interval.

        Returns:
          str: string representation of the time interval.
        """
        start_string = self.start.CopyToDateTimeString()
        end_string = self.end.CopyToDateTimeString()
        return f"[{start_string!s}, {end_string!s}]"

    def Contains(self, date_time_values):
        """Determines if date and time values fall within the interval.

        Both boundaries of the interval are inclusive.

        Args:
          date_time_values (DateTimeValues): date and time values to test.

        Returns:
          bool: True if the date and time values fall within the interval.

        Raises:
          ValueError: if date_time_values is not an instance of DateTimeValues
              or does not define a normalized timestamp.
        """
        if not isinstance(date_time_values, interface.DateTimeValues):
            raise ValueError("Date time values not an instance of DateTimeValues")

        normalized_timestamp = (
            date_time_values._GetNormalizedTimestamp()
        )  # pylint: disable=protected-access
        if normalized_timestamp is None:
            raise ValueError(
                "Date time values do not define a normalized timestamp"
            )

        return self.start <= date_time_values <= self.end
