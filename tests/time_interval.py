#!/usr/bin/env python3
"""Tests for the time interval implementation."""

import decimal
import unittest

from dfdatetime import time_elements
from dfdatetime import time_interval


class TimeIntervalTest(unittest.TestCase):
    """Tests for the time interval."""

    def _CreateTimeElements(self, hour, minute, second=0, microseconds=None):
        """Creates time elements for testing.

        Args:
          hour (int): hour of day.
          minute (int): minute of the hour.
          second (Optional[int]): second of the minute.
          microseconds (Optional[int]): microseconds of the second.

        Returns:
          TimeElements|TimeElementsInMicroseconds: date and time values.
        """
        if microseconds is None:
            return time_elements.TimeElements(
                time_elements_tuple=(2026, 11, 30, hour, minute, second)
            )

        return time_elements.TimeElementsInMicroseconds(
            time_elements_tuple=(
                2026,
                11,
                30,
                hour,
                minute,
                second,
                microseconds,
            )
        )

    def testInitialize(self):
        """Tests initialization of a time interval."""
        interval = time_interval.TimeInterval(
            self._CreateTimeElements(10, 0), self._CreateTimeElements(11, 0)
        )

        self.assertEqual(
            interval.start.CopyToDateTimeString(), "2026-11-30 10:00:00"
        )
        self.assertEqual(
            interval.end.CopyToDateTimeString(), "2026-11-30 11:00:00"
        )

    def testInitializeInvalidEndBeforeStart(self):
        """Tests initialization rejects an end before the start."""
        with self.assertRaises(ValueError):
            time_interval.TimeInterval(
                self._CreateTimeElements(11, 0),
                self._CreateTimeElements(10, 0),
            )

    def testInitializeInvalidTypes(self):
        """Tests initialization rejects invalid boundary types."""
        with self.assertRaises(ValueError):
            time_interval.TimeInterval(
                None, self._CreateTimeElements(10, 0)
            )

        with self.assertRaises(ValueError):
            time_interval.TimeInterval(
                self._CreateTimeElements(10, 0), None
            )

    def testDuration(self):
        """Tests the duration property."""
        interval = time_interval.TimeInterval(
            self._CreateTimeElements(10, 0, 0),
            self._CreateTimeElements(10, 0, 30, 500000),
        )

        self.assertEqual(interval.duration, decimal.Decimal("30.500000"))

    def testEquality(self):
        """Tests the equality operators."""
        interval = time_interval.TimeInterval(
            self._CreateTimeElements(10, 0), self._CreateTimeElements(11, 0)
        )
        equal_interval = time_interval.TimeInterval(
            self._CreateTimeElements(10, 0), self._CreateTimeElements(11, 0)
        )
        different_interval = time_interval.TimeInterval(
            self._CreateTimeElements(10, 0), self._CreateTimeElements(12, 0)
        )

        self.assertEqual(interval, equal_interval)
        self.assertNotEqual(interval, different_interval)
        self.assertNotEqual(interval, None)

    def testContains(self):
        """Tests the Contains function."""
        interval = time_interval.TimeInterval(
            self._CreateTimeElements(10, 0), self._CreateTimeElements(11, 0)
        )

        self.assertTrue(
            interval.Contains(self._CreateTimeElements(10, 0))
        )
        self.assertTrue(
            interval.Contains(self._CreateTimeElements(10, 30))
        )
        self.assertTrue(
            interval.Contains(self._CreateTimeElements(11, 0))
        )
        self.assertFalse(
            interval.Contains(
                self._CreateTimeElements(9, 59, 59, 999999)
            )
        )
        self.assertFalse(
            interval.Contains(self._CreateTimeElements(11, 0, 1))
        )

        with self.assertRaises(ValueError):
            interval.Contains(None)

    def testRepr(self):
        """Tests the representation function."""
        interval = time_interval.TimeInterval(
            self._CreateTimeElements(10, 0), self._CreateTimeElements(11, 0)
        )

        self.assertEqual(
            repr(interval),
            "[2026-11-30 10:00:00, 2026-11-30 11:00:00]",
        )


if __name__ == "__main__":
    unittest.main()
