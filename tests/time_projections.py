#!/usr/bin/env python3
"""Tests for the time projections implementation."""

import decimal
import unittest

from dfdatetime import definitions
from dfdatetime import posix_time
from dfdatetime import semantic_time
from dfdatetime import time_elements
from dfdatetime import time_projections


# 2024-03-10 23:30:00 UTC, which is 2024-03-11 00:30:00 in UTC+01:00.
TIMESTAMP_23_30_UTC = 1710113400


class TimeProjectionTest(unittest.TestCase):
    """Tests for the time projection value object."""

    def testInitialize(self):
        """Tests the __init__ function."""
        projection = time_projections.TimeProjection(
            definitions.PRECISION_1_DAY, (2024, 3, 11, None)
        )
        self.assertEqual(projection.precision, definitions.PRECISION_1_DAY)
        self.assertEqual(projection.year, 2024)
        self.assertEqual(projection.month, 3)
        self.assertEqual(projection.day_of_month, 11)
        self.assertIsNone(projection.hours)

        projection = time_projections.TimeProjection(
            definitions.PRECISION_1_HOUR, (2024, 3, 11, 0)
        )
        self.assertEqual(projection.hours, 0)

        with self.assertRaises(ValueError):
            time_projections.TimeProjection(
                definitions.PRECISION_1_SECOND, (2024, 3, 11, None)
            )

        with self.assertRaises(ValueError):
            time_projections.TimeProjection(
                definitions.PRECISION_1_DAY, (2024, 3, 11)
            )

        with self.assertRaises(ValueError):
            time_projections.TimeProjection(
                definitions.PRECISION_1_HOUR, (2024, 3, 11, None)
            )

        with self.assertRaises(ValueError):
            time_projections.TimeProjection(
                definitions.PRECISION_1_DAY, (2024, 3, 11, 0)
            )

        with self.assertRaises(ValueError):
            time_projections.TimeProjection(
                definitions.PRECISION_1_DAY, (2024, 13, 11, None)
            )

        with self.assertRaises(ValueError):
            time_projections.TimeProjection(
                definitions.PRECISION_1_HOUR, (2024, 3, 11, 24)
            )

    def testIsImmutable(self):
        """Tests that an existing projection cannot be modified."""
        projection = time_projections.TimeProjection(
            definitions.PRECISION_1_DAY, (2024, 3, 11, None)
        )

        with self.assertRaises(AttributeError):
            projection.precision = definitions.PRECISION_1_HOUR

        with self.assertRaises(AttributeError):
            projection.time_elements_tuple = (2024, 3, 12, None)

    def testCopyToDateTimeString(self):
        """Tests the CopyToDateTimeString function."""
        day_projection = time_projections.TimeProjection(
            definitions.PRECISION_1_DAY, (2024, 3, 11, None)
        )
        self.assertEqual(day_projection.CopyToDateTimeString(), "2024-03-11")

        hour_projection = time_projections.TimeProjection(
            definitions.PRECISION_1_HOUR, (2024, 3, 11, 0)
        )
        self.assertEqual(
            hour_projection.CopyToDateTimeString(), "2024-03-11 00"
        )

    def testEqualityAndSorting(self):
        """Tests equality, hashing and sorting of projections."""
        first = time_projections.TimeProjection(
            definitions.PRECISION_1_DAY, (2024, 3, 11, None)
        )
        second = time_projections.TimeProjection(
            definitions.PRECISION_1_DAY, (2024, 3, 11, None)
        )
        third = time_projections.TimeProjection(
            definitions.PRECISION_1_DAY, (2024, 3, 12, None)
        )

        self.assertEqual(first, second)
        self.assertEqual(hash(first), hash(second))
        self.assertNotEqual(first, third)
        self.assertLess(first, third)
        self.assertEqual(
            sorted([third, first]), [first, third]
        )

        with self.assertRaises(ValueError):
            first.__lt__("2024-03-11")


class TimeRangeTest(unittest.TestCase):
    """Tests for the confirmed time range."""

    def testInitialize(self):
        """Tests the __init__ function."""
        start = posix_time.PosixTime(timestamp=1710028800)
        end = posix_time.PosixTime(timestamp=1710115199)
        time_range = time_projections.TimeRange(start, end)

        self.assertIs(time_range.start_date_time_values, start)
        self.assertIs(time_range.end_date_time_values, end)

        with self.assertRaises(ValueError):
            time_projections.TimeRange(end, start)

        with self.assertRaises(ValueError):
            time_projections.TimeRange(start, None)

        not_set = semantic_time.NotSet()
        with self.assertRaises(ValueError):
            time_projections.TimeRange(not_set, end)


class TimeProjectorTest(unittest.TestCase):
    """Tests for the time projector."""

    def testInitialize(self):
        """Tests the __init__ function."""
        projector = time_projections.TimeProjector(60)
        self.assertEqual(projector.time_zone_offset, 60)

        with self.assertRaises(ValueError):
            time_projections.TimeProjector(14 * 60 + 1)

        with self.assertRaises(ValueError):
            time_projections.TimeProjector(-14 * 60 - 1)

        with self.assertRaises(ValueError):
            time_projections.TimeProjector("60")

        with self.assertRaises(ValueError):
            time_projections.TimeProjector(True)

    def testProjectDayAcrossMidnight(self):
        """Tests day projection across the local midnight boundary."""
        date_time_values = posix_time.PosixTime(
            timestamp=TIMESTAMP_23_30_UTC
        )

        utc_projector = time_projections.TimeProjector(0)
        projections = utc_projector.ProjectDateTimeValues(
            date_time_values, definitions.PRECISION_1_DAY
        )
        self.assertEqual(
            [projection.CopyToDateTimeString() for projection in projections],
            ["2024-03-10"],
        )

        local_projector = time_projections.TimeProjector(60)
        projections = local_projector.ProjectDateTimeValues(
            date_time_values, definitions.PRECISION_1_DAY
        )
        self.assertEqual(
            [projection.CopyToDateTimeString() for projection in projections],
            ["2024-03-11"],
        )

    def testProjectHourAcrossMidnight(self):
        """Tests hour projection across the local midnight boundary."""
        date_time_values = posix_time.PosixTime(
            timestamp=TIMESTAMP_23_30_UTC
        )
        projector = time_projections.TimeProjector(60)

        projections = projector.ProjectDateTimeValues(
            date_time_values, definitions.PRECISION_1_HOUR
        )
        self.assertEqual(len(projections), 1)
        self.assertEqual(
            projections[0].CopyToDateTimeString(), "2024-03-11 00"
        )

    def testProjectTruncatesFinerComponents(self):
        """Tests that projections never retain minute or finer components."""
        projector = time_projections.TimeProjector(0)
        first = posix_time.PosixTime(timestamp=1710113400)
        second = posix_time.PosixTime(timestamp=1710113459)

        first_projections = projector.ProjectDateTimeValues(
            first, definitions.PRECISION_1_HOUR
        )
        second_projections = projector.ProjectDateTimeValues(
            second, definitions.PRECISION_1_HOUR
        )
        self.assertEqual(first_projections, second_projections)
        self.assertEqual(
            first_projections[0].CopyToDateTimeString(), "2024-03-10 23"
        )

        high_precision = posix_time.PosixTimeInMilliseconds(
            timestamp=1710113400123
        )
        projections = projector.ProjectDateTimeValues(
            high_precision, definitions.PRECISION_1_HOUR
        )
        self.assertEqual(
            projections[0].CopyToDateTimeString(), "2024-03-10 23"
        )
        self.assertNotIn(".", projections[0].CopyToDateTimeString())

    def testProjectNegativeOffset(self):
        """Tests projection with a negative time zone offset."""
        # 2024-03-11 00:30 UTC becomes 2024-03-10 19:30 in UTC-05:00.
        date_time_values = posix_time.PosixTime(
            timestamp=TIMESTAMP_23_30_UTC + 3600
        )
        projector = time_projections.TimeProjector(-300)

        projections = projector.ProjectDateTimeValues(
            date_time_values, definitions.PRECISION_1_DAY
        )
        self.assertEqual(
            projections[0].CopyToDateTimeString(), "2024-03-10"
        )

    def testProjectInterpretations(self):
        """Tests projection of multiple available interpretations."""
        projector = time_projections.TimeProjector(60)
        first = posix_time.PosixTime(timestamp=TIMESTAMP_23_30_UTC)
        second = posix_time.PosixTime(timestamp=TIMESTAMP_23_30_UTC + 1800)

        projections = projector.ProjectInterpretations(
            [first, second], definitions.PRECISION_1_DAY
        )
        self.assertEqual(
            [projection.CopyToDateTimeString() for projection in projections],
            ["2024-03-11"],
        )

        # Interpretations that land on different local days stay distinct but
        # only reveal the days, not the times that separate them.
        third = posix_time.PosixTime(
            timestamp=TIMESTAMP_23_30_UTC - 2 * 3600
        )
        projections = projector.ProjectInterpretations(
            [first, third], definitions.PRECISION_1_DAY
        )
        self.assertEqual(
            [projection.CopyToDateTimeString() for projection in projections],
            ["2024-03-10", "2024-03-11"],
        )

        with self.assertRaises(ValueError):
            projector.ProjectInterpretations([], definitions.PRECISION_1_DAY)

    def testProjectRange(self):
        """Tests projection of a confirmed range."""
        projector = time_projections.TimeProjector(60)
        start = posix_time.PosixTime(timestamp=1710028800)
        end = posix_time.PosixTime(timestamp=1710115199)
        time_range = time_projections.TimeRange(start, end)

        start_projection, end_projection = projector.ProjectRange(
            time_range, definitions.PRECISION_1_DAY
        )
        self.assertEqual(start_projection.CopyToDateTimeString(), "2024-03-10")
        self.assertEqual(end_projection.CopyToDateTimeString(), "2024-03-11")

    def testProjectUnsupportedValues(self):
        """Tests error handling without exposing hidden time values."""
        projector = time_projections.TimeProjector(0)

        with self.assertRaises(ValueError):
            projector.ProjectDateTimeValues(
                "2024-03-10", definitions.PRECISION_1_DAY
            )

        with self.assertRaises(ValueError):
            projector.ProjectDateTimeValues(
                posix_time.PosixTime(), definitions.PRECISION_1_MINUTE
            )

        not_set = semantic_time.NotSet()
        with self.assertRaises(ValueError):
            projector.ProjectDateTimeValues(
                not_set, definitions.PRECISION_1_DAY
            )

    def testProjectLocalTimeElements(self):
        """Tests projection of time elements that carry their own offset."""
        date_time_values = time_elements.TimeElements(
            time_elements_tuple=(2024, 3, 10, 23, 30, 0),
            time_zone_offset=60,
        )
        projector = time_projections.TimeProjector(60)

        projections = projector.ProjectDateTimeValues(
            date_time_values, definitions.PRECISION_1_DAY
        )
        self.assertEqual(projections[0].CopyToDateTimeString(), "2024-03-10")

        # The normalized timestamp is UTC (22:30), so a UTC projector lands on
        # the same calendar day while the local representation stays on 23:30.
        utc_projector = time_projections.TimeProjector(0)
        projections = utc_projector.ProjectDateTimeValues(
            date_time_values, definitions.PRECISION_1_DAY
        )
        self.assertEqual(projections[0].CopyToDateTimeString(), "2024-03-10")

        # A value at 00:30 local time crosses midnight when viewed in UTC.
        late_night = time_elements.TimeElements(
            time_elements_tuple=(2024, 3, 11, 0, 30, 0),
            time_zone_offset=60,
        )
        projections = utc_projector.ProjectDateTimeValues(
            late_night, definitions.PRECISION_1_DAY
        )
        self.assertEqual(projections[0].CopyToDateTimeString(), "2024-03-10")

        projections = projector.ProjectDateTimeValues(
            late_night, definitions.PRECISION_1_DAY
        )
        self.assertEqual(projections[0].CopyToDateTimeString(), "2024-03-11")

    def testProjectionUsesDecimalTimestamp(self):
        """Tests that fractional timestamps are floored rather than rounded."""
        projector = time_projections.TimeProjector(0)
        date_time_values = posix_time.PosixTimeInMilliseconds(
            timestamp=1710113399999
        )
        normalized_timestamp = date_time_values._GetNormalizedTimestamp()
        self.assertEqual(
            normalized_timestamp, decimal.Decimal("1710113399.999")
        )

        projections = projector.ProjectDateTimeValues(
            date_time_values, definitions.PRECISION_1_HOUR
        )
        self.assertEqual(
            projections[0].CopyToDateTimeString(), "2024-03-10 23"
        )


if __name__ == "__main__":
    unittest.main()
