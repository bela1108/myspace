#!/usr/bin/env python3
"""Tests for the conservative date and time ordering helpers."""

import decimal
import unittest

from dfdatetime import definitions
from dfdatetime import fat_date_time
from dfdatetime import ordering
from dfdatetime import posix_time


class TimeRangeTest(unittest.TestCase):
    """Tests for the time range."""

    def testInitialize(self):
        """Tests the __init__ function."""
        time_range = ordering.TimeRange(
            decimal.Decimal("1281643592.0"), decimal.Decimal("1281643594.0")
        )
        self.assertEqual(time_range.lower_bound, decimal.Decimal("1281643592.0"))
        self.assertEqual(time_range.upper_bound, decimal.Decimal("1281643594.0"))

        with self.assertRaises(ValueError):
            ordering.TimeRange(
                decimal.Decimal("1281643594.0"), decimal.Decimal("1281643592.0")
            )

    def testIsAfter(self):
        """Tests the IsAfter function."""
        time_range = ordering.TimeRange(
            decimal.Decimal("1281643592.0"), decimal.Decimal("1281643594.0")
        )
        other_time_range = ordering.TimeRange(
            decimal.Decimal("1281643600.0"), decimal.Decimal("1281643601.0")
        )

        self.assertFalse(time_range.IsAfter(other_time_range))
        self.assertTrue(other_time_range.IsAfter(time_range))

    def testIsBefore(self):
        """Tests the IsBefore function."""
        time_range = ordering.TimeRange(
            decimal.Decimal("1281643592.0"), decimal.Decimal("1281643594.0")
        )
        other_time_range = ordering.TimeRange(
            decimal.Decimal("1281643600.0"), decimal.Decimal("1281643601.0")
        )

        self.assertTrue(time_range.IsBefore(other_time_range))
        self.assertFalse(other_time_range.IsBefore(time_range))

    def testOverlaps(self):
        """Tests the Overlaps function."""
        time_range = ordering.TimeRange(
            decimal.Decimal("1281643592.0"), decimal.Decimal("1281643594.0")
        )
        other_time_range = ordering.TimeRange(
            decimal.Decimal("1281643593.0"), decimal.Decimal("1281643601.0")
        )
        distant_time_range = ordering.TimeRange(
            decimal.Decimal("1281643600.0"), decimal.Decimal("1281643601.0")
        )

        self.assertTrue(time_range.Overlaps(other_time_range))
        self.assertFalse(time_range.Overlaps(distant_time_range))


class TrustedAnchorTest(unittest.TestCase):
    """Tests for the trusted anchor."""

    def testExplains(self):
        """Tests the Explains function."""
        anchor = ordering.TrustedAnchor(
            60,
            local_lower_bound=decimal.Decimal("1281640000.0"),
            local_upper_bound=decimal.Decimal("1281650000.0"),
        )

        local_time_range = ordering.TimeRange(
            decimal.Decimal("1281647192.0"), decimal.Decimal("1281647194.0")
        )
        self.assertTrue(anchor.Explains(local_time_range))

        local_time_range = ordering.TimeRange(
            decimal.Decimal("1281660000.0"), decimal.Decimal("1281660002.0")
        )
        self.assertFalse(anchor.Explains(local_time_range))

        local_time_range = ordering.TimeRange(
            decimal.Decimal("1281630000.0"), decimal.Decimal("1281630002.0")
        )
        self.assertFalse(anchor.Explains(local_time_range))

        anchor = ordering.TrustedAnchor(60)
        local_time_range = ordering.TimeRange(
            decimal.Decimal("1281660000.0"), decimal.Decimal("1281660002.0")
        )
        self.assertTrue(anchor.Explains(local_time_range))


class GetTimeRangesTest(unittest.TestCase):
    """Tests for the GetTimeRanges function."""

    def testGetTimeRangesWithTrustedOffset(self):
        """Tests GetTimeRanges with a value with a trusted time zone offset."""
        fat_date_time_object = fat_date_time.FATDateTime(
            fat_date_time=0xA8D03D0C, time_zone_offset=60
        )

        time_ranges = ordering.GetTimeRanges(fat_date_time_object)

        self.assertEqual(len(time_ranges), 1)
        self.assertEqual(
            time_ranges[0].lower_bound, decimal.Decimal("1281643592.0")
        )
        self.assertEqual(
            time_ranges[0].upper_bound, decimal.Decimal("1281643594.0")
        )

    def testGetTimeRangesWithLocalTime(self):
        """Tests GetTimeRanges with a FAT local time value."""
        fat_date_time_object = fat_date_time.FATDateTime(
            fat_date_time=0xA8D03D0C
        )

        time_ranges = ordering.GetTimeRanges(
            fat_date_time_object, time_zone_offsets=[60]
        )

        self.assertEqual(len(time_ranges), 1)
        self.assertEqual(
            time_ranges[0].lower_bound, decimal.Decimal("1281643592.0")
        )
        self.assertEqual(
            time_ranges[0].upper_bound, decimal.Decimal("1281643594.0")
        )

    def testGetTimeRangesWithTimeRegimeChange(self):
        """Tests GetTimeRanges with multiple trusted offset candidates."""
        fat_date_time_object = fat_date_time.FATDateTime(
            fat_date_time=0xA8D03D0C
        )

        time_ranges = ordering.GetTimeRanges(
            fat_date_time_object, time_zone_offsets=[120, 60]
        )

        self.assertEqual(len(time_ranges), 2)
        self.assertEqual(
            time_ranges[0].lower_bound, decimal.Decimal("1281639992.0")
        )
        self.assertEqual(
            time_ranges[0].upper_bound, decimal.Decimal("1281639994.0")
        )
        self.assertEqual(
            time_ranges[1].lower_bound, decimal.Decimal("1281643592.0")
        )
        self.assertEqual(
            time_ranges[1].upper_bound, decimal.Decimal("1281643594.0")
        )

    def testGetTimeRangesWithDayChange(self):
        """Tests GetTimeRanges with a precision that spans a day change."""
        posix_time_object = posix_time.PosixTime(
            precision=definitions.PRECISION_1_DAY, timestamp=1281590400
        )

        time_ranges = ordering.GetTimeRanges(
            posix_time_object, time_zone_offsets=[0]
        )

        self.assertEqual(len(time_ranges), 1)
        self.assertEqual(
            time_ranges[0].lower_bound, decimal.Decimal("1281590400")
        )
        self.assertEqual(
            time_ranges[0].upper_bound, decimal.Decimal("1281676800")
        )

    def testGetTimeRangesWithTrustedAnchor(self):
        """Tests that an anchor only narrows the records it can explain."""
        anchor = ordering.TrustedAnchor(
            60,
            local_lower_bound=decimal.Decimal("1281640000.0"),
            local_upper_bound=decimal.Decimal("1281650000.0"),
        )

        # A record inside the window of the anchor is narrowed.
        fat_date_time_object = fat_date_time.FATDateTime(
            fat_date_time=0xA8D03D0C
        )

        time_ranges = ordering.GetTimeRanges(
            fat_date_time_object, time_zone_offsets=[60, 120], anchors=[anchor]
        )

        self.assertEqual(len(time_ranges), 1)
        self.assertEqual(
            time_ranges[0].lower_bound, decimal.Decimal("1281643592.0")
        )

        # A record outside the window of the anchor keeps all candidates.
        fat_date_time_object = fat_date_time.FATDateTime(
            fat_date_time=0xA8D03D0D
        )

        time_ranges = ordering.GetTimeRanges(
            fat_date_time_object, time_zone_offsets=[60, 120], anchors=[anchor]
        )

        self.assertEqual(len(time_ranges), 2)

        # An anchor alone can provide the trusted offset.
        fat_date_time_object = fat_date_time.FATDateTime(
            fat_date_time=0xA8D03D0C
        )

        time_ranges = ordering.GetTimeRanges(
            fat_date_time_object, anchors=[anchor]
        )

        self.assertEqual(len(time_ranges), 1)
        self.assertEqual(
            time_ranges[0].lower_bound, decimal.Decimal("1281643592.0")
        )

    def testGetTimeRangesRaises(self):
        """Tests GetTimeRanges with unsupported values."""
        fat_date_time_object = fat_date_time.FATDateTime()

        with self.assertRaises(ValueError):
            ordering.GetTimeRanges(fat_date_time_object, time_zone_offsets=[60])

        fat_date_time_object = fat_date_time.FATDateTime(
            fat_date_time=0xA8D03D0C, precision="bogus"
        )

        with self.assertRaises(ValueError):
            ordering.GetTimeRanges(fat_date_time_object, time_zone_offsets=[60])

        fat_date_time_object = fat_date_time.FATDateTime(
            fat_date_time=0xA8D03D0C
        )

        with self.assertRaises(ValueError):
            ordering.GetTimeRanges(fat_date_time_object)


class CompareTimeRangesTest(unittest.TestCase):
    """Tests for the CompareTimeRanges function."""

    def testCompareTimeRanges(self):
        """Tests the CompareTimeRanges function."""
        fat_date_time_object = fat_date_time.FATDateTime(
            fat_date_time=0xA8D03D0C
        )
        fat_time_ranges = ordering.GetTimeRanges(
            fat_date_time_object, time_zone_offsets=[60]
        )

        posix_time_object = posix_time.PosixTime(timestamp=1281643600)
        posix_time_ranges = ordering.GetTimeRanges(
            posix_time_object, time_zone_offsets=[0]
        )

        order = ordering.CompareTimeRanges(fat_time_ranges, posix_time_ranges)
        self.assertEqual(order, ordering.ORDER_BEFORE)

        order = ordering.CompareTimeRanges(posix_time_ranges, fat_time_ranges)
        self.assertEqual(order, ordering.ORDER_AFTER)

        # Overlapping ranges cannot be ordered.
        posix_time_object = posix_time.PosixTime(timestamp=1281643593)
        posix_time_ranges = ordering.GetTimeRanges(
            posix_time_object, time_zone_offsets=[0]
        )

        order = ordering.CompareTimeRanges(fat_time_ranges, posix_time_ranges)
        self.assertEqual(order, ordering.ORDER_INDETERMINATE)

        order = ordering.CompareTimeRanges([], posix_time_ranges)
        self.assertEqual(order, ordering.ORDER_INDETERMINATE)

    def testCompareTimeRangesWithMultipleCandidates(self):
        """Tests CompareTimeRanges with multiple candidate ranges."""
        fat_date_time_object = fat_date_time.FATDateTime(
            fat_date_time=0xA8D03D0C
        )
        fat_time_ranges = ordering.GetTimeRanges(
            fat_date_time_object, time_zone_offsets=[60, 120]
        )

        # An audit record between the candidate ranges cannot be ordered.
        posix_time_object = posix_time.PosixTime(timestamp=1281642000)
        posix_time_ranges = ordering.GetTimeRanges(
            posix_time_object, time_zone_offsets=[0]
        )

        order = ordering.CompareTimeRanges(fat_time_ranges, posix_time_ranges)
        self.assertEqual(order, ordering.ORDER_INDETERMINATE)

        # An audit record after all candidate ranges is proven to be later.
        posix_time_object = posix_time.PosixTime(timestamp=1281644000)
        posix_time_ranges = ordering.GetTimeRanges(
            posix_time_object, time_zone_offsets=[0]
        )

        order = ordering.CompareTimeRanges(fat_time_ranges, posix_time_ranges)
        self.assertEqual(order, ordering.ORDER_BEFORE)


class GetProvenPositionTest(unittest.TestCase):
    """Tests for the GetProvenPosition function."""

    def testGetProvenPosition(self):
        """Tests the GetProvenPosition function."""
        fat_date_time_object = fat_date_time.FATDateTime(
            fat_date_time=0xA8D03D0C
        )
        fat_time_ranges = ordering.GetTimeRanges(
            fat_date_time_object, time_zone_offsets=[60, 120]
        )

        posix_time_object = posix_time.PosixTime(timestamp=1281642000)
        middle_time_ranges = ordering.GetTimeRanges(
            posix_time_object, time_zone_offsets=[0]
        )

        posix_time_object = posix_time.PosixTime(timestamp=1281644000)
        late_time_ranges = ordering.GetTimeRanges(
            posix_time_object, time_zone_offsets=[0]
        )

        # The first two events cannot be ordered amongst themselves.
        order = ordering.CompareTimeRanges(fat_time_ranges, middle_time_ranges)
        self.assertEqual(order, ordering.ORDER_INDETERMINATE)

        # The third event is still placed in a proven position after both.
        before, after, indeterminate = ordering.GetProvenPosition(
            late_time_ranges, [fat_time_ranges, middle_time_ranges]
        )
        self.assertEqual(before, [0, 1])
        self.assertEqual(after, [])
        self.assertEqual(indeterminate, [])

        before, after, indeterminate = ordering.GetProvenPosition(
            middle_time_ranges, [fat_time_ranges]
        )
        self.assertEqual(before, [])
        self.assertEqual(after, [])
        self.assertEqual(indeterminate, [0])


if __name__ == "__main__":
    unittest.main()
