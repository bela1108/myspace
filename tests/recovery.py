#!/usr/bin/env python3
"""Tests for the date and time recovery implementation."""

import unittest

from dfdatetime import recovery


class RecoveryTest(unittest.TestCase):
    """Tests for the recovery functions."""

    def testRecoverFATDateTimeUnique(self):
        """Tests recovering a unique FAT date time value."""
        result = recovery.RecoverRawValues(
            "2010-08-12 21:06:32", ["FATDateTime"], display_resolution="1s"
        )

        self.assertEqual(result.status, recovery.STATUS_UNIQUE)
        self.assertEqual(result.candidate_count, 1)
        self.assertEqual(result.candidate_sets[0].first_raw, 0xA8D03D0C)
        self.assertEqual(
            result.original_fingerprint,
            recovery.ComputeOriginalFingerprint("FATDateTime", 0xA8D03D0C),
        )
        self.assertFalse(result.crosses_midnight)

    def testRecoverFATDateTimeNoCandidate(self):
        """Tests a display that cannot be represented by FAT date time."""
        result = recovery.RecoverRawValues(
            "2010-08-12 21:06:31", ["FATDateTime"], display_resolution="1s"
        )

        self.assertEqual(result.status, recovery.STATUS_NO_CANDIDATE)
        self.assertEqual(result.candidate_count, 0)
        self.assertIsNone(result.original_fingerprint)

    def testRecoverFATDateTimeBeforeRange(self):
        """Tests a display before the FAT date time range."""
        result = recovery.RecoverRawValues(
            "1979-12-31 23:59:58", ["FATDateTime"], display_resolution="2s"
        )

        self.assertEqual(result.status, recovery.STATUS_BEFORE_RANGE)
        self.assertEqual(result.candidate_count, 0)
        self.assertIsNone(result.original_fingerprint)

    def testRecoverFATDateTimeCrossMidnight(self):
        """Tests FAT date time candidates that span midnight."""
        result = recovery.RecoverRawValues(
            "2010-08-12 23:59:58", ["FATDateTime"], display_resolution="4s"
        )

        self.assertEqual(result.status, recovery.STATUS_MULTIPLE)
        self.assertEqual(result.candidate_count, 2)
        self.assertTrue(result.crosses_midnight)
        self.assertEqual(result.date_span, ["2010-08-12", "2010-08-13"])

    def testRecoverFATTimestampUnique(self):
        """Tests recovering a unique FAT timestamp value."""
        result = recovery.RecoverRawValues(
            "2021-07-09 22:11:30.24", ["FATTimestamp"], display_resolution="10ms"
        )

        self.assertEqual(result.status, recovery.STATUS_UNIQUE)
        self.assertEqual(result.candidate_sets[0].first_raw, 131033589024)

    def testRecoverDefaultResolution(self):
        """Tests deriving the display resolution from the fraction of second."""
        result = recovery.RecoverRawValues("2021-07-09 22:11:30.24", ["FATTimestamp"])

        self.assertEqual(result.display_resolution, "10ms")
        self.assertEqual(result.status, recovery.STATUS_UNIQUE)

        result = recovery.RecoverRawValues("2010-08-12 21:06:31.5468750", ["Filetime"])

        self.assertEqual(result.display_resolution, "100ns")
        self.assertEqual(result.status, recovery.STATUS_UNIQUE)

    def testRecoverFiletimeUnique(self):
        """Tests recovering a unique FILETIME value."""
        result = recovery.RecoverRawValues(
            "2010-08-12 21:06:31.5468750",
            ["Filetime"],
            display_resolution="100ns",
        )

        self.assertEqual(result.status, recovery.STATUS_UNIQUE)
        self.assertEqual(result.candidate_sets[0].first_raw, 0x01CB3A623D0A17CE)

    def testRecoverFiletimeMultiple(self):
        """Tests multiple FILETIME candidates for a one-second display."""
        result = recovery.RecoverRawValues(
            "2010-08-12 21:06:32", ["Filetime"], display_resolution="1s"
        )

        self.assertEqual(result.status, recovery.STATUS_MULTIPLE)
        self.assertEqual(result.candidate_count, 10000000)
        self.assertEqual(result.candidate_sets[0].raw_values, [])
        self.assertIsNone(result.original_fingerprint)

    def testRecoverFiletimeCrossMidnight(self):
        """Tests FILETIME candidates that span midnight due to rounding."""
        result = recovery.RecoverRawValues(
            "2010-08-13 00:00:00",
            ["Filetime"],
            display_resolution="1s",
            rounding="round",
        )

        self.assertEqual(result.status, recovery.STATUS_MULTIPLE)
        self.assertTrue(result.crosses_midnight)
        self.assertEqual(result.date_span, ["2010-08-12", "2010-08-13"])
        self.assertEqual(
            result.candidate_sets[0].first_display, "2010-08-12 23:59:59.5000000"
        )
        self.assertEqual(
            result.candidate_sets[0].last_display, "2010-08-13 00:00:00.4999999"
        )

    def testRecoverFiletimeBeforeRange(self):
        """Tests a display before the FILETIME range."""
        result = recovery.RecoverRawValues(
            "1600-12-31 23:59:59.9999999",
            ["Filetime"],
            display_resolution="100ns",
        )

        self.assertEqual(result.status, recovery.STATUS_BEFORE_RANGE)
        self.assertEqual(result.candidate_count, 0)

    def testRecoverMultipleEncodings(self):
        """Tests multiple encodings for the same display value."""
        result = recovery.RecoverRawValues(
            "2010-08-12 21:06:32", ["FATDateTime", "Filetime"], "1s"
        )

        self.assertEqual(result.status, recovery.STATUS_MULTIPLE)
        self.assertEqual(result.candidate_count, 10000001)
        self.assertIsNone(result.original_fingerprint)

    def testRecoverTimeZoneOffset(self):
        """Tests that a time zone offset does not change the literal value."""
        result = recovery.RecoverRawValues(
            "2010-08-12 21:06:32+01:00", ["FATDateTime"], "1s"
        )

        self.assertEqual(result.status, recovery.STATUS_UNIQUE)
        self.assertEqual(result.time_zone_offset, 60)
        self.assertEqual(result.candidate_sets[0].first_raw, 0xA8D03D0C)

    def testRecoverAliases(self):
        """Tests encoding aliases."""
        self.assertEqual(recovery.NormalizeEncoding("fat"), "FATDateTime")
        self.assertEqual(recovery.NormalizeEncoding("ntfs"), "Filetime")
        self.assertEqual(recovery.NormalizeEncoding("fat-timestamp"), "FATTimestamp")

    def testRecoverInvalidArguments(self):
        """Tests invalid arguments."""
        with self.assertRaises(ValueError):
            recovery.RecoverRawValues("2010-08-12", [])

        with self.assertRaises(ValueError):
            recovery.RecoverRawValues("2010-08-12", ["bogus"])

        with self.assertRaises(ValueError):
            recovery.RecoverRawValues("2010-08-12", ["Filetime"], "bogus")

        with self.assertRaises(ValueError):
            recovery.RecoverRawValues("2010-08-12", ["Filetime"], rounding="sideways")

        with self.assertRaises(ValueError):
            recovery.RecoverRawValues("2010-13-12", ["Filetime"])


if __name__ == "__main__":
    unittest.main()
