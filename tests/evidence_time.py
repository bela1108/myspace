#!/usr/bin/env python3
"""Tests for the evidence-based date and time boundary implementation."""

import decimal
import unittest

from dfdatetime import evidence_time
from dfdatetime import posix_time


class EvidenceTimeBoundaryTest(unittest.TestCase):
    """Tests for the evidence time boundary."""

    def testGetTimestamp(self):
        """Tests the GetTimestamp function."""
        date_time = posix_time.PosixTime(timestamp=100)

        timestamp = evidence_time.EvidenceTimeBoundary.GetTimestamp(date_time)
        self.assertEqual(timestamp, decimal.Decimal(100))
        self.assertIsNone(evidence_time.EvidenceTimeBoundary.GetTimestamp(None))


class EvidenceEventTest(unittest.TestCase):
    """Tests for the evidence event."""

    @staticmethod
    def _CreateLocalTime(timestamp):
        """Creates local date and time values without a known time zone offset."""
        date_time = posix_time.PosixTime(timestamp=timestamp)
        date_time.time_zone_offset = None
        return date_time

    def testGetTimeBoundaryWithTimeZoneOffset(self):
        """Tests the GetTimeBoundary function with a time zone offset."""
        date_time = self._CreateLocalTime(100)
        event = evidence_time.EvidenceEvent(
            date_time, local_time_zone_offset_minutes_from_utc=60
        )

        time_boundary = event.GetTimeBoundary()
        self.assertEqual(
            evidence_time.EvidenceTimeBoundary.GetTimestamp(time_boundary.start_time),
            decimal.Decimal(-3500),
        )
        self.assertEqual(
            evidence_time.EvidenceTimeBoundary.GetTimestamp(time_boundary.end_time),
            decimal.Decimal(-3500),
        )

    def testGetTimeBoundaryWithUncertainTimeZone(self):
        """Tests the GetTimeBoundary function with an uncertain time zone."""
        date_time = self._CreateLocalTime(100)
        event = evidence_time.EvidenceEvent(
            date_time,
            local_time_zone_offset_minutes_from_utc=60,
            local_time_zone_uncertainty_minutes=60,
        )

        time_boundary = event.GetTimeBoundary()
        self.assertEqual(
            evidence_time.EvidenceTimeBoundary.GetTimestamp(time_boundary.start_time),
            decimal.Decimal(-7100),
        )
        self.assertEqual(
            evidence_time.EvidenceTimeBoundary.GetTimestamp(time_boundary.end_time),
            decimal.Decimal(100),
        )

    def testGetTimeBoundaryWithSubmicrosecondPrecision(self):
        """Tests conservative rounding of sub-microsecond event boundaries."""
        date_time = posix_time.PosixTimeInMicroseconds(timestamp=1_000_001)
        date_time.time_zone_offset = None
        event = evidence_time.EvidenceEvent(
            date_time,
            local_time_zone_offset_minutes_from_utc=60,
            local_time_zone_uncertainty_minutes=1,
        )

        time_boundary = event.GetTimeBoundary()
        self.assertEqual(
            evidence_time.EvidenceTimeBoundary.GetTimestamp(time_boundary.start_time),
            decimal.Decimal("-3658.999999"),
        )
        self.assertEqual(
            evidence_time.EvidenceTimeBoundary.GetTimestamp(time_boundary.end_time),
            decimal.Decimal("-3538.999999"),
        )

    def testInvalidUncertaintyWithoutOffset(self):
        """Tests initialization with uncertainty but no time zone offset."""
        date_time = posix_time.PosixTime(timestamp=100)

        with self.assertRaises(ValueError):
            evidence_time.EvidenceEvent(
                date_time, local_time_zone_uncertainty_minutes=60
            )


class FirstAppearanceTimeBoundaryTest(unittest.TestCase):
    """Tests for the first appearance time boundary."""

    _JANUARY_SCAN = 1704067200
    _FEBRUARY_SCAN = 1706745600

    @staticmethod
    def _CreateLocalTime(timestamp):
        """Creates local date and time values without a known time zone offset."""
        date_time = posix_time.PosixTime(timestamp=timestamp)
        date_time.time_zone_offset = None
        return date_time

    @staticmethod
    def _CreateUtcTime(timestamp):
        """Creates UTC date and time values."""
        return posix_time.PosixTime(timestamp=timestamp)

    def testFromEvidenceWithCompleteCoverage(self):
        """Tests FromEvidence with complete scan coverage."""
        first_scan = evidence_time.DirectoryScan(
            self._CreateLocalTime(self._JANUARY_SCAN), observed=False
        )
        second_scan = evidence_time.DirectoryScan(
            self._CreateLocalTime(self._FEBRUARY_SCAN), observed=True
        )

        time_boundary = evidence_time.FirstAppearanceTimeBoundary.FromEvidence(
            [first_scan, second_scan]
        )

        self.assertEqual(
            evidence_time.EvidenceTimeBoundary.GetTimestamp(time_boundary.start_time),
            decimal.Decimal(self._JANUARY_SCAN),
        )
        self.assertEqual(
            evidence_time.EvidenceTimeBoundary.GetTimestamp(time_boundary.end_time),
            decimal.Decimal(self._FEBRUARY_SCAN),
        )

    def testFromEvidenceWithMissingCoverageListing(self):
        """Tests FromEvidence when a scan listing does not cover the directory."""
        first_scan = evidence_time.DirectoryScan(
            self._CreateLocalTime(self._JANUARY_SCAN),
            has_complete_coverage=False,
            observed=False,
        )
        second_scan = evidence_time.DirectoryScan(
            self._CreateLocalTime(self._FEBRUARY_SCAN), observed=True
        )

        time_boundary = evidence_time.FirstAppearanceTimeBoundary.FromEvidence(
            [first_scan, second_scan]
        )

        self.assertIsNone(time_boundary.start_time)
        self.assertEqual(
            evidence_time.EvidenceTimeBoundary.GetTimestamp(time_boundary.end_time),
            decimal.Decimal(self._FEBRUARY_SCAN),
        )

    def testFromEvidenceWithMissingCoverageAndUncertainTimeZone(self):
        """Tests FromEvidence with missing coverage and uncertain time zone."""
        incomplete_scan = evidence_time.DirectoryScan(
            self._CreateLocalTime(self._JANUARY_SCAN),
            has_complete_coverage=False,
            observed=False,
        )
        observed_scan = evidence_time.DirectoryScan(
            self._CreateLocalTime(self._FEBRUARY_SCAN),
            observed=True,
            local_time_zone_offset_minutes_from_utc=60,
            local_time_zone_uncertainty_minutes=30,
        )

        time_boundary = evidence_time.FirstAppearanceTimeBoundary.FromEvidence(
            [incomplete_scan, observed_scan]
        )

        self.assertIsNone(time_boundary.start_time)
        self.assertEqual(
            evidence_time.EvidenceTimeBoundary.GetTimestamp(time_boundary.end_time),
            decimal.Decimal(self._FEBRUARY_SCAN - 5400),
        )

    def testFromEvidenceWithUncertainLocalTimeZone(self):
        """Tests FromEvidence with uncertain local time zones."""
        first_scan = evidence_time.DirectoryScan(
            self._CreateLocalTime(self._JANUARY_SCAN),
            observed=False,
            local_time_zone_offset_minutes_from_utc=60,
            local_time_zone_uncertainty_minutes=30,
        )
        second_scan = evidence_time.DirectoryScan(
            self._CreateLocalTime(self._FEBRUARY_SCAN),
            observed=True,
            local_time_zone_offset_minutes_from_utc=60,
            local_time_zone_uncertainty_minutes=30,
        )

        time_boundary = evidence_time.FirstAppearanceTimeBoundary.FromEvidence(
            [first_scan, second_scan]
        )

        self.assertEqual(
            evidence_time.EvidenceTimeBoundary.GetTimestamp(time_boundary.start_time),
            decimal.Decimal(self._JANUARY_SCAN - 5400),
        )
        self.assertEqual(
            evidence_time.EvidenceTimeBoundary.GetTimestamp(time_boundary.end_time),
            decimal.Decimal(self._FEBRUARY_SCAN - 5400),
        )

    def testFromEvidenceWithIndependentEventBeforeFirstObservation(self):
        """Tests FromEvidence with an independent presence event."""
        first_scan = evidence_time.DirectoryScan(
            self._CreateLocalTime(self._JANUARY_SCAN), observed=False
        )
        event_time = (self._JANUARY_SCAN + self._FEBRUARY_SCAN) // 2
        event = evidence_time.EvidenceEvent(self._CreateUtcTime(event_time))
        second_scan = evidence_time.DirectoryScan(
            self._CreateLocalTime(self._FEBRUARY_SCAN), observed=True
        )

        time_boundary = evidence_time.FirstAppearanceTimeBoundary.FromEvidence(
            [first_scan, second_scan], evidence_events=[event]
        )

        self.assertEqual(
            evidence_time.EvidenceTimeBoundary.GetTimestamp(time_boundary.start_time),
            decimal.Decimal(self._JANUARY_SCAN),
        )
        self.assertEqual(
            evidence_time.EvidenceTimeBoundary.GetTimestamp(time_boundary.end_time),
            decimal.Decimal(event_time),
        )

    def testFromEvidenceWithIndependentEventWithoutAbsenceProof(self):
        """Tests FromEvidence with an event but no scan proving absence."""
        incomplete_scan = evidence_time.DirectoryScan(
            self._CreateLocalTime(self._JANUARY_SCAN),
            has_complete_coverage=False,
            observed=False,
        )
        event_time = (self._JANUARY_SCAN + self._FEBRUARY_SCAN) // 2
        event = evidence_time.EvidenceEvent(self._CreateUtcTime(event_time))
        observed_scan = evidence_time.DirectoryScan(
            self._CreateLocalTime(self._FEBRUARY_SCAN), observed=True
        )

        time_boundary = evidence_time.FirstAppearanceTimeBoundary.FromEvidence(
            [incomplete_scan, observed_scan], evidence_events=[event]
        )

        self.assertIsNone(time_boundary.start_time)
        self.assertEqual(
            evidence_time.EvidenceTimeBoundary.GetTimestamp(time_boundary.end_time),
            decimal.Decimal(event_time),
        )

    def testFromEvidenceWithOverlappingEvidence(self):
        """Tests FromEvidence with evidence whose intervals overlap."""
        first_scan = evidence_time.DirectoryScan(
            self._CreateLocalTime(self._JANUARY_SCAN),
            observed=False,
            local_time_zone_offset_minutes_from_utc=60,
            local_time_zone_uncertainty_minutes=30,
        )
        event = evidence_time.EvidenceEvent(
            self._CreateUtcTime(self._JANUARY_SCAN - 3600)
        )

        with self.assertRaises(ValueError):
            evidence_time.FirstAppearanceTimeBoundary.FromEvidence(
                [first_scan], evidence_events=[event]
            )

    def testFromEvidenceWithTouchingEvidenceIntervals(self):
        """Tests FromEvidence when evidence intervals touch but do not overlap."""
        first_scan = evidence_time.DirectoryScan(
            self._CreateLocalTime(100), observed=False
        )
        event = evidence_time.EvidenceEvent(self._CreateUtcTime(100))

        time_boundary = evidence_time.FirstAppearanceTimeBoundary.FromEvidence(
            [first_scan], evidence_events=[event]
        )

        self.assertEqual(
            evidence_time.EvidenceTimeBoundary.GetTimestamp(time_boundary.start_time),
            decimal.Decimal(100),
        )
        self.assertEqual(
            evidence_time.EvidenceTimeBoundary.GetTimestamp(time_boundary.end_time),
            decimal.Decimal(100),
        )

    def testFromEvidenceWithIncompleteScanBetweenEvidence(self):
        """Tests FromEvidence ignores an incomplete scan between evidence."""
        first_scan = evidence_time.DirectoryScan(
            self._CreateLocalTime(100), observed=False
        )
        incomplete_scan = evidence_time.DirectoryScan(
            self._CreateLocalTime(150),
            has_complete_coverage=False,
            observed=False,
        )
        observed_scan = evidence_time.DirectoryScan(
            self._CreateLocalTime(200), observed=True
        )

        time_boundary = evidence_time.FirstAppearanceTimeBoundary.FromEvidence(
            [first_scan, incomplete_scan, observed_scan]
        )

        self.assertEqual(
            evidence_time.EvidenceTimeBoundary.GetTimestamp(time_boundary.start_time),
            decimal.Decimal(100),
        )
        self.assertEqual(
            evidence_time.EvidenceTimeBoundary.GetTimestamp(time_boundary.end_time),
            decimal.Decimal(200),
        )

    def testFromEvidenceWithoutPresenceProof(self):
        """Tests FromEvidence without evidence proving presence."""
        scan = evidence_time.DirectoryScan(
            self._CreateLocalTime(self._JANUARY_SCAN), observed=False
        )

        with self.assertRaises(ValueError):
            evidence_time.FirstAppearanceTimeBoundary.FromEvidence([scan])

    def testFromEvidenceWithoutScans(self):
        """Tests FromEvidence without scans."""
        with self.assertRaises(ValueError):
            evidence_time.FirstAppearanceTimeBoundary.FromEvidence([])


if __name__ == "__main__":
    unittest.main()
