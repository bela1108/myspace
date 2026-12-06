#!/usr/bin/env python3
"""Tests for the audience specific time reports implementation."""

import unittest

from dfdatetime import definitions
from dfdatetime import posix_time
from dfdatetime import semantic_time
from dfdatetime import time_elements
from dfdatetime import time_projections
from dfdatetime import time_reports


# 2024-03-10 23:30:00 UTC, which is 2024-03-11 00:30:00 in UTC+01:00.
TIMESTAMP_23_30_UTC = 1710113400


class ReportRecordTest(unittest.TestCase):
    """Tests for the report record."""

    def testInitialize(self):
        """Tests the __init__ function."""
        date_time_values = posix_time.PosixTime(timestamp=TIMESTAMP_23_30_UTC)
        record = time_reports.ReportRecord("obj-1", [date_time_values])

        self.assertEqual(record.identifier, "obj-1")
        self.assertEqual(record.date_time_values_list, [date_time_values])
        self.assertIsNone(record.time_range)

        start = posix_time.PosixTime(timestamp=1710028800)
        end = posix_time.PosixTime(timestamp=1710115199)
        time_range = time_projections.TimeRange(start, end)
        record = time_reports.ReportRecord("obj-2", time_range=time_range)
        self.assertIs(record.time_range, time_range)

        with self.assertRaises(ValueError):
            time_reports.ReportRecord("obj-3")


class DeduplicateDateTimeValuesTest(unittest.TestCase):
    """Tests for date and time value deduplication."""

    def testDeduplicatesSameInternalTime(self):
        """Tests that representations of one internal time are deduplicated."""
        posix_object = posix_time.PosixTime(timestamp=TIMESTAMP_23_30_UTC)
        elements_object = time_elements.TimeElements(
            time_elements_tuple=(2024, 3, 10, 23, 30, 0)
        )
        self.assertEqual(
            posix_object._GetNormalizedTimestamp(),
            elements_object._GetNormalizedTimestamp(),
        )

        result = time_reports.DeduplicateDateTimeValues(
            [posix_object, elements_object]
        )
        self.assertEqual(len(result), 1)
        self.assertIs(result[0], posix_object)

    def testKeepsCoarsestNaturalPrecision(self):
        """Tests that the coarsest precision representation is retained."""
        coarse = time_elements.TimeElements(
            precision=definitions.PRECISION_1_MINUTE,
            time_elements_tuple=(2024, 3, 10, 23, 30, 0),
        )
        fine = posix_time.PosixTimeInMilliseconds(
            timestamp=TIMESTAMP_23_30_UTC * 1000
        )

        result = time_reports.DeduplicateDateTimeValues([fine, coarse])
        self.assertEqual(len(result), 1)
        self.assertIs(result[0], coarse)
        self.assertEqual(result[0].precision, definitions.PRECISION_1_MINUTE)

    def testKeepsDistinctInternalTimes(self):
        """Tests that different internal times are not merged."""
        first = posix_time.PosixTime(timestamp=TIMESTAMP_23_30_UTC)
        second = posix_time.PosixTime(timestamp=TIMESTAMP_23_30_UTC + 60)

        result = time_reports.DeduplicateDateTimeValues([first, second])
        self.assertEqual(result, [first, second])

    def testDeduplicateBeforeReporting(self):
        """Tests that deduplicated records produce a single public group."""
        projector = time_projections.TimeProjector(60)
        generator = time_reports.TimeReportGenerator(projector)

        first = posix_time.PosixTime(timestamp=TIMESTAMP_23_30_UTC)
        second = time_elements.TimeElements(
            time_elements_tuple=(2024, 3, 10, 23, 30, 0)
        )
        values = time_reports.DeduplicateDateTimeValues([first, second])
        records = [time_reports.ReportRecord("obj-a", values)]

        report = generator.GeneratePublicReport(
            records, definitions.PRECISION_1_DAY
        )
        self.assertEqual(len(report["entries"]), 1)
        self.assertEqual(report["entries"][0]["identifiers"], ["obj-a"])

class TimeReportGeneratorTest(unittest.TestCase):
    """Tests for the time report generator."""

    def setUp(self):
        """Sets up the test objects."""
        self.projector = time_projections.TimeProjector(60)
        self.generator = time_reports.TimeReportGenerator(self.projector)

    def testInitialize(self):
        """Tests the __init__ function."""
        with self.assertRaises(ValueError):
            time_reports.TimeReportGenerator(None)

    def testPublicReportGroupsByProjectedDay(self):
        """Tests day grouping and identifier ordering in the public report."""
        first = posix_time.PosixTime(timestamp=TIMESTAMP_23_30_UTC)
        second = posix_time.PosixTime(timestamp=TIMESTAMP_23_30_UTC + 60)
        third = posix_time.PosixTime(timestamp=TIMESTAMP_23_30_UTC - 3600)

        records = [
            time_reports.ReportRecord("obj-b", [second]),
            time_reports.ReportRecord("obj-a", [first]),
            time_reports.ReportRecord("obj-c", [third]),
        ]

        report = self.generator.GeneratePublicReport(
            records, definitions.PRECISION_1_DAY
        )
        self.assertEqual(report["precision"], definitions.PRECISION_1_DAY)
        self.assertEqual(report["time_zone_offset"], 60)
        self.assertEqual(
            report["entries"],
            [
                {
                    "date_time": "2024-03-10",
                    "precision": "1d",
                    "identifiers": ["obj-c"],
                },
                {
                    "date_time": "2024-03-11",
                    "precision": "1d",
                    "identifiers": ["obj-a", "obj-b"],
                },
            ],
        )
        self.assertEqual(report["range_entries"], [])

    def testMinutesChangeKeepsPublicStructure(self):
        """Tests that minute changes preserve the public report structure."""
        first = posix_time.PosixTime(timestamp=TIMESTAMP_23_30_UTC)
        modified_first = posix_time.PosixTime(
            timestamp=TIMESTAMP_23_30_UTC + 120
        )
        second = posix_time.PosixTime(timestamp=TIMESTAMP_23_30_UTC - 3600)
        modified_second = posix_time.PosixTime(
            timestamp=TIMESTAMP_23_30_UTC - 3600 + 180
        )

        records = [
            time_reports.ReportRecord("obj-b", [first]),
            time_reports.ReportRecord("obj-a", [second]),
        ]
        modified_records = [
            time_reports.ReportRecord("obj-b", [modified_first]),
            time_reports.ReportRecord("obj-a", [modified_second]),
        ]

        report = self.generator.GeneratePublicReport(
            records, definitions.PRECISION_1_DAY
        )
        modified_report = self.generator.GeneratePublicReport(
            modified_records, definitions.PRECISION_1_DAY
        )
        self.assertEqual(report, modified_report)

        legal_report = self.generator.GenerateLegalReport(
            records, definitions.PRECISION_1_DAY
        )
        modified_legal_report = self.generator.GenerateLegalReport(
            modified_records, definitions.PRECISION_1_DAY
        )
        self.assertNotEqual(legal_report, modified_legal_report)

    def testPublicReportHourPrecision(self):
        """Tests hour projections for an audience allowed hourly data."""
        first = posix_time.PosixTime(timestamp=TIMESTAMP_23_30_UTC)
        second = posix_time.PosixTime(timestamp=TIMESTAMP_23_30_UTC + 1500)
        records = [
            time_reports.ReportRecord("obj-a", [first]),
            time_reports.ReportRecord("obj-b", [second]),
        ]

        report = self.generator.GeneratePublicReport(
            records, definitions.PRECISION_1_HOUR
        )
        self.assertEqual(
            report["entries"],
            [
                {
                    "date_time": "2024-03-11 00",
                    "precision": "1h",
                    "identifiers": ["obj-a", "obj-b"],
                }
            ],
        )

    def testPublicReportDoesNotLeakFinerComponents(self):
        """Tests that no minute, second or fraction appears publicly."""
        high_precision = posix_time.PosixTimeInMicroseconds(
            timestamp=TIMESTAMP_23_30_UTC * 1000000 + 123456
        )
        records = [time_reports.ReportRecord("obj-a", [high_precision])]

        for precision in (
            definitions.PRECISION_1_DAY,
            definitions.PRECISION_1_HOUR,
        ):
            report = self.generator.GeneratePublicReport(records, precision)
            report_text = str(report)
            self.assertNotIn("23:30", report_text)
            self.assertNotIn("123456", report_text)
            for entry in report["entries"]:
                if precision == definitions.PRECISION_1_DAY:
                    self.assertNotIn(":", entry["date_time"])
                else:
                    self.assertEqual(len(entry["date_time"]), 13)

    def testMultipleInterpretationsAreListedPublicly(self):
        """Tests multiple interpretations without revealing exact times."""
        first = posix_time.PosixTime(timestamp=TIMESTAMP_23_30_UTC)
        second = posix_time.PosixTime(
            timestamp=TIMESTAMP_23_30_UTC - 2 * 3600
        )
        records = [time_reports.ReportRecord("obj-a", [first, second])]

        report = self.generator.GeneratePublicReport(
            records, definitions.PRECISION_1_DAY
        )
        self.assertEqual(
            [entry["date_time"] for entry in report["entries"]],
            ["2024-03-10", "2024-03-11"],
        )
        for entry in report["entries"]:
            self.assertEqual(entry["identifiers"], ["obj-a"])

        legal_report = self.generator.GenerateLegalReport(
            records, definitions.PRECISION_1_DAY
        )
        self.assertEqual(
            legal_report["entries"][0]["original_date_times"],
            [
                "2024-03-10 23:30:00",
                "2024-03-10 21:30:00",
            ],
        )

    def testUncertainDateOnlyPublishesRange(self):
        """Tests that an uncertain date only publishes a confirmed range."""
        start = posix_time.PosixTime(timestamp=1710028800)
        end = posix_time.PosixTime(timestamp=1710115199)
        time_range = time_projections.TimeRange(start, end)
        records = [time_reports.ReportRecord("obj-a", time_range=time_range)]

        report = self.generator.GeneratePublicReport(
            records, definitions.PRECISION_1_DAY
        )
        self.assertEqual(report["entries"], [])
        self.assertEqual(
            report["range_entries"],
            [
                {
                    "start_date_time": "2024-03-10",
                    "end_date_time": "2024-03-11",
                    "precision": "1d",
                    "identifiers": ["obj-a"],
                }
            ],
        )
        self.assertNotIn("23:59:59", str(report))

        legal_report = self.generator.GenerateLegalReport(
            records, definitions.PRECISION_1_DAY
        )
        self.assertEqual(
            legal_report["entries"][0]["original_range"],
            ["2024-03-10 00:00:00", "2024-03-10 23:59:59"],
        )

    def testLegalReportRetainsNaturalPrecision(self):
        """Tests that the legal report retains the original precision."""
        second_precision = time_elements.TimeElements(
            precision=definitions.PRECISION_2_SECONDS,
            time_elements_tuple=(2024, 3, 10, 23, 30, 0),
        )
        millisecond_precision = posix_time.PosixTimeInMilliseconds(
            timestamp=TIMESTAMP_23_30_UTC * 1000 + 123
        )
        records = [
            time_reports.ReportRecord("obj-a", [second_precision]),
            time_reports.ReportRecord("obj-b", [millisecond_precision]),
        ]

        legal_report = self.generator.GenerateLegalReport(
            records, definitions.PRECISION_1_DAY
        )
        entries = legal_report["entries"]
        self.assertEqual(entries[0]["identifier"], "obj-a")
        self.assertEqual(
            entries[0]["original_date_times"], ["2024-03-10 23:30:00"]
        )
        self.assertEqual(
            entries[0]["public_date_times"], ["2024-03-11"]
        )
        self.assertEqual(
            entries[1]["original_date_times"], ["2024-03-10 23:30:00.123"]
        )

    def testUnsupportedPrecisionRaisesGenericError(self):
        """Tests that precision errors do not embed hidden values."""
        high_precision = posix_time.PosixTimeInMicroseconds(
            timestamp=TIMESTAMP_23_30_UTC * 1000000 + 123456
        )
        records = [time_reports.ReportRecord("obj-a", [high_precision])]

        with self.assertRaises(ValueError) as error:
            self.generator.GeneratePublicReport(
                records, definitions.PRECISION_1_MINUTE
            )
        self.assertNotIn("123456", str(error.exception))

    def testSemanticTimeRaisesGenericError(self):
        """Tests that values without a timestamp fail without leaking data."""
        records = [
            time_reports.ReportRecord("obj-a", [semantic_time.NotSet()])
        ]

        with self.assertRaises(ValueError) as error:
            self.generator.GeneratePublicReport(
                records, definitions.PRECISION_1_DAY
            )
        self.assertEqual(
            str(error.exception), "Unable to determine date and time value"
        )


if __name__ == "__main__":
    unittest.main()
