#!/usr/bin/env python3
"""Tests for the evidence interval layer."""

import json
import os
import tempfile
import unittest

from dfdatetime import definitions
from dfdatetime import evidence
from dfdatetime import fat_date_time
from dfdatetime import filetime
from dfdatetime import posix_time
from dfdatetime import serializer
from dfdatetime import time_interval

FAT_RAW_VALUE = 1271093359
FAT_ANCHOR_NS = 1710495006000000000
FAT_GRID_NS = 2_000_000_000

POSIX_NS_STRING = "2024-03-15 09:30:07.250000000"
POSIX_ANCHOR_NS = 1710495007250000000

FILETIME_STRING = "2024-03-15 09:30:07.500000"


def BuildFatEvidence():
    """Builds the 2 second FAT evidence record used by the scenario."""
    fat = fat_date_time.FATDateTime(fat_date_time=FAT_RAW_VALUE)
    return evidence.TimeEvidence.FromDateTimeValues(
        fat, source="FAT", rounding_direction=evidence.ROUND_DOWN
    )


def BuildNanosecondEvidence():
    """Builds the nanosecond POSIX evidence record used by the scenario."""
    posix = posix_time.PosixTimeInNanoseconds()
    posix.CopyFromDateTimeString(POSIX_NS_STRING)
    return evidence.TimeEvidence.FromDateTimeValues(
        posix,
        source="POSIX_NANOSECOND",
        rounding_direction=evidence.ROUND_DOWN,
    )


class TimeIntervalTest(unittest.TestCase):
    """Tests for the TimeInterval class."""

    def testInitialize(self):
        """Tests the __init__ function."""
        interval = evidence.TimeInterval(
            10, 20, precision=definitions.PRECISION_1_NANOSECOND
        )
        self.assertEqual(interval.start_ns, 10)
        self.assertEqual(interval.end_ns, 20)
        self.assertEqual(interval.start, 10)
        self.assertEqual(interval.end, 20)
        self.assertEqual(interval.lower_bound_ns, 10)
        self.assertEqual(interval.upper_bound_ns, 20)
        self.assertTrue(interval.has_known_bounds)
        self.assertEqual(interval.duration_ns, 10)

        with self.assertRaises(ValueError):
            evidence.TimeInterval(20, 10)

    def testUnknownInterval(self):
        """Tests an interval with unknown bounds."""
        interval = evidence.TimeInterval.Unknown(
            precision=definitions.PRECISION_2_SECONDS
        )
        self.assertIsNone(interval.start_ns)
        self.assertIsNone(interval.end_ns)
        self.assertFalse(interval.has_known_bounds)
        self.assertIsNone(interval.duration_ns)
        self.assertIsNone(interval.contains_nanoseconds(123))

    def testFromAnchorTwoSecondsRoundDown(self):
        """Tests the 2 second FAT bin with truncation rounding."""
        interval = evidence.TimeInterval.FromAnchor(
            FAT_ANCHOR_NS,
            definitions.PRECISION_2_SECONDS,
            evidence.ROUND_DOWN,
        )
        self.assertEqual(interval.start_ns, FAT_ANCHOR_NS)
        self.assertEqual(interval.end_ns, FAT_ANCHOR_NS + FAT_GRID_NS)
        self.assertEqual(interval.duration_ns, FAT_GRID_NS)
        self.assertTrue(interval.contains_nanoseconds(POSIX_ANCHOR_NS))
        self.assertFalse(interval.contains_nanoseconds(FAT_ANCHOR_NS + FAT_GRID_NS))

    def testFromAnchorNanosecondRoundDown(self):
        """Tests a 1 nanosecond bin."""
        interval = evidence.TimeInterval.FromAnchor(
            POSIX_ANCHOR_NS,
            definitions.PRECISION_1_NANOSECOND,
            evidence.ROUND_DOWN,
        )
        self.assertEqual(
            (interval.start_ns, interval.end_ns),
            (POSIX_ANCHOR_NS, POSIX_ANCHOR_NS + 1),
        )

    def testFromAnchorRoundingDirections(self):
        """Tests interval bounds for every rounding direction."""
        anchor = 1_000_000_000
        grid = 2_000_000_000

        down = evidence.TimeInterval.FromAnchor(
            anchor, definitions.PRECISION_2_SECONDS, evidence.ROUND_DOWN
        )
        self.assertEqual((down.start_ns, down.end_ns), (anchor, anchor + grid))

        up = evidence.TimeInterval.FromAnchor(
            anchor, definitions.PRECISION_2_SECONDS, evidence.ROUND_UP
        )
        self.assertEqual((up.start_ns, up.end_ns), (anchor - grid, anchor))

        nearest = evidence.TimeInterval.FromAnchor(
            anchor, definitions.PRECISION_2_SECONDS, evidence.ROUND_NEAREST
        )
        self.assertEqual(
            (nearest.start_ns, nearest.end_ns),
            (anchor - 1_000_000_000, anchor + 1_000_000_000),
        )

        unknown = evidence.TimeInterval.FromAnchor(
            anchor, definitions.PRECISION_2_SECONDS, evidence.ROUND_UNKNOWN
        )
        self.assertEqual(
            (unknown.start_ns, unknown.end_ns), (anchor - grid, anchor + grid)
        )

        with self.assertRaises(ValueError):
            evidence.TimeInterval.FromAnchor(
                anchor, definitions.PRECISION_2_SECONDS, "not-a-direction"
            )

        missing_precision = evidence.TimeInterval.FromAnchor(
            anchor, "1decade", evidence.ROUND_DOWN
        )
        self.assertFalse(missing_precision.has_known_bounds)

    def testOverlapRelations(self):
        """Tests overlap, adjacency and ordering relations."""
        first = evidence.TimeInterval(0, 10)
        overlapping = evidence.TimeInterval(5, 15)
        adjacent = evidence.TimeInterval(10, 20)
        before = evidence.TimeInterval(0, 6)
        later = evidence.TimeInterval(20, 30)

        comparison = first.compare(overlapping)
        self.assertEqual(comparison.relation, evidence.RELATION_OVERLAP)
        self.assertTrue(comparison.overlap)
        self.assertTrue(comparison.is_overlap)
        self.assertEqual(comparison.intersection, evidence.TimeInterval(5, 10))
        self.assertTrue(first.overlaps(overlapping))
        self.assertEqual(first.intersection(overlapping), evidence.TimeInterval(5, 10))

        adjacent_comparison = first.compare(adjacent)
        self.assertEqual(adjacent_comparison.relation, evidence.RELATION_BEFORE)
        self.assertFalse(adjacent_comparison.overlap)
        self.assertFalse(first.overlaps(adjacent))

        self.assertEqual(first.compare(later).relation, evidence.RELATION_BEFORE)
        self.assertEqual(later.compare(first).relation, evidence.RELATION_AFTER)
        self.assertEqual(
            before.compare(overlapping).relation, evidence.RELATION_OVERLAP
        )

    def testCompareUnknownBounds(self):
        """Tests comparison when bounds are unknown."""
        known = evidence.TimeInterval(0, 10)
        unknown = evidence.TimeInterval.Unknown()

        result = known.compare(unknown)
        self.assertEqual(result.relation, evidence.RELATION_UNKNOWN)
        self.assertIsNone(result.overlap)
        self.assertFalse(result.conclusive)

        self.assertEqual(unknown.compare(known).relation, evidence.RELATION_UNKNOWN)

    def testSerializableDictRoundTrip(self):
        """Tests interval dictionary serialization."""
        interval = evidence.TimeInterval.FromAnchor(
            FAT_ANCHOR_NS,
            definitions.PRECISION_2_SECONDS,
            evidence.ROUND_DOWN,
        )
        serializable_dict = interval.ToSerializableDict()
        restored = evidence.TimeInterval.FromSerializableDict(serializable_dict)
        self.assertEqual(restored, interval)

        alternate = evidence.TimeInterval.FromSerializableDict(
            {
                "lower_bound_ns": 1,
                "upper_bound_ns": 2,
                "precision": definitions.PRECISION_1_SECOND,
            }
        )
        self.assertEqual((alternate.start_ns, alternate.end_ns), (1, 2))

        with self.assertRaises(TypeError):
            evidence.TimeInterval.FromSerializableDict("not-a-dict")

    def testISO8601Bounds(self):
        """Tests ISO 8601 formatting of interval bounds."""
        interval = evidence.TimeInterval(FAT_ANCHOR_NS, FAT_ANCHOR_NS + FAT_GRID_NS)
        start_iso, end_iso = interval.ToISO8601Bounds()
        self.assertEqual(start_iso, "2024-03-15T09:30:06.000000000+00:00")
        self.assertEqual(end_iso, "2024-03-15T09:30:08.000000000+00:00")
        self.assertIsNone(evidence.format_nanoseconds_as_iso8601(None))

    def testComparisonToSerializableDict(self):
        """Tests the comparison result dictionary."""
        result = evidence.compare_intervals(
            evidence.TimeInterval(0, 10), evidence.TimeInterval(5, 15)
        )
        serializable_dict = result.ToSerializableDict()
        self.assertEqual(serializable_dict["relation"], evidence.RELATION_OVERLAP)
        self.assertTrue(serializable_dict["overlap"])
        self.assertIsNotNone(serializable_dict["intersection"])
        self.assertTrue(bool(result))


class EvidenceRoundTripScenarioTest(unittest.TestCase):
    """Tests the exact FAT 2s + nanosecond export/read-back scenario."""

    def testScenarioPairOverlapsAfterDictRoundTrip(self):
        """The mandated scenario survives serialization and reports overlap."""
        fat_evidence = BuildFatEvidence()
        ns_evidence = BuildNanosecondEvidence()

        fat_dict = fat_evidence.ToSerializableDict()
        ns_json = ns_evidence.ToJSON()

        fat_loaded = evidence.TimeEvidence.FromSerializableDict(fat_dict)
        ns_loaded = evidence.TimeEvidence.FromJSONString(ns_json)

        self.assertEqual(fat_loaded.precision, definitions.PRECISION_2_SECONDS)
        self.assertEqual(fat_loaded.rounding_direction, evidence.ROUND_DOWN)
        self.assertEqual(fat_loaded.status, evidence.STATUS_VERIFIED)
        self.assertEqual(fat_loaded.source, "FAT")
        self.assertEqual(fat_loaded.interval, fat_evidence.interval)
        self.assertEqual(ns_loaded.precision, definitions.PRECISION_1_NANOSECOND)
        self.assertEqual(ns_loaded.interval, ns_evidence.interval)

        comparison = fat_loaded.compare(ns_loaded)
        self.assertEqual(comparison.relation, evidence.RELATION_OVERLAP)
        self.assertTrue(comparison.overlap)
        self.assertEqual(comparison.intersection.start_ns, POSIX_ANCHOR_NS)

        report = evidence.build_overlap_report(fat_loaded, ns_loaded)
        report_text = report.ToText()
        self.assertIn("OVERLAP", report_text)
        self.assertIn("重叠", report_text)
        self.assertIn("格式补齐", report_text)
        self.assertIn("2024-03-15T09:30:06.000000000+00:00", report_text)
        self.assertIn("2024-03-15T09:30:07.250000000+00:00", report_text)
        self.assertEqual(str(report), report_text)

    def testExportToJSONFileAndReadBack(self):
        """Exports an envelope list to a JSON file and reads it back."""
        records = [BuildFatEvidence(), BuildNanosecondEvidence()]
        envelopes = [record.ToSerializableDict() for record in records]

        temporary_file = tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False
        )
        temporary_path = temporary_file.name
        try:
            json.dump(envelopes, temporary_file, ensure_ascii=False)
            temporary_file.close()
            with open(temporary_path, "r", encoding="utf-8") as file_object:
                loaded = json.load(file_object)
        finally:
            os.unlink(temporary_path)

        self.assertEqual(len(loaded), 2)
        fat_loaded = evidence.EvidenceSerializer.ConvertDictToEvidence(loaded[0])
        ns_loaded = evidence.EvidenceSerializer.ConvertJSONToEvidence(
            json.dumps(loaded[1])
        )
        self.assertEqual(fat_loaded.precision, "2s")
        self.assertEqual(ns_loaded.precision, "1ns")
        self.assertEqual(
            evidence.compare_intervals(fat_loaded, ns_loaded).relation,
            evidence.RELATION_OVERLAP,
        )

    def testEnvelopeKeepsOriginalSerializerRecord(self):
        """The envelope embeds the unchanged legacy serializer dictionary."""
        fat_evidence = BuildFatEvidence()
        inner_dict = fat_evidence.ToSerializableDict()["date_time"]
        self.assertEqual(
            inner_dict,
            {
                "__class_name__": "FATDateTime",
                "__type__": "DateTimeValues",
                "fat_date_time": FAT_RAW_VALUE,
            },
        )

    def testChineseNoteSurvivesJSONRoundTrip(self):
        """Metadata and free-form notes survive JSON serialization."""
        fat_evidence = BuildFatEvidence()
        fat_evidence.note = "来源页标记缺失，需人工复核"
        restored = evidence.load_evidence_json(
            evidence.dump_evidence_json(fat_evidence)
        )
        self.assertEqual(restored.note, "来源页标记缺失，需人工复核")
        self.assertEqual(restored.interval, fat_evidence.interval)

    def testHostFiletimeRecordOverlaps(self):
        """A host FILETIME (100 ns) record participates in the overlap."""
        host = filetime.Filetime()
        host.CopyFromDateTimeString(FILETIME_STRING)
        host_evidence = evidence.TimeEvidence.FromDateTimeValues(
            host, source="HOST_FILETIME"
        )
        self.assertEqual(host_evidence.precision, "100ns")
        self.assertEqual(host_evidence.interval.start_ns, 1710495007500000000)
        comparison = evidence.compare_intervals(host_evidence, BuildFatEvidence())
        self.assertEqual(comparison.relation, evidence.RELATION_OVERLAP)


class LegacyRecordTest(unittest.TestCase):
    """Tests reading old serialized records as pending evidence."""

    def testLegacyDictionaryBecomesPendingEvidence(self):
        """A plain DateTimeValues dict is read as pending verification."""
        legacy_dict = serializer.Serializer.ConvertDateTimeValuesToJSON(
            fat_date_time.FATDateTime(fat_date_time=FAT_RAW_VALUE)
        )
        legacy = evidence.EvidenceSerializer.ConvertDictToEvidence(legacy_dict)

        self.assertIsInstance(legacy, evidence.TimeEvidence)
        self.assertIsInstance(legacy.date_time, fat_date_time.FATDateTime)
        self.assertEqual(legacy.date_time.fat_date_time, FAT_RAW_VALUE)
        self.assertTrue(legacy.is_pending_verification)
        self.assertEqual(legacy.status, evidence.STATUS_PENDING_VERIFICATION)
        self.assertEqual(legacy.rounding_direction, evidence.ROUND_UNKNOWN)
        # Unknown rounding widens the 2s bin to [anchor-2s, anchor+2s).
        self.assertEqual(
            (legacy.interval.start_ns, legacy.interval.end_ns),
            (FAT_ANCHOR_NS - FAT_GRID_NS, FAT_ANCHOR_NS + FAT_GRID_NS),
        )

    def testLegacyJSONStringBecomesPendingEvidence(self):
        """A legacy JSON string is tolerated by the evidence serializer."""
        legacy_dict = serializer.Serializer.ConvertDateTimeValuesToJSON(
            posix_time.PosixTimeInNanoseconds(timestamp=POSIX_ANCHOR_NS)
        )
        legacy = evidence.EvidenceSerializer.ConvertJSONToEvidence(
            json.dumps(legacy_dict)
        )
        self.assertTrue(legacy.is_pending_verification)
        self.assertIsInstance(legacy.date_time, posix_time.PosixTimeInNanoseconds)

    def testPendingComparisonGate(self):
        """Pending records yield UNKNOWN through the verification gate."""
        legacy_dict = serializer.Serializer.ConvertDateTimeValuesToJSON(
            fat_date_time.FATDateTime(fat_date_time=FAT_RAW_VALUE)
        )
        legacy = evidence.TimeEvidence.FromSerializableDict(legacy_dict)
        ns_evidence = BuildNanosecondEvidence()

        gated = legacy.compare(ns_evidence)
        self.assertEqual(gated.relation, evidence.RELATION_UNKNOWN)
        self.assertIsNone(gated.overlap)
        self.assertTrue(gated.pending)
        self.assertFalse(gated.conclusive)

        geometric = evidence.compare_intervals(legacy, ns_evidence)
        self.assertEqual(geometric.relation, evidence.RELATION_OVERLAP)

        provisional = legacy.compare(ns_evidence, require_verification=False)
        self.assertEqual(provisional.relation, evidence.RELATION_OVERLAP)
        self.assertFalse(provisional.conclusive)

    def testLegacyRecordReportFlagsPending(self):
        """The report explicitly flags pending verification."""
        legacy_dict = serializer.Serializer.ConvertDateTimeValuesToJSON(
            fat_date_time.FATDateTime(fat_date_time=FAT_RAW_VALUE)
        )
        legacy = evidence.TimeEvidence.FromSerializableDict(legacy_dict)
        report = evidence.build_overlap_report(legacy, BuildNanosecondEvidence())
        report_text = report.ToText()
        self.assertIn("待核证据", report_text)
        self.assertIn("UNKNOWN", report_text)


class EvidenceAPITest(unittest.TestCase):
    """Tests API validation and the interval-centric facade."""

    def testInvalidArguments(self):
        """Tests TypeError and ValueError for invalid inputs."""
        with self.assertRaises(TypeError):
            evidence.TimeEvidence("not-a-date-time")

        fat = fat_date_time.FATDateTime(fat_date_time=FAT_RAW_VALUE)
        with self.assertRaises(ValueError):
            evidence.TimeEvidence(fat, rounding_direction="unsupported-direction")
        with self.assertRaises(ValueError):
            evidence.TimeEvidence(fat, status="not-a-status")
        with self.assertRaises(TypeError):
            evidence.TimeEvidence(fat, interval="not-an-interval")

        with self.assertRaises(TypeError):
            evidence.compare_intervals(1, 2)

        with self.assertRaises(TypeError):
            evidence.EvidenceSerializer.ConvertEvidenceToDict("nope")
        with self.assertRaises(TypeError):
            evidence.EvidenceSerializer.ConvertEvidenceToJSON("nope")

    def testEnvelopeWithoutDateTimeRecordRaises(self):
        """An evidence envelope missing its inner record is rejected."""
        with self.assertRaises(ValueError):
            evidence.TimeEvidence.FromSerializableDict(
                {"__type__": evidence.EVIDENCE_TYPE}
            )
        with self.assertRaises(TypeError):
            evidence.TimeEvidence.FromSerializableDict("not-a-dict")

    def testFacadeReexportsSameClasses(self):
        """The time_interval facade exposes the same implementation."""
        self.assertIs(time_interval.TimeInterval, evidence.TimeInterval)
        self.assertIs(time_interval.IntervalComparison, evidence.IntervalComparison)
        self.assertIs(time_interval.compare_intervals, evidence.compare_intervals)
        self.assertIs(time_interval.TimeEvidence, evidence.TimeEvidence)

    def testConvenienceAliases(self):
        """Convenience aliases point at the primary classes/functions."""
        self.assertIs(evidence.Evidence, evidence.TimeEvidence)
        self.assertIs(evidence.EvidenceRecord, evidence.TimeEvidence)
        self.assertIs(evidence.DateTimeInterval, evidence.TimeInterval)
        self.assertIs(evidence.OverlapResult, evidence.IntervalComparison)
        self.assertIs(evidence.CompareTimeIntervals, evidence.compare_intervals)
        self.assertIs(evidence.BuildOverlapReport, evidence.build_overlap_report)

    def testEvidenceWrapsDateTimeValuesAndInterval(self):
        """TimeEvidence derives and exposes its interval."""
        fat_evidence = BuildFatEvidence()
        self.assertIsInstance(fat_evidence.interval, evidence.TimeInterval)
        self.assertEqual(fat_evidence.source, "FAT")
        self.assertIn("FATDateTime", repr(fat_evidence))

        direct_interval = evidence.TimeInterval(1, 2)
        wrapped = evidence.TimeEvidence(
            fat_date_time.FATDateTime(fat_date_time=FAT_RAW_VALUE),
            interval=direct_interval,
        )
        self.assertIs(wrapped.interval, direct_interval)


if __name__ == "__main__":
    unittest.main()
