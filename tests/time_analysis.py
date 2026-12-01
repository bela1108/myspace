#!/usr/bin/env python3
"""Tests for the offline forensic time-slice analysis interface."""

import dataclasses
import json
import unittest

from dfdatetime import time_analysis as ta

NANOSECONDS_PER_SECOND = 1_000_000_000
TICK_UNIT_SECOND = NANOSECONDS_PER_SECOND
# 2026-01-01T00:00:00Z as POSIX seconds.
EPOCH_20260101_SECONDS = 1_767_225_600
EPOCH_NS = EPOCH_20260101_SECONDS * NANOSECONDS_PER_SECOND


def build_flagship_analyzer(clock_b_seconds=4200, options=None):
    """Builds the two-snapshot / two-generation power-loss scenario.

    Snapshot 1 (gen-a) preserves a correct pre-outage clock.  Snapshot 2
    (gen-b) preserves a post-reboot clock reading that is self-consistent
    with an archive restore (clock at 01:10 for an event whose true time is
    03:10 in the archive world), but can also be misread as a correct clock
    under the continuous-clock explanation.
    """
    if options is None:
        options = ta.TimeAnalysisOptions(
            pre_outage_generation_id="gen-a",
            post_outage_generation_id="gen-b",
        )
    analyzer = ta.OfflineTimeAnalyzer(options=options)
    analyzer.add_snapshot("snapshot-1", sequence=1, label="first snapshot")
    analyzer.add_snapshot("snapshot-2", sequence=2, label="second snapshot")
    analyzer.register_boot_generation(
        "gen-a", tick_unit_ns=TICK_UNIT_SECOND, label="pre-power-loss boot"
    )
    analyzer.register_boot_generation(
        "gen-b", tick_unit_ns=TICK_UNIT_SECOND, label="post-reboot boot"
    )
    analyzer.add_event(
        "event-a",
        "gen-a",
        1800,
        snapshot_id="snapshot-1",
        label="pre-outage event at tick 1800",
    )
    analyzer.add_event(
        "event-b",
        "gen-b",
        600,
        snapshot_id="snapshot-2",
        label="post-outage event at tick 600",
    )
    analyzer.add_clock_reading(
        "clock-a-1",
        "gen-a",
        1800,
        EPOCH_NS + 1800 * TICK_UNIT_SECOND,
        snapshot_id="snapshot-1",
    )
    analyzer.add_clock_reading(
        "clock-a-2",
        "gen-a",
        3600,
        EPOCH_NS + 3600 * TICK_UNIT_SECOND,
        snapshot_id="snapshot-1",
    )
    analyzer.add_clock_reading(
        "clock-b-1",
        "gen-b",
        600,
        EPOCH_NS + clock_b_seconds * TICK_UNIT_SECOND,
        snapshot_id="snapshot-2",
    )
    return analyzer


class TimeCoordinateTest(unittest.TestCase):
    """Tests for nanosecond time coordinate helpers."""

    def test_iso8601_utc(self):
        self.assertEqual(ta.iso8601_to_nanoseconds("2026-01-01T00:00:00Z"), EPOCH_NS)
        self.assertEqual(ta.iso8601_to_nanoseconds("2026-01-01 00:00:00"), EPOCH_NS)

    def test_iso8601_offset_and_fraction(self):
        self.assertEqual(
            ta.iso8601_to_nanoseconds("2026-01-01T08:00:00+08:00"),
            EPOCH_NS,
        )
        self.assertEqual(
            ta.iso8601_to_nanoseconds("2026-01-01T00:00:00.25Z"),
            EPOCH_NS + 250_000_000,
        )
        self.assertEqual(
            ta.iso8601_to_nanoseconds("2026-01-01T00:00:00.123456789Z"),
            EPOCH_NS + 123_456_789,
        )

    def test_format_roundtrip(self):
        self.assertEqual(
            ta.format_iso8601_nanoseconds(EPOCH_NS + 11400 * NANOSECONDS_PER_SECOND),
            "2026-01-01T03:10:00Z",
        )
        self.assertEqual(
            ta.format_iso8601_nanoseconds(EPOCH_NS + 123_456_789),
            "2026-01-01T00:00:00.123456789Z",
        )
        self.assertIsNone(ta.format_iso8601_nanoseconds(None))
        point = ta.TimePoint.from_iso8601("2026-01-01T03:10:00Z")
        self.assertEqual(point.nanoseconds, EPOCH_NS + 11400 * NANOSECONDS_PER_SECOND)
        self.assertEqual(str(point), "2026-01-01T03:10:00Z")

    def test_from_seconds_fraction_exact(self):
        point = ta.TimePoint.from_seconds(EPOCH_20260101_SECONDS + 0.5)
        self.assertEqual(point.nanoseconds, EPOCH_NS + 500_000_000)

    def test_coerce_rejects_unsupported(self):
        with self.assertRaises(TypeError):
            ta.coerce_time_nanoseconds(object())
        with self.assertRaises(ValueError):
            ta.iso8601_to_nanoseconds("not-a-time")

    def test_slice_operations(self):
        slice_one = ta.TimeSlice(EPOCH_NS, EPOCH_NS + 100)
        slice_two = ta.TimeSlice(EPOCH_NS + 50, EPOCH_NS + 200)
        intersection = slice_one.intersect(slice_two)
        self.assertEqual(
            (intersection.lower_ns, intersection.upper_ns),
            (EPOCH_NS + 50, EPOCH_NS + 100),
        )
        self.assertIsNone(
            ta.TimeSlice(EPOCH_NS, EPOCH_NS + 10).intersect(
                ta.TimeSlice(EPOCH_NS + 20, EPOCH_NS + 30)
            )
        )
        hull = ta.TimeSlice(EPOCH_NS, None).hull(ta.TimeSlice(EPOCH_NS, EPOCH_NS + 10))
        self.assertEqual(hull.lower_ns, EPOCH_NS)
        self.assertIsNone(hull.upper_ns)
        self.assertTrue(slice_one.contains_nanoseconds(EPOCH_NS + 50))
        self.assertFalse(slice_one.contains_nanoseconds(EPOCH_NS + 101))
        with self.assertRaises(ValueError):
            ta.TimeSlice(EPOCH_NS + 10, EPOCH_NS)


class EvidenceRecordTest(unittest.TestCase):
    """Tests for immutable evidence records and validation."""

    def test_boot_generation_elapsed(self):
        generation = ta.BootGeneration.with_ticks_per_second("gen-a", 1)
        self.assertEqual(generation.tick_unit_ns, NANOSECONDS_PER_SECOND)
        self.assertEqual(
            generation.elapsed_nanoseconds(3600), 3600 * NANOSECONDS_PER_SECOND
        )
        shifted = ta.BootGeneration(
            "gen-x", tick_unit_ns=1_000_000, counter_zero_tick=100
        )
        self.assertEqual(shifted.elapsed_nanoseconds(110), 10 * 1_000_000)

    def test_invalid_generation(self):
        with self.assertRaises(ValueError):
            ta.BootGeneration("")
        with self.assertRaises(ValueError):
            ta.BootGeneration("gen", tick_unit_ns=0)
        with self.assertRaises(ValueError):
            ta.BootGeneration.with_ticks_per_second("gen", 3)

    def test_raw_tick_must_be_integer(self):
        with self.assertRaises(TypeError):
            ta.Event("e", "gen", tick=1.5)
        with self.assertRaises(TypeError):
            ta.ClockReading("r", "gen", tick="600", clock_time_ns=1)

    def test_records_are_frozen(self):
        event = ta.Event("e", "gen", tick=7)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            event.tick = 8

    def test_store_rejects_unknown_generation(self):
        store = ta.EvidenceStore()
        with self.assertRaises(ValueError):
            store.add_event(ta.Event("e", "missing", tick=1))
        store.add_generation(ta.BootGeneration("gen"))
        event = store.add_event(ta.Event("e", "gen", tick=42))
        self.assertEqual(store.raw_tick("e"), 42)
        self.assertEqual(event.tick, 42)
        with self.assertRaises(KeyError):
            store.raw_tick("missing")


class FlagshipScenarioTest(unittest.TestCase):
    """The prompt scenario: two snapshots, outage, two explanations."""

    def test_initial_analysis_retains_two_explanations(self):
        analyzer = build_flagship_analyzer()
        result = analyzer.analyze()

        self.assertEqual(result.version, 1)
        self.assertEqual(
            [h.hypothesis_id for h in result.active_hypotheses],
            [
                ta.HYPOTHESIS_ARCHIVE_RESTORED,
                ta.HYPOTHESIS_CLOCK_CONTINUOUS,
            ],
        )
        archive = result.get_hypothesis(ta.HYPOTHESIS_ARCHIVE_RESTORED)
        continuous = result.get_hypothesis(ta.HYPOTHESIS_CLOCK_CONTINUOUS)
        self.assertTrue(archive.feasible)
        self.assertTrue(continuous.feasible)
        self.assertIn("存档恢复", archive.title)
        self.assertIn("连续走时", continuous.title)

        # The trusted pre-outage clock pins event-a in both explanations.
        self.assertEqual(
            archive.get_slice("event-a").to_dict(),
            {
                "lower_ns": EPOCH_NS + 1800 * NANOSECONDS_PER_SECOND,
                "upper_ns": EPOCH_NS + 1800 * NANOSECONDS_PER_SECOND,
                "lower_iso8601": "2026-01-01T00:30:00Z",
                "upper_iso8601": "2026-01-01T00:30:00Z",
            },
        )

        # Archive interpretation: the 01:10 clock claim is a stale lower
        # bound; the outage duration leaves the upper side open.
        archive_b = archive.get_slice("event-b")
        self.assertEqual(archive_b.lower_ns, EPOCH_NS + 4200 * NANOSECONDS_PER_SECOND)
        self.assertIsNone(archive_b.upper_ns)
        self.assertEqual(archive_b.lower.to_iso8601(), "2026-01-01T01:10:00Z")

        # Continuous interpretation: the post-outage clock is correct, so
        # event-b falls exactly at its claimed 01:10.
        continuous_b = continuous.get_slice("event-b")
        self.assertEqual(
            (continuous_b.lower_ns, continuous_b.upper_ns),
            (
                EPOCH_NS + 4200 * NANOSECONDS_PER_SECOND,
                EPOCH_NS + 4200 * NANOSECONDS_PER_SECOND,
            ),
        )

        # The conservative cross-explanation slice keeps the open upper side.
        conservative = result.conservative_slice("event-b")
        self.assertEqual(
            conservative.lower_ns, EPOCH_NS + 4200 * NANOSECONDS_PER_SECOND
        )
        self.assertIsNone(conservative.upper_ns)

    def test_new_anchor_excludes_one_explanation(self):
        analyzer = build_flagship_analyzer()
        analyzer.analyze()

        anchor_time_ns = EPOCH_NS + 11400 * NANOSECONDS_PER_SECOND
        second = analyzer.refine_with_anchor(
            "anchor-external-1",
            "gen-b",
            tick=600,
            reference_time=anchor_time_ns,
            source="external trusted log",
        )

        self.assertEqual(analyzer.versions, [1, 2])
        self.assertEqual(second.version, 2)
        self.assertEqual(
            [h.hypothesis_id for h in second.active_hypotheses],
            [ta.HYPOTHESIS_ARCHIVE_RESTORED],
        )

        survivor = second.get_hypothesis(ta.HYPOTHESIS_ARCHIVE_RESTORED)
        survivor_b = survivor.get_slice("event-b")
        self.assertEqual(
            (survivor_b.lower_ns, survivor_b.upper_ns),
            (
                EPOCH_NS + 11400 * NANOSECONDS_PER_SECOND,
                EPOCH_NS + 11400 * NANOSECONDS_PER_SECOND,
            ),
        )
        self.assertEqual(survivor_b.lower.to_iso8601(), "2026-01-01T03:10:00Z")

        excluded = second.get_hypothesis(ta.HYPOTHESIS_CLOCK_CONTINUOUS)
        self.assertEqual(excluded.status, ta.HYPOTHESIS_STATUS_EXCLUDED)
        self.assertFalse(excluded.feasible)
        self.assertTrue(excluded.conflict)
        conflict_text = " | ".join(excluded.conflict)
        self.assertIn("anchor-external-1", conflict_text)
        self.assertIn("clock-b-1", conflict_text)
        self.assertIn("post-outage clock remains correct", conflict_text)

    def test_raw_ticks_and_pre_exclusion_conclusion_remain_queryable(self):
        analyzer = build_flagship_analyzer()
        first = analyzer.analyze()
        analyzer.refine_with_anchor(
            "anchor-external-1",
            "gen-b",
            tick=600,
            reference_time=EPOCH_NS + 11400 * NANOSECONDS_PER_SECOND,
        )

        # Original counters are preserved verbatim after refinement.
        self.assertEqual(analyzer.get_raw_tick("event-a"), 1800)
        self.assertEqual(analyzer.get_raw_tick("event-b"), 600)
        self.assertEqual(analyzer.store.raw_ticks(), {"event-a": 1800, "event-b": 600})
        self.assertEqual(analyzer.store.get_event("event-b").tick, 600)
        self.assertEqual(analyzer.store.get_calibration("anchor-external-1").tick, 600)

        # The pre-exclusion version is retained and unchanged.
        old_result = analyzer.get_result(1)
        self.assertIs(old_result, first)
        self.assertEqual(
            [h.hypothesis_id for h in old_result.active_hypotheses],
            [
                ta.HYPOTHESIS_ARCHIVE_RESTORED,
                ta.HYPOTHESIS_CLOCK_CONTINUOUS,
            ],
        )
        old_archive_b = old_result.get_slice("event-b", ta.HYPOTHESIS_ARCHIVE_RESTORED)
        self.assertEqual(
            old_archive_b.lower_ns, EPOCH_NS + 4200 * NANOSECONDS_PER_SECOND
        )
        self.assertIsNone(old_archive_b.upper_ns)
        old_continuous_b = old_result.get_slice(
            "event-b", ta.HYPOTHESIS_CLOCK_CONTINUOUS
        )
        self.assertEqual(
            (old_continuous_b.lower_ns, old_continuous_b.upper_ns),
            (
                EPOCH_NS + 4200 * NANOSECONDS_PER_SECOND,
                EPOCH_NS + 4200 * NANOSECONDS_PER_SECOND,
            ),
        )

        # Version history and revision bookkeeping.
        self.assertEqual([result.version for result in analyzer.history], [1, 2])
        latest = analyzer.latest
        self.assertEqual(latest.version, 2)
        self.assertGreater(latest.evidence_revision, first.evidence_revision)
        with self.assertRaises(KeyError):
            analyzer.get_result(99)
        with self.assertRaises(KeyError):
            analyzer.get_analysis(0)


class HypothesisPruningTest(unittest.TestCase):
    """Tests for anchor strength and alternative evidence."""

    def test_weak_anchor_is_insufficient_to_exclude(self):
        analyzer = build_flagship_analyzer()
        analyzer.analyze()
        result = analyzer.refine_with_anchor(
            "weak-anchor",
            "gen-b",
            tick=600,
            reference_time=EPOCH_NS + 11400 * NANOSECONDS_PER_SECOND,
            uncertainty_ns=10_000 * NANOSECONDS_PER_SECOND,
        )
        self.assertEqual(len(result.active_hypotheses), 2)

        continuous = result.get_hypothesis(ta.HYPOTHESIS_CLOCK_CONTINUOUS)
        self.assertEqual(
            continuous.get_slice("event-b").lower_ns,
            EPOCH_NS + 4200 * NANOSECONDS_PER_SECOND,
        )
        archive = result.get_hypothesis(ta.HYPOTHESIS_ARCHIVE_RESTORED)
        archive_b = archive.get_slice("event-b")
        self.assertEqual(archive_b.lower_ns, EPOCH_NS + 4200 * NANOSECONDS_PER_SECOND)
        # Anchor upper bound propagates through the origin and event offset.
        self.assertEqual(archive_b.upper_ns, EPOCH_NS + 21_400 * NANOSECONDS_PER_SECOND)

    def test_uncertain_decisive_anchor_widens_surviving_slice(self):
        analyzer = build_flagship_analyzer()
        result = analyzer.refine_with_anchor(
            "uncertain-anchor",
            "gen-b",
            tick=600,
            reference_time=EPOCH_NS + 11400 * NANOSECONDS_PER_SECOND,
            uncertainty_ns=60 * NANOSECONDS_PER_SECOND,
        )
        self.assertEqual(
            [h.hypothesis_id for h in result.active_hypotheses],
            [ta.HYPOTHESIS_ARCHIVE_RESTORED],
        )
        slice_value = result.get_slice("event-b")
        self.assertEqual(
            slice_value.lower_ns, EPOCH_NS + 11_340 * NANOSECONDS_PER_SECOND
        )
        self.assertEqual(
            slice_value.upper_ns, EPOCH_NS + 11_460 * NANOSECONDS_PER_SECOND
        )
        self.assertEqual(slice_value.lower.to_iso8601(), "2026-01-01T03:09:00Z")
        self.assertEqual(slice_value.upper.to_iso8601(), "2026-01-01T03:11:00Z")

    def test_continuous_world_reading_excludes_archive_without_anchor(self):
        # Snapshot-2 clock already shows the true 03:10 time; the archive
        # continuity link is contradicted by the two clock domains.
        analyzer = build_flagship_analyzer(clock_b_seconds=11400)
        result = analyzer.analyze()
        self.assertEqual(
            [h.hypothesis_id for h in result.active_hypotheses],
            [ta.HYPOTHESIS_CLOCK_CONTINUOUS],
        )
        archive = result.get_hypothesis(ta.HYPOTHESIS_ARCHIVE_RESTORED)
        self.assertEqual(archive.status, ta.HYPOTHESIS_STATUS_EXCLUDED)
        self.assertTrue(
            any("archive-restore link" in label for label in archive.conflict)
        )
        continuous = result.get_hypothesis(ta.HYPOTHESIS_CLOCK_CONTINUOUS)
        self.assertEqual(
            continuous.get_slice("event-b").lower_ns,
            EPOCH_NS + 11400 * NANOSECONDS_PER_SECOND,
        )


class FunctionalInterfaceTest(unittest.TestCase):
    """Tests for the one-shot analyze_timeline entry point."""

    def _records(self, clock_b_seconds=4200):
        generations = [
            ta.BootGeneration("gen-a", tick_unit_ns=TICK_UNIT_SECOND),
            ta.BootGeneration("gen-b", tick_unit_ns=TICK_UNIT_SECOND),
        ]
        events = [
            ta.Event("event-a", "gen-a", 1800),
            ta.Event("event-b", "gen-b", 600),
        ]
        readings = [
            ta.ClockReading(
                "clock-a-1", "gen-a", 1800, EPOCH_NS + 1800 * TICK_UNIT_SECOND
            ),
            ta.ClockReading(
                "clock-a-2", "gen-a", 3600, EPOCH_NS + 3600 * TICK_UNIT_SECOND
            ),
            ta.ClockReading(
                "clock-b-1", "gen-b", 600, EPOCH_NS + clock_b_seconds * TICK_UNIT_SECOND
            ),
        ]
        options = ta.TimeAnalysisOptions(
            pre_outage_generation_id="gen-a",
            post_outage_generation_id="gen-b",
        )
        return generations, events, readings, options

    def test_explicit_pair_and_optional_calibrations(self):
        generations, events, readings, options = self._records()
        result = ta.analyze_timeline(
            boot_generations=generations,
            events=events,
            snapshots=[ta.Snapshot("snapshot-1", sequence=1)],
            clock_readings=readings,
            options=options,
        )
        self.assertFalse(result.inferred_generation_pair)
        self.assertEqual(result.version, 1)
        self.assertEqual(len(result.active_hypotheses), 2)

        # The optional calibration list accepts an authoritative anchor up
        # front, pruning the continuous explanation immediately.
        calibrations = [
            ta.ClockCalibration.anchor(
                "anchor-1",
                "gen-b",
                600,
                EPOCH_NS + 11400 * NANOSECONDS_PER_SECOND,
                source="case-file",
            )
        ]
        pruned = ta.analyze_timeline(
            boot_generations=generations,
            events=events,
            clock_readings=readings,
            calibrations=calibrations,
            options=options,
        )
        self.assertEqual(
            [h.hypothesis_id for h in pruned.active_hypotheses],
            [ta.HYPOTHESIS_ARCHIVE_RESTORED],
        )

    def test_pair_inferred_from_registration_order(self):
        generations, events, readings, _ = self._records()
        result = ta.analyze_timeline(
            boot_generations=generations,
            events=events,
            clock_readings=readings,
        )
        self.assertTrue(result.inferred_generation_pair)
        self.assertEqual(len(result.active_hypotheses), 2)

    def test_alias_entry_points(self):
        self.assertIs(ta.analyze_time_slices, ta.analyze_timeline)
        self.assertIs(ta.reconstruct_time_slices, ta.analyze_timeline)
        self.assertIs(ta.TimeAnalyzer, ta.OfflineTimeAnalyzer)
        self.assertIs(ta.TimeAnalysisSession, ta.OfflineTimeAnalyzer)
        self.assertIs(ta.ForensicTimeAnalyzer, ta.OfflineTimeAnalyzer)
        self.assertIs(ta.EvidenceVault, ta.EvidenceStore)
        self.assertIs(ta.ClockAnchor, ta.ClockCalibration)
        self.assertIs(ta.CalibrationRecord, ta.ClockCalibration)


class SerializationAndValidationTest(unittest.TestCase):
    """Tests for JSON export and error handling."""

    def test_result_and_store_serialize_to_json(self):
        analyzer = build_flagship_analyzer()
        result = analyzer.analyze()
        payload = result.to_dict()
        encoded = json.dumps(payload, ensure_ascii=False)
        reloaded = json.loads(encoded)
        self.assertEqual(reloaded["version"], 1)
        self.assertEqual(reloaded["event_ids"], ["event-a", "event-b"])
        self.assertEqual(len(reloaded["hypotheses"]), 2)
        self.assertIn("archive_restored", encoded)
        self.assertIn("clock_continuous", encoded)
        self.assertIn("解释一", encoded)
        json.dumps(analyzer.store.to_dict(), ensure_ascii=False)
        self.assertEqual(analyzer.store.revision, 9)
        self.assertEqual(result.evidence_revision, 9)

    def test_to_json_string(self):
        result = build_flagship_analyzer().analyze()
        document = json.loads(result.to_json())
        self.assertEqual(
            document["active_hypothesis_ids"],
            [
                ta.HYPOTHESIS_ARCHIVE_RESTORED,
                ta.HYPOTHESIS_CLOCK_CONTINUOUS,
            ],
        )

    def test_ambiguous_generation_pair_requires_explicit_options(self):
        store = ta.EvidenceStore()
        store.add_generation(ta.BootGeneration("only-gen"))
        store.add_event(ta.Event("e", "only-gen", 1))
        with self.assertRaises(ValueError):
            ta.run_analysis(store)

    def test_explicit_unknown_generation_rejected(self):
        analyzer = build_flagship_analyzer()
        options = ta.TimeAnalysisOptions(
            pre_outage_generation_id="gen-a",
            post_outage_generation_id="missing",
        )
        with self.assertRaises(ValueError):
            analyzer.analyze(options)

    def test_event_in_third_generation_rejected(self):
        analyzer = build_flagship_analyzer()
        analyzer.register_boot_generation("gen-c", tick_unit_ns=TICK_UNIT_SECOND)
        analyzer.add_event("event-c", "gen-c", 10)
        with self.assertRaises(ValueError):
            analyzer.analyze()

    def test_get_slice_requires_hypothesis_when_ambiguous(self):
        result = build_flagship_analyzer().analyze()
        with self.assertRaises(ValueError):
            result.get_slice("event-b")
        single = build_flagship_analyzer(clock_b_seconds=11400).analyze()
        self.assertEqual(
            single.get_slice("event-b").lower_ns,
            EPOCH_NS + 11400 * NANOSECONDS_PER_SECOND,
        )


if __name__ == "__main__":
    unittest.main()
