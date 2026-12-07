#!/usr/bin/env python3
"""Tests for the offline cyclic-counter wrap alignment layer."""

import contextlib
import io
import json
import pathlib
import tempfile
import unittest

from dfdatetime import counter_alignment as alignment

FIXTURES_DIR = (
    pathlib.Path(__file__).resolve().parent / "fixtures" / "counter_alignment"
)

UNIQUE_FIXTURE = FIXTURES_DIR / "unique_wrap_explanation.json"
MULTIPLE_FIXTURE = FIXTURES_DIR / "multiple_explanations.json"
CONTRADICTION_FIXTURE = FIXTURES_DIR / "contradictory_evidence.json"


def load_fixture(path):
    """Load a fixture wrapper and return ``(document, case, report)``."""
    document = json.loads(path.read_text(encoding="utf-8"))
    case = alignment.case_from_dict(document)
    report = alignment.align_case(case)
    return document, case, report


class CounterUnwrapTest(unittest.TestCase):
    """Tests for wrap-aware trace unwrapping and evidence recording."""

    def testUnwrapAcrossSingleSixteenBitWrap(self):
        source = alignment.CounterSource(
            source_id="mirror-a",
            bits=16,
            tick_seconds=1.0,
            samples=(
                alignment.CounterSample(seq=0, counter=65500),
                alignment.CounterSample(seq=1, counter=65520),
                alignment.CounterSample(seq=2, counter=65535),
                alignment.CounterSample(seq=3, counter=0),
                alignment.CounterSample(seq=4, counter=40),
                alignment.CounterSample(seq=5, counter=164),
            ),
        )

        trace = alignment.build_trace(source)

        self.assertEqual(trace.modulus, 1 << 16)
        self.assertEqual(
            trace.unwrapped_ticks,
            (65500, 65520, 65535, 65536, 65576, 65700),
        )
        self.assertEqual(trace.span_ticks, 200)
        self.assertEqual(trace.endpoint_correction, 1)
        self.assertEqual(len(trace.wrap_events), 1)

        wrap_event = trace.wrap_events[0]
        self.assertEqual(wrap_event.wrap_index, 1)
        self.assertEqual((wrap_event.from_seq, wrap_event.to_seq), (2, 3))
        self.assertEqual((wrap_event.raw_before, wrap_event.raw_after), (65535, 0))
        self.assertEqual(wrap_event.forward_delta_ticks, 1)
        self.assertEqual(wrap_event.modulus, 65536)

    def testUnwrapWithoutWrap(self):
        source = alignment.CounterSource(
            source_id="plain",
            bits=8,
            tick_seconds=0.5,
            samples=(
                alignment.CounterSample(seq=0, counter=10),
                alignment.CounterSample(seq=1, counter=12),
                alignment.CounterSample(seq=2, counter=20),
            ),
        )
        trace = alignment.build_trace(source)
        self.assertEqual(trace.unwrapped_ticks, (10, 12, 20))
        self.assertEqual(trace.span_ticks, 10)
        self.assertEqual(trace.endpoint_correction, 0)
        self.assertEqual(trace.wrap_events, ())


class CanonicalFixtureExpectationsTest(unittest.TestCase):
    """The three bundled small inputs must match their declared outcomes."""

    def testExpectBlocksMatchReports(self):
        for fixture_path in sorted(FIXTURES_DIR.glob("*.json")):
            with self.subTest(fixture=fixture_path.name):
                document = json.loads(fixture_path.read_text(encoding="utf-8"))
                case = alignment.case_from_dict(document)
                report = alignment.align_case(case)
                expected = document.get("expect")
                self.assertIsNotNone(expected)
                self.assertEqual(report.status, expected["status"])
                self.assertEqual(len(report.candidates), expected["candidate_count"])
                self.assertEqual(len(report.timeline), expected["timeline_event_count"])
                self.assertEqual(
                    report.timeline_candidate_id, expected["timeline_candidate_id"]
                )

    def testReportsAreJsonSerializableWithTraceability(self):
        for fixture_path in sorted(FIXTURES_DIR.glob("*.json")):
            with self.subTest(fixture=fixture_path.name):
                _, _, report = load_fixture(fixture_path)
                payload = report.to_dict()
                encoded = json.dumps(payload, ensure_ascii=False)
                self.assertIn("feasible_interval", encoded)
                self.assertIn("source_alignments", encoded)
                self.assertIn("contradiction_reasons", encoded)
                for candidate in report.candidates:
                    self.assertTrue(candidate.evidence)
                    self.assertTrue(
                        all(
                            isinstance(line, str) and line
                            for line in candidate.evidence
                        )
                    )


class UniqueWrapExplanationTest(unittest.TestCase):
    """Input one: exactly one evidence-backed wrap explanation."""

    def setUp(self):
        self.document, self.case, self.report = load_fixture(UNIQUE_FIXTURE)

    def testSingleCandidateAndStatus(self):
        report = self.report
        self.assertEqual(report.status, alignment.STATUS_UNIQUE)
        self.assertEqual(len(report.candidates), 1)
        candidate = report.candidates[0]
        self.assertEqual(candidate.candidate_id, "C1")
        self.assertEqual(candidate.rank, 1)
        self.assertEqual(candidate.choices, {"mirror-a": 1, "mirror-b": 1})
        self.assertEqual(candidate.total_abs_residual_seconds, 0.0)
        self.assertEqual(candidate.extra_periods, 0)

    def testOnlyFirstCandidateBuildsSortedTimeline(self):
        report = self.report
        self.assertEqual(report.timeline_candidate_id, "C1")
        self.assertEqual(len(report.timeline), 12)

        def sort_key(event):
            return event.time_seconds, event.source_id, event.seq

        self.assertEqual(
            report.timeline,
            tuple(sorted(report.candidates[0].events, key=sort_key)),
        )
        ordered_keys = [sort_key(event) for event in report.timeline]
        self.assertEqual(ordered_keys, sorted(ordered_keys))

    def testMetadataIsPreservedOnTimeline(self):
        report = self.report
        self.assertEqual(report.drift_tolerance_seconds, 0.5)
        self.assertEqual(
            {event.source_id for event in report.timeline},
            {"mirror-a", "mirror-b"},
        )
        self.assertTrue(all(event.source_bits == 16 for event in report.timeline))
        counts = report.timeline_summary["source_counts"]
        self.assertEqual(counts, {"mirror-a": 6, "mirror-b": 6})
        self.assertEqual(report.timeline_summary["wrap_crossing_count"], 2)

    def testTimelineStaysInsideAnchorWindowAndIsContinuousAcrossWrap(self):
        report = self.report
        start_time = 1700000000.0
        end_time = 1700000200.0
        for event in report.timeline:
            self.assertGreaterEqual(event.time_seconds, start_time - 1e-9)
            self.assertLessEqual(event.time_seconds, end_time + 1e-9)

        events_by_source_seq = {
            (event.source_id, event.seq): event for event in report.candidates[0].events
        }
        sources_by_id = {source.source_id: source for source in self.case.sources}
        for source_alignment in report.source_alignments:
            source = sources_by_id[source_alignment.source_id]
            for wrap_event in source_alignment.trace.wrap_events:
                before = events_by_source_seq[(source.source_id, wrap_event.from_seq)]
                after = events_by_source_seq[(source.source_id, wrap_event.to_seq)]
                expected_delta = wrap_event.forward_delta_ticks * source.tick_seconds
                self.assertAlmostEqual(
                    after.time_seconds - before.time_seconds,
                    expected_delta,
                    places=9,
                )
                self.assertTrue(after.wrap_crossing)
                self.assertEqual(after.wrap_event_id, wrap_event.wrap_index)

        wrap_a = events_by_source_seq[("mirror-a", 3)]
        wrap_b = events_by_source_seq[("mirror-b", 3)]
        self.assertAlmostEqual(wrap_a.time_seconds, start_time + 36.0, places=6)
        self.assertAlmostEqual(wrap_b.time_seconds, start_time + 56.0, places=6)

    def testTextReportMentionsUniqueOutcome(self):
        text = alignment.render_text_report(self.report)
        self.assertIn("Status: unique", text)
        self.assertIn("unique wrap explanation", text)
        self.assertIn("Sorted timeline (only C1 enters)", text)


class MultipleExplanationsTest(unittest.TestCase):
    """Input two: several evidence-backed candidates; only C1 is timeline."""

    def setUp(self):
        self.document, self.case, self.report = load_fixture(MULTIPLE_FIXTURE)

    def testTwoRankedCandidatesWithExpectedChoices(self):
        report = self.report
        self.assertEqual(report.status, alignment.STATUS_MULTIPLE)
        self.assertEqual(len(report.candidates), 2)
        first, second = report.candidates
        self.assertEqual((first.candidate_id, first.rank), ("C1", 1))
        self.assertEqual((second.candidate_id, second.rank), ("C2", 2))
        self.assertEqual(first.choices, {"mirror-a": 1, "mirror-b": 1})
        self.assertEqual(second.choices, {"mirror-a": 2, "mirror-b": 1})
        self.assertLess(
            first.total_abs_residual_seconds,
            second.total_abs_residual_seconds,
        )
        self.assertLess(first.total_abs_residual_seconds, 1e-6)
        self.assertAlmostEqual(second.total_abs_residual_seconds, 2.56, delta=1e-5)
        self.assertEqual(second.extra_periods, 1)

    def testFeasiblePeriodSetsMatchFixtureExpectation(self):
        by_source = {item.source_id: item for item in self.report.source_alignments}
        self.assertEqual(
            [h.wrap_choice for h in by_source["mirror-a"].feasible_hypotheses],
            [1, 2],
        )
        self.assertEqual(
            [h.wrap_choice for h in by_source["mirror-b"].feasible_hypotheses],
            [1],
        )
        # The naive zero correction of a straddling field is rejected.
        rejected_choices = {
            h.wrap_choice: h.rejection_reason
            for h in by_source["mirror-a"].rejected_hypotheses
        }
        self.assertIn(0, rejected_choices)
        self.assertIn("non-positive", rejected_choices[0])

    def testCanonicalTimelineUsesTopCandidateOnly(self):
        report = self.report

        def sort_key(event):
            return event.time_seconds, event.source_id, event.seq

        self.assertEqual(
            report.timeline,
            tuple(sorted(report.candidates[0].events, key=sort_key)),
        )
        self.assertEqual(report.timeline_candidate_id, "C1")
        self.assertEqual(len(report.timeline), 12)

        # Heterogeneous bit widths and rates are preserved on events.
        self.assertEqual({event.source_bits for event in report.timeline}, {8, 16})
        self.assertEqual(report.drift_tolerance_seconds, 3.0)

        events_by_source_seq = {
            (event.source_id, event.seq): event for event in report.timeline
        }
        start_time = 1700000100.0
        # C1 keeps the structurally witnessed placement (zero period shift).
        self.assertAlmostEqual(
            events_by_source_seq[("mirror-a", 0)].time_seconds,
            start_time,
            places=6,
        )
        self.assertAlmostEqual(
            events_by_source_seq[("mirror-b", 5)].time_seconds,
            start_time + 0.8,
            places=6,
        )

        # C2's alternative placement shifts mirror-a by one 8-bit period
        # (256 ticks * 0.01s = 2.56s); that placement must not enter the
        # canonical sorted timeline.
        second_a_zero = report.candidates[1].events[0]
        self.assertEqual(second_a_zero.source_id, "mirror-a")
        self.assertAlmostEqual(
            second_a_zero.time_seconds, start_time + 2.56, delta=1e-6
        )
        shifted_present = any(
            event.source_id == "mirror-a"
            and event.seq == 0
            and abs(event.time_seconds - (start_time + 2.56)) < 1e-6
            for event in report.timeline
        )
        self.assertFalse(shifted_present)

    def testCandidateEvidenceIsTraceable(self):
        second = self.report.candidates[1]
        evidence_text = "\n".join(second.evidence)
        self.assertIn("anchor-start", evidence_text)
        self.assertIn("anchor-end", evidence_text)
        self.assertIn("feasible span interval", evidence_text)
        self.assertIn("w=2", evidence_text)
        self.assertIn("mirror-a", evidence_text)
        self.assertIn("255 -> 0", evidence_text)


class ContradictoryEvidenceTest(unittest.TestCase):
    """Input three: the mirror evidence cannot be reconciled with anchors."""

    def setUp(self):
        self.document, self.case, self.report = load_fixture(CONTRADICTION_FIXTURE)

    def testNoCandidatesAndEmptyTimeline(self):
        report = self.report
        self.assertEqual(report.status, alignment.STATUS_CONTRADICTORY)
        self.assertEqual(report.candidates, ())
        self.assertEqual(report.timeline, ())
        self.assertIsNone(report.timeline_candidate_id)
        self.assertEqual(report.timeline_summary["event_count"], 0)

    def testPerSourceRejectionEvidenceIsReported(self):
        by_source = {item.source_id: item for item in self.report.source_alignments}
        self.assertEqual(by_source["mirror-a"].feasible_hypotheses, ())
        feasible_b = [h.wrap_choice for h in by_source["mirror-b"].feasible_hypotheses]
        self.assertEqual(feasible_b, [1])

        rejected_a = {
            h.wrap_choice: h for h in by_source["mirror-a"].rejected_hypotheses
        }
        self.assertIn(1, rejected_a)
        reason = rejected_a[1].rejection_reason
        self.assertIsNotNone(reason)
        self.assertIn("outside feasible interval", reason)
        self.assertIn("[49, 51]", reason)

        reasons_text = " | ".join(self.report.contradiction_reasons)
        self.assertIn("mirror-a", reasons_text)
        self.assertIn("No joint wrap explanation", reasons_text)

    def testTextReportShowsContradiction(self):
        text = alignment.render_text_report(self.report)
        self.assertIn("Status: contradictory", text)
        self.assertIn("Sorted timeline: empty", text)
        self.assertIn("Contradiction:", text)


class CaseParsingValidationTest(unittest.TestCase):
    """Tests for input validation and schema parsing."""

    def _minimal_case(self, **overrides):
        case = {
            "case_id": "unit",
            "title": "unit case",
            "drift_tolerance_seconds": 1.0,
            "anchors": [
                {
                    "anchor_id": "a0",
                    "time_seconds": 100.0,
                    "readings": {"s1": 10, "s2": 20},
                },
                {
                    "anchor_id": "a1",
                    "time_seconds": 110.0,
                    "readings": {"s1": 20, "s2": 30},
                },
            ],
            "sources": [
                {
                    "source_id": "s1",
                    "bits": 8,
                    "tick_seconds": 1.0,
                    "samples": [
                        {"seq": 0, "counter": 10},
                        {"seq": 1, "counter": 20},
                    ],
                },
                {
                    "source_id": "s2",
                    "bits": 8,
                    "tick_seconds": 1.0,
                    "samples": [
                        {"seq": 0, "counter": 20},
                        {"seq": 1, "counter": 30},
                    ],
                },
            ],
        }
        case.update(overrides)
        return case

    def testValidFlatCaseParsesAndAligns(self):
        case = alignment.case_from_dict(self._minimal_case())
        report = alignment.align_case(case)
        self.assertEqual(report.status, alignment.STATUS_UNIQUE)
        self.assertEqual(len(report.timeline), 4)

    def testRejectsWrongAnchorCount(self):
        document = self._minimal_case()
        document["anchors"] = document["anchors"][:1]
        with self.assertRaises(alignment.CounterAlignmentError):
            alignment.case_from_dict(document)

    def testRejectsCounterOutsideBitWidth(self):
        document = self._minimal_case()
        document["sources"][0]["samples"][1]["counter"] = 300
        with self.assertRaises(alignment.CounterAlignmentError):
            alignment.case_from_dict(document)

    def testRejectsUnknownAnchorSource(self):
        document = self._minimal_case()
        document["anchors"][0]["readings"]["ghost"] = 1
        with self.assertRaises(alignment.CounterAlignmentError):
            alignment.case_from_dict(document)

    def testRejectsNegativeDrift(self):
        with self.assertRaises(alignment.CounterAlignmentError):
            alignment.case_from_dict(self._minimal_case(drift_tolerance_seconds=-0.1))

    def testRejectsInvalidBitWidth(self):
        document = self._minimal_case()
        document["sources"][0]["bits"] = 0
        with self.assertRaises(alignment.CounterAlignmentError):
            alignment.case_from_dict(document)

    def testMissingFileRaisesAlignmentError(self):
        with self.assertRaises(alignment.CounterAlignmentError):
            alignment.load_case(FIXTURES_DIR / "does-not-exist.json")


class CliReportTest(unittest.TestCase):
    """Tests for the command line report generator."""

    def testAllCommandWritesThreeReports(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output_dir = pathlib.Path(temp_dir) / "reports"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                return_code = alignment.main(["--all", "--output-dir", str(output_dir)])
            self.assertEqual(return_code, 0)
            for case_id, status in (
                ("unique_wrap", "unique"),
                ("multiple_explanations", "multiple"),
                ("contradictory_evidence", "contradictory"),
            ):
                report_path = output_dir / f"{case_id}.report.json"
                self.assertTrue(report_path.exists())
                payload = json.loads(report_path.read_text(encoding="utf-8"))
                self.assertEqual(payload["status"], status)
            combined_path = output_dir / "counter_alignment_reports.json"
            self.assertTrue(combined_path.exists())
            combined = json.loads(combined_path.read_text(encoding="utf-8"))
            self.assertEqual(len(combined), 3)
            self.assertIn("Wrote 3 traceable report(s)", stdout.getvalue())

    def testSingleInputJsonToStdout(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            return_code = alignment.main(["--input", str(UNIQUE_FIXTURE), "--json"])
        self.assertEqual(return_code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["case_id"], "unique_wrap")
        self.assertEqual(payload["status"], "unique")

    def testSingleInputWritesJsonOutput(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            output_path = pathlib.Path(temp_dir) / "single.report.json"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                return_code = alignment.main(
                    [
                        "--input",
                        str(MULTIPLE_FIXTURE),
                        "--output",
                        str(output_path),
                    ]
                )
            self.assertEqual(return_code, 0)
            payload = json.loads(output_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["status"], "multiple")
            self.assertIn("Counter alignment report", stdout.getvalue())
            self.assertIn(str(output_path), stdout.getvalue())

    def testStrictExitCodeReflectsContradiction(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            self.assertEqual(
                alignment.main(["--input", str(CONTRADICTION_FIXTURE), "--strict"]),
                1,
            )
            self.assertEqual(
                alignment.main(["--input", str(UNIQUE_FIXTURE), "--strict"]),
                0,
            )
            self.assertEqual(
                alignment.main(["--input", str(MULTIPLE_FIXTURE), "--strict"]),
                0,
            )

    def testMissingInputReturnsErrorExitCode(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            return_code = alignment.main(
                ["--input", str(FIXTURES_DIR / "missing-case.json")]
            )
        self.assertEqual(return_code, 2)
        self.assertIn("error", stderr.getvalue())


class LayerIndependenceTest(unittest.TestCase):
    """The alignment layer must not depend on the dfdatetime conversion API."""

    def testModuleSourceHasNoConversionApiImport(self):
        source_path = pathlib.Path(alignment.__file__)
        source_text = source_path.read_text(encoding="utf-8")
        self.assertNotIn("from dfdatetime", source_text)
        self.assertNotIn("import dfdatetime", source_text)

    def testModuleImportsOnlyStandardLibrary(self):
        source_path = pathlib.Path(alignment.__file__)
        imports = []
        for line in source_path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped.startswith("import ") or stripped.startswith("from "):
                imports.append(stripped)
        self.assertTrue(imports)
        for import_line in imports:
            self.assertFalse(
                import_line.startswith("from dfdatetime"),
                msg=import_line,
            )


if __name__ == "__main__":
    unittest.main()
