import json
import sys
import unittest
from os import path

sys.path.insert(0, path.dirname(path.dirname(path.abspath(__file__))))

from cvss import Control, CVSS3, evaluate_offline
from cvss.exceptions import (
    CVSS3ControlCycleError,
    CVSS3ControlMetricError,
    CVSS3ControlReferenceError,
    CVSS3ControlValidationError,
)
from cvss.offline import main

BASE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


class TestOfflineAssessment(unittest.TestCase):
    def test_two_controls_only_together_reach_target(self):
        controls = [
            Control("restrict-vector", {"MAV": "L"}),
            Control("limit-confidentiality", {"MC": "L"}),
        ]
        report = evaluate_offline(BASE, 8.0, controls)

        self.assertEqual(9.8, report.base_environmental_score)
        self.assertEqual(8.4, CVSS3(BASE + "/MAV:L").scores()[2])
        self.assertEqual(9.4, CVSS3(BASE + "/MC:L").scores()[2])
        self.assertEqual(1, len(report.minimal_combinations))

        combination = report.minimal_combinations[0]
        self.assertEqual(("restrict-vector", "limit-confidentiality"), combination.control_ids)
        self.assertEqual(8.0, combination.environmental_score)
        self.assertEqual(1.8, combination.reduction)
        self.assertEqual(8.0, CVSS3(combination.vector).scores()[2])
        self.assertEqual(8.0, combination.recompute())

    def test_score_reductions_are_not_additive(self):
        controls = [
            Control("restrict-vector", {"MAV": "L"}),
            Control("raise-complexity", {"MAC": "H"}),
        ]
        self.assertEqual(8.4, CVSS3(BASE + "/MAV:L").scores()[2])
        self.assertEqual(8.1, CVSS3(BASE + "/MAC:H").scores()[2])

        # 9.8 - (9.8 - 8.4) - (9.8 - 8.1) = 6.7, but the controls overlap.
        self.assertEqual(7.4, CVSS3(BASE + "/MAV:L/MAC:H").scores()[2])
        report = evaluate_offline(BASE, 7.0, controls)
        self.assertEqual([], report.minimal_combinations)

    def test_only_inclusion_minimal_combinations_are_reported(self):
        controls = [
            Control("restrict-vector", {"MAV": "L"}),
            Control("limit-confidentiality", {"MC": "L"}),
            Control("limit-integrity", {"MI": "L"}),
        ]
        report = evaluate_offline(BASE, 8.0, controls)

        combinations = set(combination.control_ids for combination in report.minimal_combinations)
        self.assertEqual(
            {
                ("restrict-vector", "limit-confidentiality"),
                ("restrict-vector", "limit-integrity"),
            },
            combinations,
        )
        self.assertEqual(7.3, CVSS3(BASE + "/MAV:L/MC:L/MI:L").scores()[2])
        for combination in report.minimal_combinations:
            self.assertEqual(
                combination.environmental_score, CVSS3(combination.vector).scores()[2]
            )

    def test_three_control_minimal_combination(self):
        controls = [
            Control("restrict-vector", {"MAV": "L"}),
            Control("raise-complexity", {"MAC": "H"}),
            Control("limit-confidentiality", {"MC": "L"}),
        ]
        for pair in ("MAV:L/MAC:H", "MAV:L/MC:L", "MAC:H/MC:L"):
            self.assertGreater(CVSS3(BASE + "/" + pair).scores()[2], 7.0)

        report = evaluate_offline(BASE, 7.0, controls)
        self.assertEqual(1, len(report.minimal_combinations))
        combination = report.minimal_combinations[0]
        self.assertEqual(
            ("restrict-vector", "raise-complexity", "limit-confidentiality"),
            combination.control_ids,
        )
        self.assertEqual(6.9, combination.environmental_score)
        self.assertEqual(6.9, CVSS3(combination.vector).scores()[2])

    def test_prerequisites_and_exclusions(self):
        controls = [
            Control("restrict-vector", {"MAV": "L"}),
            Control("limit-confidentiality", {"MC": "L"}, requires=["restrict-vector"]),
        ]
        report = evaluate_offline(BASE, 8.0, controls)
        self.assertEqual(
            [("restrict-vector", "limit-confidentiality")],
            [combination.control_ids for combination in report.minimal_combinations],
        )

        controls = [
            Control("restrict-vector", {"MAV": "L"}),
            Control("limit-confidentiality", {"MC": "L"}, excludes=["restrict-vector"]),
        ]
        report = evaluate_offline(BASE, 8.0, controls)
        self.assertEqual([], report.minimal_combinations)

    def test_conflicting_metric_rewrites_are_reported(self):
        controls = [
            Control("low-confidentiality", {"MC": "L"}),
            Control("no-confidentiality", {"MC": "N"}),
        ]
        report = evaluate_offline(BASE, 7.0, controls)

        self.assertEqual(1, len(report.conflicts))
        conflict = report.conflicts[0]
        self.assertEqual(("low-confidentiality", "no-confidentiality"), conflict.control_ids)
        self.assertEqual("MC", conflict.metric)
        self.assertEqual(
            {"MC": {"low-confidentiality": "L", "no-confidentiality": "N"}},
            conflict.metrics,
        )
        self.assertEqual([], report.minimal_combinations)

    def test_controls_may_rewrite_same_metric_to_same_value(self):
        controls = [
            Control("a", {"MC": "L"}),
            Control("b", {"MC": "L"}),
        ]
        report = evaluate_offline(BASE, 10.0, controls, include_empty=False)
        self.assertEqual([], report.conflicts)
        self.assertEqual(2, len(report.minimal_combinations))

    def test_existing_environment_and_temporal_metrics_are_preserved(self):
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/CR:H/MAV:N/MC:H"
        report = evaluate_offline(vector, 9.0, [Control("limit-confidentiality", {"MC": "L"})])

        self.assertEqual(1, len(report.minimal_combinations))
        combination = report.minimal_combinations[0]
        self.assertIn("E:P", combination.vector)
        self.assertIn("CR:H", combination.vector)
        self.assertIn("MAV:N", combination.vector)
        self.assertIn("MC:L", combination.vector)
        self.assertEqual(9.0, combination.environmental_score)
        self.assertEqual(9.0, CVSS3(combination.vector).scores()[2])

    def test_empty_combination_when_target_already_met(self):
        report = evaluate_offline(BASE, 10.0, [Control("a", {"MC": "L"})])
        self.assertTrue(report.no_controls_needed)
        self.assertEqual(1, len(report.minimal_combinations))
        self.assertEqual((), report.minimal_combinations[0].control_ids)
        self.assertEqual(9.8, report.minimal_combinations[0].environmental_score)

    def test_mapping_controls_and_aliases(self):
        controls = [
            {
                "control_id": "restrict-vector",
                "metrics": {"mav": "l"},
                "prerequisites": [],
                "exclusions": [],
            },
            {
                "id": "limit-confidentiality",
                "overrides": {"mc": "l"},
                "requires": ["restrict-vector"],
            },
        ]
        report = evaluate_offline(BASE, 8.0, controls)
        self.assertEqual(
            [("restrict-vector", "limit-confidentiality")],
            [combination.control_ids for combination in report.minimal_combinations],
        )

        report = evaluate_offline(
            BASE,
            8.0,
            {
                "restrict-vector": {"MAV": "L"},
                "limit-confidentiality": {"MC": "L", "requires": ["restrict-vector"]},
            },
        )
        self.assertEqual(
            [("restrict-vector", "limit-confidentiality")],
            [combination.control_ids for combination in report.minimal_combinations],
        )

    def test_report_is_json_serializable(self):
        report = evaluate_offline(BASE, 8.4, [Control("a", {"MAV": "L"})])
        data = json.loads(json.dumps(report.as_dict()))
        self.assertEqual(BASE, data["vector"])
        self.assertEqual(8.4, data["minimal_combinations"][0]["environmental_score"])

    def test_validation_cycles_and_unknown_references(self):
        self.assertRaises(
            CVSS3ControlCycleError,
            evaluate_offline,
            BASE,
            7.0,
            [Control("a", requires=["b"]), Control("b", requires=["a"])],
        )
        self.assertRaises(
            CVSS3ControlCycleError,
            evaluate_offline,
            BASE,
            7.0,
            [Control("a", requires=["a"])],
        )
        self.assertRaises(
            CVSS3ControlReferenceError,
            evaluate_offline,
            BASE,
            7.0,
            [Control("a", requires=["missing"])],
        )
        self.assertRaises(
            CVSS3ControlReferenceError,
            evaluate_offline,
            BASE,
            7.0,
            [Control("a", excludes=["missing"])],
        )

    def test_validation_metric_rewrites(self):
        for metric in ("AV", "C", "S"):
            self.assertRaises(
                CVSS3ControlMetricError,
                evaluate_offline,
                BASE,
                7.0,
                [Control("a", {metric: "L"})],
            )

        self.assertRaises(
            CVSS3ControlMetricError,
            evaluate_offline,
            BASE,
            7.0,
            [Control("a", {"E": "U"})],
        )
        self.assertRaises(
            CVSS3ControlMetricError,
            evaluate_offline,
            BASE,
            7.0,
            [Control("a", {"MC": "Z"})],
        )
        self.assertRaises(
            CVSS3ControlValidationError,
            evaluate_offline,
            BASE,
            7.0,
            [Control("a", {"XX": "L"})],
        )

    def test_validation_limits_duplicates_and_inputs(self):
        self.assertRaises(
            CVSS3ControlValidationError,
            evaluate_offline,
            BASE,
            7.0,
            [Control("a", {}), Control("a", {})],
        )
        self.assertRaises(
            CVSS3ControlValidationError,
            evaluate_offline,
            BASE,
            7.0,
            [Control("c{0}".format(index), {}) for index in range(9)],
        )
        self.assertRaises(
            CVSS3ControlValidationError,
            evaluate_offline,
            "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            7.0,
            [],
        )
        self.assertRaises(CVSS3ControlValidationError, evaluate_offline, BASE, 11.0, [])
        self.assertRaises(CVSS3ControlValidationError, evaluate_offline, BASE, "not-a-score", [])

    def test_command_line(self):
        controls = json.dumps(
            [
                {"id": "restrict-vector", "overrides": {"MAV": "L"}},
                {
                    "id": "limit-confidentiality",
                    "overrides": {"MC": "L"},
                    "requires": ["restrict-vector"],
                },
            ]
        )
        try:
            from io import StringIO
            from contextlib import redirect_stdout

            output = StringIO()
            with redirect_stdout(output):
                status = main(
                    ["--vector", BASE, "--target", "8.0", "--controls-json", controls]
                )
        except ImportError:  # pragma: no cover - Python 2 compatibility
            return

        self.assertEqual(0, status)
        data = json.loads(output.getvalue())
        self.assertEqual(
            ["restrict-vector", "limit-confidentiality"],
            data["minimal_combinations"][0]["controls"],
        )


if __name__ == "__main__":
    unittest.main()
