import sys
import unittest
from os import path

sys.path.insert(0, path.dirname(path.dirname(path.abspath(__file__))))

from util.tier_minimal import (
    SAMPLE_BASELINE,
    SAMPLE_TARGET,
    Scored,
    apply_subset,
    disputed_metrics,
    enumerate_minimal,
    metric_order,
    parse_vector,
)


class TestTierMinimal(unittest.TestCase):
    def setUp(self):
        self.prefix, self.version, self.baseline = parse_vector(SAMPLE_BASELINE)
        _, _, self.target = parse_vector(SAMPLE_TARGET)
        self.order = metric_order(self.version)
        self.disputed = disputed_metrics(self.baseline, self.target, self.order)
        self.result = enumerate_minimal(
            self.prefix,
            self.order,
            self.baseline,
            self.target,
            self.disputed,
            "environmental",
            None,
        )

    def test_sample_scores_with_library(self):
        self.assertEqual(5.3, float(self.result["baseline_score"]))
        self.assertEqual("Medium", self.result["baseline_tier"])
        self.assertEqual(7.9, float(self.result["target_score"]))
        self.assertEqual("High", self.result["target_tier"])

    def test_disputed_metrics_are_explicit_changes(self):
        self.assertEqual(["S", "I", "CR", "MI"], self.disputed)

    def test_no_single_metric_reaches_target_tier(self):
        for item in self.result["singles"]:
            self.assertEqual("Medium", item["tier"], item["metrics"])

    def test_minimal_combinations_are_two_metrics(self):
        combinations = {tuple(item["metrics"]) for item in self.result["minimal"]}
        self.assertEqual(
            {
                ("S", "I"),
                ("S", "MI"),
                ("I", "CR"),
                ("CR", "MI"),
            },
            combinations,
        )
        for item in self.result["minimal"]:
            self.assertEqual(2, len(item["metrics"]))
            self.assertEqual("High", item["tier"])

    def test_modified_integrity_masks_base_integrity(self):
        vector = apply_subset(self.prefix, self.order, self.baseline, self.target, ("I", "MI"))
        score, tier = Scored(vector, "environmental").score()
        self.assertEqual(6.5, float(score))
        self.assertEqual("Medium", tier)

    def test_cvss4_sample_also_needs_two_metrics(self):
        baseline = "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/" "VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
        target = "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/" "VC:H/VI:H/VA:N/SC:N/SI:N/SA:N/MVI:H"
        prefix, version, baseline_metrics = parse_vector(baseline)
        _, _, target_metrics = parse_vector(target)
        order = metric_order(version)
        disputed = disputed_metrics(baseline_metrics, target_metrics, order)
        result = enumerate_minimal(
            prefix, order, baseline_metrics, target_metrics, disputed, "base", None
        )

        self.assertEqual(4.8, float(result["baseline_score"]))
        self.assertEqual("Medium", result["baseline_tier"])
        self.assertEqual(8.4, float(result["target_score"]))
        self.assertEqual("High", result["target_tier"])
        self.assertTrue(all(item["tier"] == "Medium" for item in result["singles"]))
        self.assertEqual(
            {("VC", "VI"), ("VC", "MVI")},
            {tuple(item["metrics"]) for item in result["minimal"]},
        )


if __name__ == "__main__":
    unittest.main()
