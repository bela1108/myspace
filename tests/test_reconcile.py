import sys
import unittest
from os import path

sys.path.insert(0, path.dirname(path.dirname(path.abspath(__file__))))

from cvss import CVSS4

from cvss_reconcile import ReconciliationError, load_case, reconcile, verify_witness

WD = path.dirname(path.abspath(__file__))
FIXTURE_DIR = path.join(path.dirname(WD), "cvss_reconcile", "fixtures")


class TestReconciliation(unittest.TestCase):
    def _fixture(self, name):
        return load_case(path.join(FIXTURE_DIR, name))

    def _assert_witness_recomputes(self, witness):
        score = verify_witness(witness["vector"])
        self.assertEqual(score, witness["score"])
        self.assertEqual(CVSS4(witness["vector"]).severity, witness["severity"])

    def test_proceed_segment_is_signable(self):
        result = reconcile(self._fixture("case_proceed.json")).to_dict()

        self.assertEqual(result["mode"], "consensus")
        self.assertEqual(result["decision"], "signable")
        self.assertFalse(result["straddles_threshold"])
        self.assertEqual((result["score_min"], result["score_max"]), (1.0, 1.1))
        self.assertLess(result["score_max"], result["approval_threshold"])
        self.assertEqual(result["disputed_metrics"], [])
        self.assertEqual(result["active_sources"], ["internal-triage", "ops-window"])
        self.assertEqual(
            result["excluded_sources"],
            {
                "vendor": "outside_validity_window",
                "staging-only": "environment_not_applicable",
            },
        )

        for witness in (result["witness_min"], result["witness_max"]):
            self._assert_witness_recomputes(witness)
            self.assertIsNone(witness["branch"])

        # The PR range is resolved by scoring complete vectors, not by choosing
        # per-metric extremes from different hypothetical vectors.
        self.assertEqual(result["witness_min"]["provenance"]["PR"], ["internal-triage"])
        self.assertEqual(result["witness_max"]["provenance"]["PR"], ["internal-triage"])

    def test_straddle_segment_lists_two_real_scenarios(self):
        result = reconcile(self._fixture("case_straddle.json")).to_dict()

        self.assertEqual(result["mode"], "branched")
        self.assertEqual(result["decision"], "disputed_disjoint")
        self.assertTrue(result["straddles_threshold"])
        self.assertEqual((result["score_min"], result["score_max"]), (3.2, 8.7))
        self.assertEqual(result["disjoint_metrics"], ["AT", "AV", "E", "PR"])
        self.assertEqual(len(result["branches"]), 2)

        branch_scores = {branch["source"]: branch for branch in result["branches"]}
        self.assertEqual(branch_scores["vendor"]["score_min"], 8.7)
        self.assertEqual(branch_scores["internal-triage"]["score_max"], 3.2)
        self.assertGreaterEqual(
            branch_scores["vendor"]["witness_max"]["score"], result["approval_threshold"]
        )
        self.assertLess(
            branch_scores["internal-triage"]["witness_min"]["score"],
            result["approval_threshold"],
        )

        for branch in result["branches"]:
            for witness in (branch["witness_min"], branch["witness_max"]):
                self._assert_witness_recomputes(witness)
                self.assertEqual(witness["branch"], branch["source"])

        # Both envelope witnesses are one of the two coherent branch scenarios.
        self.assertEqual(result["witness_min"]["branch"], "internal-triage")
        self.assertEqual(result["witness_max"]["branch"], "vendor")

        # Anti-stitching: a vector combining vendor AV:N with internal AT:P/PR:H
        # must never be emitted as a witness even though it is a formally valid
        # vector when scored on its own.
        emitted_vectors = {
            result["witness_min"]["vector"],
            result["witness_max"]["vector"],
        }
        for branch in result["branches"]:
            emitted_vectors.add(branch["witness_min"]["vector"])
            emitted_vectors.add(branch["witness_max"]["vector"])
        stitched = (
            "CVSS:4.0/AV:N/AC:L/AT:P/PR:H/UI:N/VC:H/VI:L/VA:N/"
            "SC:H/SI:N/SA:N/E:U"
        )
        self.assertEqual(CVSS4(stitched).base_score, 3.7)
        self.assertNotIn(stitched, emitted_vectors)

        # Every value in a branch witness is supported by that branch owner or by
        # a metric the two sources jointly accept.
        for branch in result["branches"]:
            witness = branch["witness_max"]
            for metric, sources in witness["provenance"].items():
                self.assertTrue(sources, "metric {0} lacks provenance".format(metric))

    def test_missing_base_metric_uses_full_conservative_domain(self):
        case = self._fixture("case_straddle.json")
        # Drop the mutually exclusive AV declarations, leaving it unasserted.
        for source in case["sources"]:
            source["claims"].pop("AV")

        result = reconcile(case).to_dict()
        self.assertEqual(result["mode"], "branched")
        self.assertIn("AV", result["missing_base_metrics"])
        self._assert_witness_recomputes(result["witness_min"])
        self._assert_witness_recomputes(result["witness_max"])
        self.assertEqual(result["witness_min"]["provenance"]["AV"], [])

    def test_overlapping_but_unequal_ranges_keep_consensus_intersection(self):
        case = {
            "environment": "prod-eu",
            "as_of": "2026-12-08",
            "sources": [
                {
                    "name": "vendor",
                    "claims": {
                        "AV": ["N", "L"],
                        "AC": ["L"],
                        "AT": ["N"],
                        "PR": ["N"],
                        "UI": ["N"],
                        "VC": ["N"],
                        "VI": ["N"],
                        "VA": ["N"],
                        "SC": ["N"],
                        "SI": ["N"],
                        "SA": ["N"],
                    },
                },
                {
                    "name": "internal-triage",
                    "claims": {
                        "AV": ["L", "P"],
                        "AC": ["L"],
                        "AT": ["N"],
                        "PR": ["N"],
                        "UI": ["N"],
                        "VC": ["N"],
                        "VI": ["N"],
                        "VA": ["N"],
                        "SC": ["N"],
                        "SI": ["N"],
                        "SA": ["N"],
                    },
                },
            ],
        }
        result = reconcile(case).to_dict()
        self.assertEqual(result["mode"], "consensus")
        self.assertEqual(result["overlap_metrics"], ["AV"])
        self.assertEqual(result["disjoint_metrics"], [])
        # Only the intersection value AV:L is allowed; AV:N and AV:P are excluded.
        self.assertIn("AV:L", result["witness_min"]["vector"])
        self.assertIn("AV:L", result["witness_max"]["vector"])
        self._assert_witness_recomputes(result["witness_min"])
        self._assert_witness_recomputes(result["witness_max"])

    def test_validity_window_and_environment_filters(self):
        case = self._fixture("case_proceed.json")
        case["as_of"] = "2026-11-15"
        result = reconcile(case).to_dict()
        self.assertEqual(result["active_sources"], ["vendor"])
        self.assertIn("internal-triage", result["excluded_sources"])

        staging = reconcile(case, environment="staging", as_of="2026-12-08").to_dict()
        self.assertEqual(staging["active_sources"], ["staging-only"])

    def test_invalid_claims_and_empty_sources_raise(self):
        case = {
            "environment": "prod-eu",
            "as_of": "2026-12-08",
            "sources": [
                {"name": "vendor", "claims": {"AV": ["Z"], "AC": ["L"]}}
            ],
        }
        with self.assertRaises(ReconciliationError):
            reconcile(case)

        case["sources"] = []
        with self.assertRaises(ReconciliationError):
            reconcile(case)


if __name__ == "__main__":
    unittest.main()
