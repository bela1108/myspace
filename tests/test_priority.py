import json
import sys
import unittest
from os import path

sys.path.insert(0, path.dirname(path.dirname(path.abspath(__file__))))

from cvss import CVSS3
from cvss.priority import PriorityMatrixError, pairwise_partial_order, pairwise_priority

ROOT = path.dirname(path.dirname(path.abspath(__file__)))
BASE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
CVSS4_VECTOR = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:N/E:A"


def vector(environmental):
    return BASE + "/" + environmental


class TestPriority(unittest.TestCase):
    def test_strict_tie_and_covering_edges(self):
        matrix = {
            "prod": {
                "A": vector("CR:H/IR:H/AR:H/MC:H/MI:H/MA:H"),
                "B": vector("CR:M/IR:M/AR:M/MC:H/MI:H/MA:L"),
                "C": vector("CR:M/IR:L/AR:M/MC:H/MI:H/MA:L"),
            }
        }
        result = pairwise_priority(matrix).to_dict()
        edges = {(edge["from"], edge["to"]) for edge in result["partial_order"]["edges"]}
        covering = {
            (edge["from"], edge["to"]) for edge in result["partial_order"]["covering_edges"]
        }
        self.assertEqual({("A", "B"), ("A", "C"), ("B", "C")}, edges)
        self.assertEqual({("A", "B"), ("B", "C")}, covering)

    def test_strict_edge_may_contain_a_context_tie(self):
        matrix = {
            "prod": {
                "A": vector("CR:H/IR:H/AR:H/MC:H/MI:H/MA:H"),
                "B": vector("CR:M/IR:M/AR:M/MC:H/MI:H/MA:L"),
            },
            "staging": {
                "A": vector("CR:H/IR:H/AR:H/MC:H/MI:H/MA:H"),
                "B": vector("CR:H/IR:H/AR:H/MC:H/MI:H/MA:H"),
            },
        }
        result = pairwise_priority(matrix).to_dict()
        edge = result["partial_order"]["edges"][0]
        self.assertEqual(("A", "B"), (edge["from"], edge["to"]))
        self.assertEqual(["prod"], edge["winning_contexts"])
        self.assertEqual(["staging"], edge["tie_contexts"])

    def test_version_isolation(self):
        matrix = {
            "prod": {
                "A": vector("CR:H/IR:H/AR:H/MC:H/MI:H/MA:H"),
                "B": CVSS4_VECTOR,
            }
        }
        result = pairwise_priority(matrix).to_dict()
        self.assertEqual("version_incomparable", result["pairs"][0]["relation"])
        self.assertEqual([], result["partial_order"]["edges"])
        self.assertEqual([], result["partial_order"]["ties"])
        self.assertEqual(1, len(result["partial_order"]["version_incomparable"]))
        self.assertEqual([], result["majority"]["edges"])

    def test_missing_environmental_score(self):
        matrix = {
            "prod": {
                "A": "AV:N/AC:L/Au:N/C:P/I:P/A:P",
                "B": "AV:N/AC:L/Au:N/C:P/I:P/A:P",
            }
        }
        result = pairwise_priority(matrix).to_dict()
        self.assertEqual("no_environmental_score", result["pairs"][0]["relation"])
        self.assertEqual(1, len(result["partial_order"]["no_environmental_score"]))

    def test_missing_and_invalid_inputs(self):
        missing = {
            "prod": {"A": vector("MC:H/MI:H/MA:H")},
            "staging": {"B": vector("MC:H/MI:H/MA:H")},
        }
        result = pairwise_priority(missing).to_dict()
        self.assertEqual("incomplete", result["pairs"][0]["relation"])
        self.assertEqual(["prod", "staging"], result["pairs"][0]["witnesses"]["missing"])

        invalid = {
            "prod": {
                "A": vector("MC:H/MI:H/MA:H"),
                "B": "CVSS:3.1/AV:N/not-a-field",
            }
        }
        result = pairwise_priority(invalid).to_dict()
        self.assertEqual("invalid", result["pairs"][0]["relation"])
        self.assertIsNotNone(result["pairs"][0]["contexts"][0]["right_error"])

    def test_context_list_and_cvss_objects(self):
        matrix = {
            "contexts": [
                {
                    "name": "prod",
                    "vectors": {
                        "A": CVSS3(vector("CR:H/IR:H/AR:H/MC:H/MI:H/MA:H")),
                        "B": CVSS3(vector("CR:M/IR:M/AR:M/MC:H/MI:H/MA:L")),
                    },
                }
            ]
        }
        result = pairwise_priority(matrix).to_dict()
        self.assertEqual(["prod"], result["contexts"])
        self.assertEqual("left_before", result["pairs"][0]["relation"])

    def test_unknown_alert_or_context_is_rejected(self):
        matrix = {
            "prod": {
                "A": vector("MC:H/MI:H/MA:H"),
                "B": vector("MC:H/MI:H/MA:L"),
            }
        }
        with self.assertRaises(PriorityMatrixError):
            pairwise_priority(matrix, contexts=["staging"])
        with self.assertRaises(PriorityMatrixError):
            pairwise_priority(matrix, alerts=["A", "missing"])

    def test_offline_matrix_has_all_witness_types(self):
        result = pairwise_priority(path.join(ROOT, "examples", "priority_matrix.json"))
        data = result.to_dict()

        edges = {(edge["from"], edge["to"]) for edge in data["partial_order"]["edges"]}
        self.assertEqual(
            {
                ("auth-api", "report-sink"),
                ("billing-worker", "report-sink"),
                ("edge-gateway", "report-sink"),
                ("mirror-worker", "report-sink"),
            },
            edges,
        )
        self.assertEqual(
            [("billing-worker", "mirror-worker")],
            [(tie["left"], tie["right"]) for tie in data["partial_order"]["ties"]],
        )
        reversals = {(item["left"], item["right"]) for item in data["partial_order"]["reversals"]}
        self.assertIn(("auth-api", "billing-worker"), reversals)
        self.assertIn(("billing-worker", "edge-gateway"), reversals)
        self.assertEqual(5, len(data["partial_order"]["version_incomparable"]))
        self.assertIn(
            ["auth-api", "billing-worker", "edge-gateway", "auth-api"],
            [cycle["path"] for cycle in data["majority"]["cycles"]],
        )

        mirror_pair = [
            pair
            for pair in data["pairs"]
            if {pair["left"], pair["right"]} == {"billing-worker", "mirror-worker"}
        ][0]
        for context in mirror_pair["contexts"]:
            self.assertEqual(context["left_score"], context["right_score"])
            self.assertTrue(context["shared_environmental_metrics"])
            self.assertTrue(context["different_environmental_metrics"])

        loaded = json.loads(result.to_json())
        self.assertEqual(6, len(loaded["alerts"]))
        self.assertEqual(len(result.data), len(result))
        self.assertEqual(6, len(dict(result)["alerts"]))
        alias_result = pairwise_partial_order(path.join(ROOT, "examples", "priority_matrix.json"))
        self.assertEqual("environmental", alias_result["score"])
        markdown = result.render_markdown()
        self.assertIn("`billing-worker` = `mirror-worker`", markdown)
        self.assertIn("Cycle witness", markdown)
        with open(path.join(ROOT, "examples", "priority_report.md")) as handle:
            self.assertEqual(handle.read(), markdown)


if __name__ == "__main__":
    unittest.main()
