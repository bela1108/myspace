import sys
import unittest
from os import path

sys.path.insert(0, path.dirname(path.dirname(path.abspath(__file__))))

from cvss import migrate_cvss31_vector, migrate_cvss31_vectors_from_text
from cvss.migration import (
    DIRECT,
    EXPLICIT_UNDEFINED,
    HISTORICAL_DEFAULT,
    MIGRATION_RULE_VERSION,
    NO_DIRECT_EQUIVALENT,
    PROVISIONAL,
    REQUIRE_REASSESSMENT,
    RETAIN_APPROVAL,
)


BASE_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
APPROVED_TICKET = (
    BASE_VECTOR + "/MAV:A/MAC:L/MPR:N/MUI:N/MS:U"
)
REASSESSED_TICKET = (
    BASE_VECTOR + "/MAV:A/MAC:L/MPR:N/MUI:N/MS:C"
)


class TestCVSS31Migration(unittest.TestCase):
    def evidence_for(self, report, source_metric):
        return [item for item in report.evidence if item["source_metric"] == source_metric]

    def test_same_base_score_tickets_get_different_approval_decisions(self):
        approved = migrate_cvss31_vector(APPROVED_TICKET)
        reassessed = migrate_cvss31_vector(REASSESSED_TICKET)

        self.assertEqual(approved.source.scores()[0], reassessed.source.scores()[0])
        self.assertNotEqual(approved.source.scores()[2], reassessed.source.scores()[2])
        self.assertEqual(approved.disposition, RETAIN_APPROVAL)
        self.assertEqual(approved.action, RETAIN_APPROVAL)
        self.assertEqual(reassessed.disposition, REQUIRE_REASSESSMENT)
        self.assertEqual(reassessed.action, REQUIRE_REASSESSMENT)
        self.assertEqual(reassessed.reassessment_metrics, ["MS"])
        self.assertEqual(
            self.evidence_for(reassessed, "MS")[0]["status"],
            NO_DIRECT_EQUIVALENT,
        )

    def test_target_vector_is_computed_and_original_vector_is_retained(self):
        report = migrate_cvss31_vector(APPROVED_TICKET)

        self.assertEqual(report.rule_version, MIGRATION_RULE_VERSION)
        self.assertEqual(report.source_vector, APPROVED_TICKET)
        self.assertEqual(
            report.target_vector,
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/"
            "MAV:A/MAC:L/MPR:N/MUI:N",
        )
        self.assertEqual(report.target.vector, report.target_vector)
        self.assertEqual(report.summary()["source_vector"], APPROVED_TICKET)
        self.assertEqual(report.as_dict()["source_vector"], APPROVED_TICKET)

    def test_explicit_undefined_and_historical_defaults_remain_distinct(self):
        report = migrate_cvss31_vector(BASE_VECTOR + "/E:X/CR:X")

        e_evidence = self.evidence_for(report, "E")[0]
        cr_evidence = self.evidence_for(report, "CR")[0]
        missing_rl = self.evidence_for(report, "RL")[0]
        attack_requirement = [
            item
            for item in report.evidence
            if item["rule"] == "attack-requirement-default"
        ][0]

        self.assertEqual(e_evidence["status"], EXPLICIT_UNDEFINED)
        self.assertIsNone(e_evidence["target_metric"])
        self.assertEqual(cr_evidence["status"], EXPLICIT_UNDEFINED)
        self.assertEqual(missing_rl["status"], HISTORICAL_DEFAULT)
        self.assertEqual(attack_requirement["status"], HISTORICAL_DEFAULT)
        self.assertNotIn("E:X", report.target_vector)
        self.assertNotIn("CR:X", report.target_vector)

    def test_provisional_mapping_requires_reassessment(self):
        report = migrate_cvss31_vector(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"
        )

        ui_evidence = self.evidence_for(report, "UI")[0]
        self.assertEqual(ui_evidence["status"], PROVISIONAL)
        self.assertEqual(ui_evidence["target_metric"], "UI")
        self.assertEqual(ui_evidence["target_value"], "A")
        self.assertEqual(report.disposition, REQUIRE_REASSESSMENT)
        self.assertEqual(report.reassessment_metrics, ["UI"])

    def test_removed_temporal_metrics_are_evidence_without_target_mapping(self):
        report = migrate_cvss31_vector(BASE_VECTOR + "/E:H/RL:O/RC:R")

        for metric in ("E", "RL", "RC"):
            item = self.evidence_for(report, metric)[0]
            self.assertEqual(item["status"], NO_DIRECT_EQUIVALENT)
            self.assertIsNone(item["target_metric"])
        self.assertEqual(report.disposition, REQUIRE_REASSESSMENT)
        self.assertEqual(report.reassessment_metrics, ["E", "RL", "RC"])

    def test_direct_and_default_evidence_for_scope_unchanged(self):
        report = migrate_cvss31_vector(BASE_VECTOR)
        scope_items = self.evidence_for(report, "S")

        self.assertEqual(scope_items[0]["status"], DIRECT)
        self.assertEqual(scope_items[0]["target_value"], None)
        self.assertEqual(
            [item["target_metric"] for item in scope_items[1:]], ["SC", "SI", "SA"]
        )
        self.assertTrue(all(item["status"] == DIRECT for item in scope_items[1:]))

    def test_text_entry_deduplicates_and_skips_invalid_vectors(self):
        text = "\n".join(
            [
                "ticket-a " + APPROVED_TICKET,
                "duplicate " + APPROVED_TICKET,
                "ticket-b " + REASSESSED_TICKET,
                "invalid CVSS:3.1/AV:X",
            ]
        )
        reports = migrate_cvss31_vectors_from_text(text)

        self.assertEqual(len(reports), 2)
        self.assertEqual(
            [report.source_vector for report in reports],
            [APPROVED_TICKET, REASSESSED_TICKET],
        )

    def test_text_entry_ignores_sentence_punctuation(self):
        reports = migrate_cvss31_vectors_from_text(
            "old ticket: " + APPROVED_TICKET + ". New owner: " + REASSESSED_TICKET + ";"
        )

        self.assertEqual(
            [report.source_vector for report in reports],
            [APPROVED_TICKET, REASSESSED_TICKET],
        )

    def test_only_cvss31_is_accepted_by_vector_entry(self):
        with self.assertRaises(ValueError):
            migrate_cvss31_vector("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")

    def test_summary_counts_match_evidence(self):
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H/E:X"
        report = migrate_cvss31_vector(vector)
        counts = report.summary()["evidence_status_counts"]

        for status, count in counts.items():
            self.assertEqual(
                count,
                len([item for item in report.evidence if item["status"] == status]),
            )
        self.assertEqual(counts[EXPLICIT_UNDEFINED], 1)
        self.assertEqual(counts[PROVISIONAL], 1)
        self.assertGreater(counts[HISTORICAL_DEFAULT], 0)
        self.assertGreater(counts[DIRECT], 0)


if __name__ == "__main__":
    unittest.main()
