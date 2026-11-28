import json
import sys
import unittest
from os import path

sys.path.insert(0, path.dirname(path.dirname(path.abspath(__file__))))

from cvss import AssessmentReport, CVSS2, CVSS3, CVSS4, ZoneAssessment
from cvss.exceptions import (
    AssessmentDuplicateZoneError,
    AssessmentError,
    AssessmentMissingEvidenceError,
    AssessmentZoneNotFoundError,
)

WD = path.dirname(path.abspath(sys.argv[0]))  # Manage to run script anywhere in the path

BASE_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"

# Two deployments of the same advisory with different environmental metrics.
ZONE_A_VECTOR = (
    BASE_VECTOR
    + "/E:H/RL:O/RC:C/CR:H/IR:H/AR:H/MAV:N/MAC:L/MPR:L/MUI:N/MS:U/MC:H/MI:H/MA:H"
)
ZONE_B_VECTOR = (
    BASE_VECTOR
    + "/E:F/RL:T/RC:C/CR:L/IR:L/AR:M/MAV:A/MAC:H/MPR:H/MUI:R/MS:U/MC:L/MI:L/MA:L"
)


class TestZoneAssessment(unittest.TestCase):
    def test_independent_scores_and_dispositions(self):
        zone_a = ZoneAssessment("zone-a", ZONE_A_VECTOR, "High", {"config": "a-doc"})
        zone_b = ZoneAssessment("zone-b", ZONE_B_VECTOR, "Medium", {"config": "b-doc"})

        self.assertEqual(zone_a.score, CVSS3(ZONE_A_VECTOR).scores()[2])
        self.assertEqual(zone_b.score, CVSS3(ZONE_B_VECTOR).scores()[2])
        self.assertNotEqual(zone_a.score, zone_b.score)
        self.assertEqual(zone_a.severity, "High")
        self.assertEqual(zone_b.severity, "Low")
        self.assertEqual(zone_a.disposition, "expedite")
        self.assertEqual(zone_b.disposition, "schedule")
        self.assertIn("threshold", zone_a.rationale)
        self.assertIn("zone-b", zone_b.rationale)

    def test_missing_environmental_evidence_is_rejected(self):
        with self.assertRaises(AssessmentMissingEvidenceError) as context:
            ZoneAssessment("zone-c", BASE_VECTOR, "High")
        message = str(context.exception)
        self.assertIn("zone-c", message)
        self.assertIn("CR", message)
        self.assertIn("MAV", message)

    def test_explicit_not_defined_is_missing_evidence(self):
        vector = BASE_VECTOR + "/CR:X/IR:X/AR:X/MAV:X/MAC:X/MPR:X/MUI:X/MS:X/MC:X/MI:X/MA:X"
        with self.assertRaises(AssessmentMissingEvidenceError):
            ZoneAssessment("zone-c", vector, "High")

    def test_missing_required_evidence_is_rejected(self):
        with self.assertRaises(AssessmentMissingEvidenceError) as context:
            ZoneAssessment(
                "zone-a",
                ZONE_A_VECTOR,
                "High",
                evidence={"config": "a-doc"},
                required_evidence=("config", "signoff"),
            )
        self.assertIn("signoff", str(context.exception))

    def test_missing_evidence_never_borrowed_from_another_zone(self):
        zone_a = ZoneAssessment("zone-a", ZONE_A_VECTOR, "High", {"config": "a-doc"})
        # A fully documented zone cannot supply evidence for an undocumented one.
        with self.assertRaises(AssessmentMissingEvidenceError):
            ZoneAssessment("zone-b", BASE_VECTOR, "High", evidence={})
        self.assertEqual(zone_a.zone, "zone-a")

    def test_invalid_threshold(self):
        with self.assertRaises(AssessmentError):
            ZoneAssessment("zone-a", ZONE_A_VECTOR, "Urgent")

    def test_with_threshold_preserves_metrics_and_score(self):
        zone_a = ZoneAssessment("zone-a", ZONE_A_VECTOR, "High", {"config": "a-doc"})
        updated = zone_a.with_threshold("Critical")

        self.assertEqual(updated.vector, zone_a.vector)
        self.assertEqual(updated.score, zone_a.score)
        self.assertEqual(updated.severity, zone_a.severity)
        self.assertEqual(updated.threshold, "Critical")
        self.assertEqual(updated.disposition, "schedule")
        self.assertNotEqual(updated.rationale, zone_a.rationale)
        # The original assessment is untouched.
        self.assertEqual(zone_a.threshold, "High")
        self.assertEqual(zone_a.disposition, "expedite")

    def test_snapshot_is_json_serializable(self):
        zone_a = ZoneAssessment("zone-a", ZONE_A_VECTOR, "High", {"config": "a-doc"})
        payload = json.dumps(zone_a.snapshot())
        decoded = json.loads(payload)
        self.assertEqual(decoded["zone"], "zone-a")
        self.assertEqual(decoded["threshold"], "High")
        self.assertEqual(decoded["missing_evidence"], [])

    def test_cvss2_zone_assessment_and_nd_evidence(self):
        vector = "AV:N/AC:L/Au:N/C:P/I:P/A:P/E:H/RL:OF/RC:C/CDP:L/TD:H/CR:H/IR:M/AR:M"
        zone = ZoneAssessment("legacy-a", vector, "High")
        self.assertEqual(zone.generation, 2)
        self.assertEqual(zone.score, CVSS2(vector).scores()[2])

        with self.assertRaises(AssessmentMissingEvidenceError):
            ZoneAssessment("legacy-b", "AV:N/AC:L/Au:N/C:P/I:P/A:P", "High")


class TestAssessmentReport(unittest.TestCase):
    def _build_report(self):
        report = AssessmentReport("ADV-2026-0001")
        zone_a = ZoneAssessment("zone-a", ZONE_A_VECTOR, "High", {"config": "a-doc"})
        zone_b = ZoneAssessment("zone-b", ZONE_B_VECTOR, "Medium", {"config": "b-doc"})
        report.add_zone(zone_a, reason="zone-a assessed")
        report.add_zone(zone_b, reason="zone-b assessed")
        return report, zone_a, zone_b

    def test_report_keeps_partitioned_results_per_version(self):
        report, _, _ = self._build_report()
        self.assertEqual(report.zones(), ["zone-a", "zone-b"])
        self.assertEqual(report.current_version, 3)
        results = report.results()
        self.assertEqual(set(results), {"zone-a", "zone-b"})
        self.assertNotEqual(results["zone-a"]["score"], results["zone-b"]["score"])

    def test_duplicate_zone_is_rejected(self):
        report, _, _ = self._build_report()
        duplicate = ZoneAssessment("zone-a", ZONE_A_VECTOR, "High")
        with self.assertRaises(AssessmentDuplicateZoneError):
            report.add_zone(duplicate)

    def test_unknown_zone_lookup(self):
        report, _, _ = self._build_report()
        with self.assertRaises(AssessmentZoneNotFoundError):
            report.get_zone("zone-zzz")
        with self.assertRaises(AssessmentZoneNotFoundError):
            report.change_threshold("zone-zzz", "Critical")

    def test_changing_one_threshold_keeps_other_zone_identical(self):
        report, _, zone_b = self._build_report()
        before = report.get_zone("zone-b").snapshot()
        zone_a_before = report.get_zone("zone-a").snapshot()

        report.change_threshold("zone-a", "Critical")

        zone_a_after = report.get_zone("zone-a").snapshot()
        zone_b_after = report.get_zone("zone-b").snapshot()

        # Zone B metrics, score, threshold, disposition and rationale stay identical.
        self.assertEqual(zone_b_after, before)
        # Zone A keeps its metrics and score; only threshold-derived fields change.
        self.assertEqual(zone_a_after["vector"], zone_a_before["vector"])
        self.assertEqual(zone_a_after["score"], zone_a_before["score"])
        self.assertEqual(zone_a_after["severity"], zone_a_before["severity"])
        self.assertEqual(zone_a_after["threshold"], "Critical")
        self.assertNotEqual(zone_a_after["disposition"], zone_a_before["disposition"])
        self.assertEqual(zone_b.threshold, "Medium")

    def test_versions_are_immutable_history(self):
        report, _, _ = self._build_report()
        version_before = report.current_version
        historical = report.results(version=2)
        self.assertEqual(historical["zone-a"]["threshold"], "High")

        report.change_threshold("zone-a", "Critical")

        self.assertEqual(report.current_version, version_before + 1)
        # The old snapshot must not be mutated by the later threshold change.
        self.assertEqual(report.results(version=2)["zone-a"]["threshold"], "High")
        self.assertEqual(report.results()["zone-a"]["threshold"], "Critical")

    def test_export_returns_serializable_partitioned_snapshot(self):
        report, _, _ = self._build_report()
        report.change_threshold("zone-a", "Critical")

        exported = report.export()
        decoded = json.loads(json.dumps(exported))
        self.assertEqual(decoded["advisory_id"], "ADV-2026-0001")
        self.assertEqual(decoded["version"], report.current_version)
        self.assertEqual(set(decoded["zones"]), {"zone-a", "zone-b"})
        self.assertEqual(decoded["zones"]["zone-b"]["disposition"], "schedule")

        historical = json.loads(json.dumps(report.export(version=2)))
        self.assertEqual(historical["version"], 2)

    def test_export_rejects_unknown_version(self):
        report, _, _ = self._build_report()
        with self.assertRaises(AssessmentError):
            report.export(version=99)

    def test_cvss4_zone_assessment(self):
        vector = (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:N"
            "/E:A/CR:H/IR:M/AR:L/MAV:N/MAC:L/MAT:P/MPR:N/MUI:N/MVC:H/MVI:H/MVA:H"
            "/MSC:H/MSI:H/MSA:N/S:P/AU:N/R:U/V:C/RE:M/U:Amber"
        )
        zone = ZoneAssessment("zone-4", vector, "High")
        self.assertEqual(zone.generation, 4)
        self.assertEqual(zone.score, CVSS4(vector).scores()[0])
        self.assertIn(zone.disposition, ("schedule", "expedite"))


if __name__ == "__main__":
    unittest.main()
