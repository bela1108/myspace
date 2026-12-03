"""证据等级判定引擎的确定性单元测试。"""

from __future__ import annotations

import unittest

from provenance_review.fingerprints import finding_id
from provenance_review.grading import OccurrenceCheck
from provenance_review.grading import PathCheck
from provenance_review.grading import SupplementCheck
from provenance_review.grading import evaluate_case
from provenance_review.models import CASE_SCHEMA
from provenance_review.models import BuildInput
from provenance_review.models import BuildLink
from provenance_review.models import CaseRecord
from provenance_review.models import FilePin
from provenance_review.models import HistoricalLead
from provenance_review.models import Occurrence
from provenance_review.models import ROLE_ARTIFACT
from provenance_review.models import ROLE_SOURCE
from provenance_review.models import STATE_MISSING
from provenance_review.models import STATE_RESCAN_CONFIRMED
from provenance_review.models import Supplement


HASH = "a" * 40
AWS_TYPE = "AWS Access Key"


def make_occurrence(occurrence_id, path, role, *, state=None):
    return Occurrence(
        occurrence_id=occurrence_id,
        detector_type=AWS_TYPE,
        hashed_secret=HASH,
        path=path,
        line_number=1,
        origin="baseline:test",
        role=role,
        verify_state=state,
    )


def make_case(occurrences, links=None, leads=None, supplements=None, pins=None):
    return CaseRecord(
        case_id="T-CASE",
        title="单元测试案件",
        schema_version=CASE_SCHEMA,
        created_at="2026-12-03T00:00:00Z",
        updated_at="2026-12-03T00:00:00Z",
        workspace_root="/tmp/root",
        manifest_path="build_manifest.json",
        manifest_id="M1",
        baseline_refs=["b.json"],
        lead_refs=[],
        pins=pins or {},
        links=links or [],
        leads=leads or [],
        occurrences=occurrences,
        supplements=supplements or [],
    )


def confirmed_check(occurrence_id, path, *, exists=True, matches=True):
    return OccurrenceCheck(
        occurrence_id=occurrence_id,
        state=STATE_RESCAN_CONFIRMED if exists else STATE_MISSING,
        detail="ok",
        rescan_matched=exists,
        hash_matches_pin=matches if exists else None,
        current_sha256="c" * 64 if exists else None,
    )


def node_check(path, *, exists=True, matches=True, recorded="r" * 64):
    return PathCheck(
        path=path,
        exists=exists,
        sha256="c" * 64 if exists else None,
        size=10 if exists else None,
        recorded_sha256=recorded,
        matches_recorded=matches if exists else None,
    )


def chain_link():
    return BuildLink(
        artifact_id="ART-1",
        path="dist/bundle.js",
        kind="release_bundle",
        build_step="bundle",
        sha256="b" * 64,
        size=10,
        inputs=[BuildInput(path="src/config.py", role="source", sha256="a" * 64)],
    )


class GradingTests(unittest.TestCase):
    def test_l4_when_multi_source_chain_fully_live(self):
        case = make_case(
            [
                make_occurrence("OCC-SRC", "src/config.py", ROLE_SOURCE),
                make_occurrence("OCC-ART", "dist/bundle.js", ROLE_ARTIFACT),
            ],
            links=[chain_link()],
            pins={
                "src/config.py": FilePin("src/config.py", "a" * 64, 10, "t"),
                "dist/bundle.js": FilePin("dist/bundle.js", "b" * 64, 10, "t"),
            },
        )
        evaluation = evaluate_case(
            case,
            [confirmed_check("OCC-SRC", "src/config.py"),
             confirmed_check("OCC-ART", "dist/bundle.js")],
            [node_check("src/config.py", recorded="a" * 64),
             node_check("dist/bundle.js", recorded="b" * 64)],
            [],
        )
        self.assertEqual(len(evaluation.findings), 1)
        finding = evaluation.findings[0]
        self.assertEqual(finding.grade, "L4")
        self.assertTrue(finding.multi_source)
        self.assertTrue(finding.live_verified)
        self.assertEqual(evaluation.gaps, [])

    def test_l3_after_source_path_invalidated(self):
        case = make_case(
            [
                make_occurrence("OCC-SRC", "src/config.py", ROLE_SOURCE),
                make_occurrence("OCC-ART", "dist/bundle.js", ROLE_ARTIFACT),
            ],
            links=[chain_link()],
            pins={
                "src/config.py": FilePin("src/config.py", "a" * 64, 10, "t"),
                "dist/bundle.js": FilePin("dist/bundle.js", "b" * 64, 10, "t"),
            },
        )
        evaluation = evaluate_case(
            case,
            [
                confirmed_check("OCC-SRC", "src/config.py", exists=False),
                confirmed_check("OCC-ART", "dist/bundle.js"),
            ],
            [
                node_check("src/config.py", exists=False, recorded="a" * 64),
                node_check("dist/bundle.js", recorded="b" * 64),
            ],
            [],
        )
        finding = evaluation.findings[0]
        self.assertEqual(finding.grade, "L3")
        self.assertIn("source_path_unavailable", finding.gap_codes)
        self.assertTrue(finding.live_verified)
        self.assertTrue(
            any(g.code == "source_path_unavailable" for g in evaluation.gaps)
        )

    def test_l1_for_unmapped_chain_and_supplement_upgrades_to_l2(self):
        fid = finding_id(AWS_TYPE, HASH)
        case = make_case(
            [make_occurrence("OCC-ART", "dist/legacy.txt", ROLE_ARTIFACT)],
            links=[
                BuildLink(
                    artifact_id="ART-3",
                    path="dist/legacy.txt",
                    kind="legacy_hotfix",
                    build_step="unknown",
                    sha256="d" * 64,
                    inputs=[],
                )
            ],
            pins={"dist/legacy.txt": FilePin("dist/legacy.txt", "d" * 64, 10, "t")},
        )
        checks = [confirmed_check("OCC-ART", "dist/legacy.txt")]
        path_checks = [node_check("dist/legacy.txt", recorded="d" * 64)]

        evaluation = evaluate_case(case, checks, path_checks, [])
        self.assertEqual(evaluation.findings[0].grade, "L1")
        self.assertIn("chain_input_unmapped", evaluation.findings[0].gap_codes)

        supplement = Supplement(
            supplement_id="SUP-001",
            target_type="finding",
            target_id=fid,
            kind="build_chain_attestation",
            title="补录构建链",
            material_path="mat/att.json",
            sha256="e" * 64,
            size=10,
            provided_by="tester",
            provided_at="2026-12-03T00:00:00Z",
            attests_chain=True,
        )
        case.supplements.append(supplement)
        sup_checks = [
            SupplementCheck(
                supplement_id="SUP-001",
                state="verified",
                material_present=True,
                digest_matches=True,
                detail="ok",
            )
        ]
        evaluation2 = evaluate_case(case, checks, path_checks, sup_checks)
        finding2 = evaluation2.findings[0]
        self.assertEqual(finding2.grade, "L2")
        self.assertIn("SUP-001", finding2.supplement_ids)
        gap = next(g for g in evaluation2.gaps if g.code == "chain_input_unmapped")
        self.assertEqual(gap.status, "supplemented")
        self.assertIn("SUP-001", gap.supplement_ids)

    def test_unlisted_artifact_path_is_gap(self):
        case = make_case(
            [make_occurrence("OCC-X", "dist/mystery.bin", ROLE_ARTIFACT)],
            links=[],
        )
        evaluation = evaluate_case(
            case,
            [confirmed_check("OCC-X", "dist/mystery.bin")],
            [node_check("dist/mystery.bin", recorded=None)],
            [],
        )
        self.assertEqual(evaluation.findings[0].grade, "L1")
        self.assertIn("missing_manifest_entry", evaluation.findings[0].gap_codes)

    def test_unmatched_lead_is_l0(self):
        case = make_case(
            [],
            leads=[
                HistoricalLead(
                    lead_id="LEAD-X",
                    case_ref="C",
                    received_at="t",
                    reporter="r",
                    summary="只有文字线索",
                    original_path="src/old.py",
                    current_path="dist/generated/x.json",
                )
            ],
        )
        evaluation = evaluate_case(case, [], [], [])
        self.assertEqual(len(evaluation.findings), 1)
        self.assertEqual(evaluation.findings[0].grade, "L0")
        self.assertIn("lead_unmatched", evaluation.findings[0].gap_codes)

    def test_failed_supplement_verification_keeps_l1(self):
        fid = finding_id(AWS_TYPE, HASH)
        case = make_case(
            [make_occurrence("OCC-ART", "dist/legacy.txt", ROLE_ARTIFACT)],
            links=[
                BuildLink(
                    artifact_id="ART-3", path="dist/legacy.txt", kind="k",
                    build_step="?", inputs=[],
                )
            ],
        )
        case.supplements.append(
            Supplement(
                supplement_id="SUP-002", target_type="finding", target_id=fid,
                kind="att", title="t", material_path="mat/missing.json",
                sha256="e" * 64, size=None, provided_by="t",
                provided_at="t", attests_chain=True,
            )
        )
        evaluation = evaluate_case(
            case,
            [confirmed_check("OCC-ART", "dist/legacy.txt")],
            [node_check("dist/legacy.txt", recorded=None)],
            [SupplementCheck(
                supplement_id="SUP-002", state="recorded_only",
                material_present=False, digest_matches=None, detail="missing",
            )],
        )
        self.assertEqual(evaluation.findings[0].grade, "L1")
        self.assertEqual(evaluation.findings[0].supplement_ids, [])


if __name__ == "__main__":
    unittest.main()
