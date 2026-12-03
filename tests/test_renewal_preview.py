# Copyright 2026 python-tuf contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Tests for the offline role renewal preview planner.

The tests use a fixed clock and deterministic synthetic Ed25519 fixture
signers (shared with the examples/renewal_preview rehearsal script) and
cover the three verdicts (READY / PENDING_APPROVAL / INVALID), the
parent/child delegation graph, signature-version coverage, no-rollback time
constraints, the repository-layer adapter and reproducibility.
"""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from tuf.api.metadata import (
    DelegatedRole,
    Delegations,
    Metadata,
    Root,
    Targets,
)
from tuf.repository import Repository
from tuf.repository.renewal_preview import (
    CODE_APPROVAL_MISSING,
    CODE_DELEGATION_NOT_FOUND,
    CODE_EXPIRY_ROLLBACK,
    CODE_ONCALL_SPAN_EXCEEDED,
    CODE_SIGNATURE_VERIFICATION_FAILED,
    CODE_UNEXPECTED_SIGNER,
    CODE_VERSION_ROLLBACK,
    VERDICT_INVALID,
    VERDICT_PENDING_APPROVAL,
    VERDICT_READY,
    Approval,
    RenewalGraph,
    RenewalPolicy,
    RenewalPreviewReport,
    RenewalRequest,
    preview_renewals,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO_PATH = (
    REPO_ROOT / "examples" / "renewal_preview" / "renewal_preview_demo.py"
)

SPEC = importlib.util.spec_from_file_location("renewal_preview_demo", DEMO_PATH)
assert SPEC is not None and SPEC.loader is not None
demo = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(demo)

CLOCK = datetime(2026, 12, 4, 0, 0, 0, tzinfo=UTC)


class MemoryRepository(Repository):
    """Minimal in-memory Repository for the repository adapter test."""

    def __init__(self, metadata: dict[str, Metadata]) -> None:
        self._store = dict(metadata)

    def open(self, role: str) -> Metadata:
        return self._store[role]

    def close(self, role: str, md: Metadata) -> None:
        self._store[role] = md


class SimpleFixture:
    """root -> targets -> child graph with deterministic fixture signers."""

    def __init__(
        self,
        *,
        child_expires: datetime | None = None,
        corrupt_child: bool = False,
        stray_signature: bool = False,
    ) -> None:
        self.signers = {
            "root": demo.fixture_signer("unit-root"),
            "targets": demo.fixture_signer("unit-targets"),
            "child": demo.fixture_signer("unit-child"),
            "intruder": demo.fixture_signer("unit-intruder"),
        }

        root_signed = Root(version=1, expires=CLOCK + timedelta(days=400))
        root_signed.add_key(self.signers["root"].public_key, "root")
        root_signed.add_key(self.signers["targets"].public_key, "targets")
        self.root_md = demo.sign_metadata(root_signed, self.signers["root"])

        child_key = self.signers["child"].public_key
        targets_signed = Targets(
            version=1,
            expires=CLOCK + timedelta(days=100),
            delegations=Delegations(
                keys={child_key.keyid: child_key},
                roles={
                    "child": DelegatedRole(
                        name="child",
                        keyids=[child_key.keyid],
                        threshold=1,
                        terminating=False,
                        paths=["child/*"],
                    )
                },
            ),
        )
        self.targets_md = demo.sign_metadata(
            targets_signed, self.signers["targets"]
        )

        expires = (
            child_expires
            if child_expires is not None
            else CLOCK + timedelta(days=7)
        )
        self.child_md = demo.sign_metadata(
            Targets(version=1, expires=expires), self.signers["child"]
        )
        if corrupt_child:
            demo.corrupt_signature(self.child_md, child_key.keyid)
        if stray_signature:
            intruder_keyid = self.signers["intruder"].public_key.keyid
            self.child_md.signatures[intruder_keyid] = self.signers[
                "intruder"
            ].sign(self.child_md.signed_bytes)

        self.graph = RenewalGraph(
            {
                "root": self.root_md,
                "targets": self.targets_md,
                "child": self.child_md,
            }
        )

    def preview(
        self,
        request: RenewalRequest,
        *,
        policy: RenewalPolicy | None = None,
        with_signer: bool = True,
    ) -> RenewalPreviewReport:
        signers = {"child": [self.signers["child"]]} if with_signer else None
        return preview_renewals(
            self.graph,
            [request],
            policy or RenewalPolicy(),
            clock=CLOCK,
            actor="oncall",
            signers=signers,
        )


class TestRenewalPreview(unittest.TestCase):
    """Classification and checking behavior of the renewal planner."""

    def test_ready_role_has_verified_signed_draft(self) -> None:
        fixture = SimpleFixture()
        request = RenewalRequest(
            role="child",
            renew_for=timedelta(days=21),
            approvals=[Approval(approver="oncall", ticket="T-READY-1")],
        )
        preview = fixture.preview(request).roles[0]

        self.assertEqual(preview.verdict, VERDICT_READY)
        self.assertEqual(preview.parent, "targets")
        self.assertEqual(preview.delegation_chain, ["root", "targets", "child"])
        self.assertEqual(
            (preview.current_version, preview.proposed_version), (1, 2)
        )
        self.assertEqual(preview.proposed_expires, "2026-12-25T00:00:00Z")
        self.assertTrue(preview.draft_signed)
        self.assertTrue(preview.draft_verified)
        self.assertEqual(preview.draft_signature_keyids, ["unit-child"])

        assert preview.draft is not None
        fixture.targets_md.signed.verify_delegate(
            "child", preview.draft.signed_bytes, preview.draft.signatures
        )

    def test_report_json_summary(self) -> None:
        fixture = SimpleFixture()
        request = RenewalRequest(
            role="child",
            renew_for=timedelta(days=21),
            approvals=[Approval(approver="oncall", ticket="T-READY-2")],
        )
        report = fixture.preview(request)
        data = json.loads(report.to_json())
        self.assertEqual(
            data["summary"],
            {"total": 1, "ready": 1, "pending_approval": 0, "invalid": 0},
        )
        self.assertEqual(data["clock"], "2026-12-04T00:00:00Z")

    def test_pending_approval_when_span_exceeds_oncall_cap(self) -> None:
        fixture = SimpleFixture()
        request = RenewalRequest(
            role="child",
            renew_for=timedelta(days=60),
            approvals=[Approval(approver="oncall", ticket="T-PENDING-1")],
        )
        policy = RenewalPolicy(oncall_max_span=timedelta(days=30))
        preview = fixture.preview(request, policy=policy).roles[0]

        self.assertEqual(preview.verdict, VERDICT_PENDING_APPROVAL)
        codes = [issue.code for issue in preview.issues]
        self.assertIn(CODE_APPROVAL_MISSING, codes)
        self.assertIn(CODE_ONCALL_SPAN_EXCEEDED, codes)
        self.assertEqual(
            preview.approval_summary["missing_approvers"], ["maintainer"]
        )
        self.assertFalse(preview.draft_signed)
        self.assertIsNotNone(preview.draft)
        object_errors = [
            issue
            for issue in preview.issues
            if issue.category == "object" and issue.severity == "error"
        ]
        self.assertEqual(object_errors, [])

    def test_escalated_maintainer_approval_makes_role_ready(self) -> None:
        fixture = SimpleFixture()
        request = RenewalRequest(
            role="child",
            renew_for=timedelta(days=60),
            approvals=[
                Approval(approver="oncall", ticket="T-ESC-1"),
                Approval(approver="maintainer", ticket="T-ESC-2"),
            ],
        )
        preview = fixture.preview(request).roles[0]

        self.assertEqual(preview.verdict, VERDICT_READY)
        self.assertTrue(preview.approval_summary["complete"])
        self.assertTrue(preview.draft_verified)

    def test_missing_approval_records_is_pending(self) -> None:
        fixture = SimpleFixture()
        request = RenewalRequest(role="child", renew_for=timedelta(days=10))
        preview = fixture.preview(request, with_signer=False).roles[0]

        self.assertEqual(preview.verdict, VERDICT_PENDING_APPROVAL)
        self.assertIn(
            CODE_APPROVAL_MISSING, [issue.code for issue in preview.issues]
        )

    def test_version_rollback_is_concretely_invalid(self) -> None:
        fixture = SimpleFixture()
        request = RenewalRequest(
            role="child",
            renew_for=timedelta(days=10),
            approvals=[Approval(approver="oncall", ticket="T-VER-1")],
            requested_version=1,
        )
        preview = fixture.preview(request).roles[0]

        self.assertEqual(preview.verdict, VERDICT_INVALID)
        self.assertIn(
            CODE_VERSION_ROLLBACK, [issue.code for issue in preview.issues]
        )
        self.assertIsNone(preview.draft)

    def test_expiry_rollback_is_concretely_invalid(self) -> None:
        fixture = SimpleFixture(child_expires=CLOCK + timedelta(days=100))
        request = RenewalRequest(
            role="child",
            renew_for=timedelta(days=5),
            approvals=[Approval(approver="oncall", ticket="T-EXP-1")],
        )
        preview = fixture.preview(request).roles[0]

        self.assertEqual(preview.verdict, VERDICT_INVALID)
        self.assertIn(
            CODE_EXPIRY_ROLLBACK, [issue.code for issue in preview.issues]
        )

    def test_role_without_parent_delegation_is_invalid(self) -> None:
        fixture = SimpleFixture()
        orphan_md = demo.sign_metadata(
            Targets(version=1, expires=CLOCK + timedelta(days=10)),
            fixture.signers["child"],
        )
        graph = RenewalGraph({**fixture.graph.metadata, "orphan": orphan_md})
        request = RenewalRequest(
            role="orphan",
            renew_for=timedelta(days=10),
            approvals=[Approval(approver="oncall", ticket="T-ORPHAN-1")],
        )
        preview = preview_renewals(graph, [request], clock=CLOCK).roles[0]

        self.assertEqual(preview.verdict, VERDICT_INVALID)
        self.assertIn(
            CODE_DELEGATION_NOT_FOUND, [i.code for i in preview.issues]
        )

    def test_tampered_signature_is_concretely_invalid(self) -> None:
        fixture = SimpleFixture(corrupt_child=True)
        request = RenewalRequest(
            role="child",
            renew_for=timedelta(days=10),
            approvals=[Approval(approver="oncall", ticket="T-TAMPER-1")],
        )
        preview = fixture.preview(request).roles[0]

        self.assertEqual(preview.verdict, VERDICT_INVALID)
        codes = [issue.code for issue in preview.issues]
        self.assertIn(CODE_SIGNATURE_VERIFICATION_FAILED, codes)
        coverage = next(
            row
            for row in preview.signature_coverage
            if row.keyid == "unit-child"
        )
        self.assertFalse(coverage.verifies)
        self.assertEqual(coverage.covers_version, 1)

    def test_unauthorized_signer_is_warning_not_blocker(self) -> None:
        fixture = SimpleFixture(stray_signature=True)
        request = RenewalRequest(
            role="child",
            renew_for=timedelta(days=10),
            approvals=[Approval(approver="oncall", ticket="T-STRAY-1")],
        )
        preview = fixture.preview(request).roles[0]

        self.assertEqual(preview.verdict, VERDICT_READY)
        self.assertIn(CODE_UNEXPECTED_SIGNER, [i.code for i in preview.issues])
        self.assertTrue(
            any(not row.authorized for row in preview.signature_coverage)
        )

    def test_repository_layer_adapter(self) -> None:
        fixture = SimpleFixture()
        repository = MemoryRepository(fixture.graph.metadata)
        graph = RenewalGraph.from_repository(
            repository, ["root", "targets", "child"]
        )
        request = RenewalRequest(
            role="child",
            renew_for=timedelta(days=10),
            approvals=[Approval(approver="oncall", ticket="T-REPO-1")],
        )
        report = preview_renewals(
            graph,
            [request],
            clock=CLOCK,
            signers={"child": [fixture.signers["child"]]},
        )
        preview = report.roles[0]

        self.assertEqual(preview.verdict, VERDICT_READY)
        self.assertEqual(preview.delegation_chain, ["root", "targets", "child"])
        self.assertTrue(preview.draft_verified)

    def test_fixed_clock_and_fixtures_are_deterministic(self) -> None:
        fixture = SimpleFixture()
        request = RenewalRequest(
            role="child",
            renew_for=timedelta(days=21),
            approvals=[Approval(approver="oncall", ticket="T-DETERM-1")],
        )
        signers = {"child": [fixture.signers["child"]]}
        first = preview_renewals(
            fixture.graph, [request], clock=CLOCK, signers=signers
        )
        second = preview_renewals(
            fixture.graph, [request], clock=CLOCK, signers=signers
        )

        self.assertEqual(first.to_json(), second.to_json())
        assert first.roles[0].draft is not None
        assert second.roles[0].draft is not None
        self.assertEqual(
            first.roles[0].draft.to_bytes(),
            second.roles[0].draft.to_bytes(),
        )

    def test_policy_rejects_non_positive_span(self) -> None:
        with self.assertRaises(ValueError):
            RenewalPolicy(oncall_max_span=timedelta(0))

    def test_demo_rehearsal_writes_review_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "renewal-preview"
            rc = demo.run(out_dir)
            self.assertEqual(rc, 0)

            report_path = out_dir / "report" / "renewal-preview-report.json"
            self.assertTrue(report_path.is_file())
            data = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(
                data["summary"],
                {"total": 3, "ready": 1, "pending_approval": 1, "invalid": 1},
            )
            by_role = {role["role"]: role for role in data["roles"]}
            self.assertEqual(by_role["catalog"]["verdict"], VERDICT_READY)
            self.assertEqual(
                by_role["infra"]["verdict"], VERDICT_PENDING_APPROVAL
            )
            self.assertEqual(by_role["legacy"]["verdict"], VERDICT_INVALID)
            self.assertIn(
                CODE_APPROVAL_MISSING,
                {issue["code"] for issue in by_role["infra"]["issues"]},
            )
            self.assertIn(
                CODE_SIGNATURE_VERIFICATION_FAILED,
                {issue["code"] for issue in by_role["legacy"]["issues"]},
            )

            markdown = (out_dir / "RENEWAL_PREVIEW.md").read_text(
                encoding="utf-8"
            )
            self.assertIn("审批待办", markdown)
            self.assertIn("APPROVAL_MISSING", markdown)
            self.assertTrue(
                (out_dir / "drafts" / "catalog.renewed.json").is_file()
            )
            self.assertTrue(
                (out_dir / "drafts" / "infra.renewed.draft.json").is_file()
            )
            self.assertFalse(
                (out_dir / "drafts" / "legacy.renewed.json").exists()
            )

            ops_md = Metadata.from_file(str(out_dir / "metadata" / "ops.json"))
            catalog_draft = Metadata.from_file(
                str(out_dir / "drafts" / "catalog.renewed.json")
            )
            ops_md.signed.verify_delegate(
                "catalog",
                catalog_draft.signed_bytes,
                catalog_draft.signatures,
            )

    def test_shipped_repository_fixture_chain_and_signatures(self) -> None:
        fixture_dir = (
            REPO_ROOT / "tests" / "repository_data" / "repository" / "metadata"
        )
        graph = RenewalGraph.from_directory(
            fixture_dir, roles=["root", "targets", "role1", "role2"]
        )

        self.assertEqual(
            graph.delegation_chain("role2"),
            ["root", "targets", "role1", "role2"],
        )
        preview = preview_renewals(
            graph,
            [
                RenewalRequest(
                    role="role2",
                    renew_for=timedelta(days=60),
                    approvals=[
                        Approval(approver="oncall", ticket="FIXTURE-ONCALL"),
                        Approval(approver="maintainer", ticket="FIXTURE-MAINT"),
                    ],
                )
            ],
            RenewalPolicy(),
            clock=datetime(2029, 12, 1, tzinfo=UTC),
        ).roles[0]

        self.assertEqual(preview.verdict, VERDICT_READY)
        self.assertTrue(preview.current_threshold_met)
        self.assertTrue(
            all(
                row.verifies is True
                for row in preview.signature_coverage
                if row.authorized and row.signature_present
            )
        )


if __name__ == "__main__":
    unittest.main()
