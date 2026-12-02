import datetime as dt
import json
import unittest
from zoneinfo import ZoneInfo

from unpaddedbase64 import encode_base64

from signedjson.key import decode_signing_key_base64, get_verify_key
from signedjson.sign import sign_json

from batchverify import (
    CHECK_BUSINESS_DEADLINE,
    CHECK_PLAN_VERSION,
    CHECK_ROLE_SCOPE,
    CHECK_TRUSTED_SIGNATURE,
    STATUS_SUPERSEDED,
    STATUS_VALID,
    BatchPlan,
    DutyWindow,
    EvidenceStore,
    FakeClock,
    PlanItem,
    RoleGrant,
    TrustedKeyWindow,
    VerificationContext,
    apply_plan_revision,
    build_receipt,
)

TZ = ZoneInfo("Asia/Shanghai")
BATCH_ID = "B-2026-12-03"
PLAN_VERSION = 7

SUPERVISOR = "op.chen"
OBSERVER = "op.lee"

# Fixed 32-byte seeds keep the Ed25519 keys (and their signatures)
# deterministic across runs.
SUPERVISOR_SEED = bytes([7]) * 32
OBSERVER_SEED = bytes([9]) * 32
STRANGER_SEED = bytes([3]) * 32

KEY_VERSION = "2026H2"
KEY_ID = "ed25519:" + KEY_VERSION

SIGNED_AT = dt.datetime(2026, 12, 3, 20, 0, 0, tzinfo=TZ)
NOW = dt.datetime(2026, 12, 3, 21, 0, 0, tzinfo=TZ)

KEY_VALID_FROM = dt.datetime(2026, 12, 1, 0, 0, 0, tzinfo=TZ)
KEY_VALID_UNTIL = dt.datetime(2026, 12, 4, 0, 0, 0, tzinfo=TZ)

# Duty window crosses local midnight: 22:00 -> next day 06:00.
DUTY_START = dt.datetime(2026, 12, 3, 22, 0, 0, tzinfo=TZ)
DUTY_END = dt.datetime(2026, 12, 4, 6, 0, 0, tzinfo=TZ)


def local(day, hour, minute=0, second=0):
    return dt.datetime(2026, 12, day, hour, minute, second, tzinfo=TZ)


def make_signing_key(seed, version=KEY_VERSION):
    return decode_signing_key_base64("ed25519", version, encode_base64(seed))


def make_plan():
    return BatchPlan(
        batch_id=BATCH_ID,
        plan_version=PLAN_VERSION,
        items=(
            PlanItem("settle-001", local(4, 0, 30), local(4, 2, 0)),
            # Planned exactly at the deadline: still allowed.
            PlanItem("settle-002", local(4, 1, 0), local(4, 1, 0)),
            # Planned one second past the deadline: rejected.
            PlanItem("settle-003", local(4, 3, 0), local(4, 2, 59, 59)),
            # One second before the duty window opens: out of scope.
            PlanItem("edge-early", local(3, 21, 59, 59), local(4, 0, 0)),
            # One second before the duty window closes: in scope.
            PlanItem("edge-late", local(4, 5, 59, 59), local(4, 6, 30)),
        ),
    )


class ApprovalTestCase(unittest.TestCase):
    def setUp(self):
        self.plan = make_plan()
        self.clock = FakeClock(NOW)
        self.supervisor_key = make_signing_key(SUPERVISOR_SEED)
        self.observer_key = make_signing_key(OBSERVER_SEED)
        self.context = self.make_context(self.plan)

    def make_context(self, plan, key_valid_until=KEY_VALID_UNTIL):
        trusted_keys = (
            TrustedKeyWindow(
                SUPERVISOR,
                get_verify_key(self.supervisor_key),
                KEY_VALID_FROM,
                key_valid_until,
            ),
            TrustedKeyWindow(
                OBSERVER,
                get_verify_key(self.observer_key),
                KEY_VALID_FROM,
                key_valid_until,
            ),
        )
        role_grants = (
            RoleGrant(
                SUPERVISOR,
                "supervisor",
                (DutyWindow(DUTY_START, DUTY_END),),
            ),
            # A trusted key alone is not enough: op.lee is not a supervisor.
            RoleGrant(OBSERVER, "viewer"),
        )
        return VerificationContext(
            plan, trusted_keys, role_grants, self.clock.now, TZ
        )

    def make_approval(self, item_id, signing_key=None, entity=SUPERVISOR, **overrides):
        plan_item = self.plan.item(item_id)
        doc = {
            "type": "trade-batch-approval",
            "batch_id": BATCH_ID,
            "plan_version": PLAN_VERSION,
            "item_id": item_id,
            "decision": "approve",
            "planned_publish_at": plan_item.planned_publish_at.isoformat(),
            "signed_at": SIGNED_AT.isoformat(),
        }
        doc.update(overrides)
        if signing_key is None:
            signing_key = self.supervisor_key
        return sign_json(doc, entity, signing_key)


class TrustedSignatureTests(ApprovalTestCase):
    def test_valid_approval_passes_every_check(self):
        report = self.context.verify_approval(self.make_approval("settle-001"))
        self.assertTrue(report.ok, [c.detail for c in report.checks])
        self.assertEqual(report.authenticated_entity, SUPERVISOR)
        self.assertEqual(report.authenticated_key_id, KEY_ID)

    def test_pinned_ed25519_signature(self):
        approval = self.make_approval("settle-001")
        self.assertEqual(
            approval["signatures"][SUPERVISOR][KEY_ID],
            PINNED_SIGNATURE_SETTLE_001,
        )

    def test_untrusted_key_fails_signature_check_only(self):
        approval = self.make_approval(
            "settle-001", signing_key=make_signing_key(STRANGER_SEED), entity="op.eve"
        )
        report = self.context.verify_approval(approval)
        self.assertFalse(report.ok)
        self.assertFalse(report.check(CHECK_TRUSTED_SIGNATURE).passed)
        self.assertFalse(report.check(CHECK_ROLE_SCOPE).passed)
        # The remaining checks are evaluated independently.
        self.assertTrue(report.check(CHECK_PLAN_VERSION).passed)
        self.assertTrue(report.check(CHECK_BUSINESS_DEADLINE).passed)

    def test_trusted_key_without_supervisor_role(self):
        report = self.context.verify_approval(
            self.make_approval("settle-001", signing_key=self.observer_key, entity=OBSERVER)
        )
        self.assertFalse(report.ok)
        self.assertTrue(report.check(CHECK_TRUSTED_SIGNATURE).passed)
        self.assertFalse(report.check(CHECK_ROLE_SCOPE).passed)

    def test_key_validity_window_boundary(self):
        # Key trusted until exactly signed_at: the window no longer covers it.
        context = self.make_context(self.plan, key_valid_until=SIGNED_AT)
        report = context.verify_approval(self.make_approval("settle-001"))
        self.assertFalse(report.check(CHECK_TRUSTED_SIGNATURE).passed)

        # One second later and the same signature is trusted again.
        context = self.make_context(
            self.plan, key_valid_until=SIGNED_AT + dt.timedelta(seconds=1)
        )
        report = context.verify_approval(self.make_approval("settle-001"))
        self.assertTrue(report.check(CHECK_TRUSTED_SIGNATURE).passed)

    def test_signed_at_in_the_future_is_rejected(self):
        future = (NOW + dt.timedelta(hours=1)).isoformat()
        report = self.context.verify_approval(
            self.make_approval("settle-001", signed_at=future)
        )
        self.assertFalse(report.check(CHECK_TRUSTED_SIGNATURE).passed)
        self.assertIn("future", report.check(CHECK_TRUSTED_SIGNATURE).detail)


class DutyWindowBoundaryTests(ApprovalTestCase):
    def test_one_second_before_duty_window_is_out_of_scope(self):
        report = self.context.verify_approval(self.make_approval("edge-early"))
        self.assertFalse(report.check(CHECK_ROLE_SCOPE).passed)

    def test_one_second_before_duty_window_end_is_in_scope(self):
        report = self.context.verify_approval(self.make_approval("edge-late"))
        self.assertTrue(report.ok, [c.detail for c in report.checks])

    def test_utc_instant_matches_local_duty_window(self):
        # 2026-12-03T21:59:59Z is the same instant as the local 05:59:59+08:00
        # planned publish time of edge-late, so it must behave identically.
        approval = self.make_approval(
            "edge-late", planned_publish_at="2026-12-03T21:59:59Z"
        )
        self.assertEqual(
            approval["signatures"][SUPERVISOR][KEY_ID],
            PINNED_SIGNATURE_EDGE_LATE_UTC,
        )
        report = self.context.verify_approval(approval)
        self.assertTrue(report.ok, [c.detail for c in report.checks])

    def test_naive_timestamp_is_read_as_local_time(self):
        approval = self.make_approval(
            "edge-late", planned_publish_at="2026-12-04T05:59:59"
        )
        self.assertEqual(
            approval["signatures"][SUPERVISOR][KEY_ID],
            PINNED_SIGNATURE_EDGE_LATE_NAIVE,
        )
        report = self.context.verify_approval(approval)
        self.assertTrue(report.ok, [c.detail for c in report.checks])


class PlanAndDeadlineTests(ApprovalTestCase):
    def test_plan_version_mismatch(self):
        report = self.context.verify_approval(
            self.make_approval("settle-001", plan_version=PLAN_VERSION - 1)
        )
        self.assertFalse(report.check(CHECK_PLAN_VERSION).passed)

    def test_planned_time_must_match_current_plan(self):
        drifted = (local(4, 0, 30) + dt.timedelta(minutes=5)).isoformat()
        report = self.context.verify_approval(
            self.make_approval("settle-001", planned_publish_at=drifted)
        )
        self.assertFalse(report.check(CHECK_PLAN_VERSION).passed)

    def test_deadline_boundary_is_inclusive(self):
        report = self.context.verify_approval(self.make_approval("settle-002"))
        self.assertTrue(report.check(CHECK_BUSINESS_DEADLINE).passed)

    def test_one_second_past_deadline_is_rejected(self):
        report = self.context.verify_approval(self.make_approval("settle-003"))
        self.assertFalse(report.check(CHECK_BUSINESS_DEADLINE).passed)
        # Other checks still ran.
        self.assertTrue(report.check(CHECK_TRUSTED_SIGNATURE).passed)


class RevisionTests(ApprovalTestCase):
    def setUp(self):
        super().setUp()
        self.old_plan = BatchPlan(
            batch_id="B-rev",
            plan_version=1,
            items=(
                PlanItem("item-a", local(4, 0, 30), local(4, 2, 0)),
                PlanItem("item-b", local(4, 1, 0), local(4, 2, 0)),
                PlanItem("item-c", local(4, 1, 30), local(4, 2, 0)),
            ),
        )
        self.new_plan = BatchPlan(
            batch_id="B-rev",
            plan_version=2,
            items=(
                # item-a: publish time moved; item-b: untouched; item-c: dropped.
                PlanItem("item-a", local(4, 0, 45), local(4, 2, 0)),
                PlanItem("item-b", local(4, 1, 0), local(4, 2, 0)),
            ),
        )

    def record_approvals(self, plan):
        context = self.make_context(plan)
        store = EvidenceStore(self.clock.now)
        records = {}
        for plan_item in plan.items:
            doc = {
                "type": "trade-batch-approval",
                "batch_id": plan.batch_id,
                "plan_version": plan.plan_version,
                "item_id": plan_item.item_id,
                "decision": "approve",
                "planned_publish_at": plan_item.planned_publish_at.isoformat(),
                "signed_at": SIGNED_AT.isoformat(),
            }
            signed = sign_json(doc, SUPERVISOR, self.supervisor_key)
            report = context.verify_approval(signed)
            self.assertTrue(report.ok, [c.detail for c in report.checks])
            records[plan_item.item_id] = store.record(signed, report)
        return store, records

    def test_only_affected_approvals_need_review(self):
        store, records = self.record_approvals(self.old_plan)
        summary = apply_plan_revision(store, self.old_plan, self.new_plan)

        self.assertEqual(summary.affected_item_ids, frozenset({"item-a", "item-c"}))
        self.assertEqual(
            summary.carried_over_evidence_ids,
            (records["item-b"].evidence_id,),
        )
        self.assertEqual(
            set(summary.superseded_evidence_ids),
            {records["item-a"].evidence_id, records["item-c"].evidence_id},
        )

        # Unaffected evidence stays valid; affected evidence is superseded.
        self.assertEqual(
            store.get(records["item-b"].evidence_id).status, STATUS_VALID
        )
        self.assertEqual(
            store.get(records["item-a"].evidence_id).status, STATUS_SUPERSEDED
        )

    def test_old_evidence_remains_viewable(self):
        store, records = self.record_approvals(self.old_plan)
        apply_plan_revision(store, self.old_plan, self.new_plan)

        old = store.get(records["item-a"].evidence_id)
        self.assertEqual(old.status, STATUS_SUPERSEDED)
        self.assertEqual(old.approval["plan_version"], 1)
        self.assertTrue(old.report.ok)
        self.assertEqual(old.report.authenticated_entity, SUPERVISOR)


class ReceiptTests(ApprovalTestCase):
    def test_normal_receipt_hides_identity_details(self):
        store = EvidenceStore(self.clock.now)
        approval = self.make_approval("settle-001")
        report = self.context.verify_approval(approval)
        record = store.record(approval, report)

        receipt = build_receipt(record)
        blob = json.dumps(receipt)
        self.assertNotIn(SUPERVISOR, blob)
        self.assertNotIn(KEY_ID, blob)
        self.assertNotIn("identity", receipt)
        self.assertEqual(receipt["verified"], True)
        self.assertEqual(
            receipt["checks"][CHECK_TRUSTED_SIGNATURE], "pass"
        )

    def test_auditor_receipt_shows_identity_details(self):
        store = EvidenceStore(self.clock.now)
        approval = self.make_approval("settle-001")
        report = self.context.verify_approval(approval)
        record = store.record(approval, report)

        receipt = build_receipt(record, viewer_roles=("auditor",))
        self.assertEqual(receipt["identity"]["signed_by"], SUPERVISOR)
        self.assertEqual(receipt["identity"]["key_id"], KEY_ID)
        self.assertIn(CHECK_ROLE_SCOPE, receipt["check_details"])

    def test_rejected_receipt_lists_failed_checks_without_identity(self):
        store = EvidenceStore(self.clock.now)
        approval = self.make_approval("settle-003")
        report = self.context.verify_approval(approval)
        record = store.record(approval, report)

        receipt = build_receipt(record)
        self.assertEqual(receipt["verified"], False)
        self.assertEqual(receipt["checks"][CHECK_BUSINESS_DEADLINE], "fail")
        self.assertNotIn(SUPERVISOR, json.dumps(receipt))


# Deterministic Ed25519 signatures produced by the fixed seeds above.
PINNED_SIGNATURE_SETTLE_001 = (
    "51YjQs5c5GSAxdBFS7dx84jrFzZzw7mGFR1+o49d2TeCgmZbasu6NKe9Gjeb"
    "/puTs2V3aobK7mbdiFMcjpNOCQ"
)
PINNED_SIGNATURE_EDGE_LATE_UTC = (
    "LwlAU8jEri1qoZNB6LI3ofK4fHi+ZcbMyvg9zFPXEcj8aYL7bXc8n1L3MvOc"
    "O+UbGGdWFnfNwB/ZomAylv7VAQ"
)
PINNED_SIGNATURE_EDGE_LATE_NAIVE = (
    "u+Rjx31qXQppRTsnjLQCBVrjBLxwomxbS2WnwGlQyJiMa+FlqNZrb53iiYkQ"
    "RW6zod3tYmSf0NKCaxdwxOUtCg"
)
