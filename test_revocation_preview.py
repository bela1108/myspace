"""Tests for the MySpace revocation transaction preview built on jsonpatch."""

import copy
import json
import unittest

import jsonpatch

import revocation_preview as rp

OWNER = {"id": "u_owner", "roles": ["owner"]}
SECURITY = {"id": "u_sec", "roles": ["security_officer"]}
APPROVER = {"id": "u_appr", "roles": ["approver"]}
VIEWER = {"id": "u_viewer", "roles": ["viewer"]}
SIGN_TS = "2026-12-06T10:00:00+08:00"
MIDWAY_TS = "2026-12-06T08:30:00+08:00"


def approved_v1_doc():
    """Old approved configuration: sharing was active at config version 1."""
    return {
        "config_version": 1,
        "space": {"id": "spc-myspace", "name": "我的空间", "owner_id": "u_owner"},
        "sharing": {
            "enabled": True,
            "status": rp.STATUS_ACTIVE,
            "mode": "link",
            "revision": 1,
        },
        "secrets": {
            "link_token": "tok_oldlink_000111222333",
            "webhook_secret": "whsec_oldwebhook_aaaabbbbcccc",
        },
        "policy": {
            "policy_version": "pol-2026-01-01",
            "revocation_roles": ["owner", "admin"],
            "revocation_permissions": ["sharing:revoke"],
        },
        "approvals": [
            {
                "approval_id": "APR-GRANT-1",
                "actor_id": "u_owner",
                "decision": "approved",
                "issued_at": "2026-01-01T10:00:00+08:00",
                "config_version": 1,
                "policy_version": "pol-2026-01-01",
                "patch": [
                    {"op": "replace", "path": "/sharing/enabled", "value": True},
                    {"op": "replace", "path": "/sharing/status", "value": "active"},
                ],
            }
        ],
    }


def disabled_v2_doc():
    """Current corrected configuration: sharing is disabled at version 2."""
    return {
        "config_version": 2,
        "space": {"id": "spc-myspace", "name": "我的空间", "owner_id": "u_owner"},
        "sharing": {
            "enabled": False,
            "status": rp.STATUS_DISABLED,
            "mode": "link",
            "revision": 3,
            "updated_at": "2026-12-06T07:00:00+08:00",
        },
        "secrets": {"link_token": "tok_local_999988887777"},
        "policy": {
            "policy_version": "pol-2026-12-01",
            "revocation_roles": ["owner", "admin", "security_officer", "approver"],
            "revocation_permissions": ["sharing:revoke"],
        },
        "approvals": [],
    }


def revoked_v3_doc(strict_policy=False):
    """Newer configuration where sharing was revoked mid-flight at version 3."""
    if strict_policy:
        policy = {
            "policy_version": "pol-2026-12-06-strict",
            "revocation_roles": ["owner", "admin", "security_officer"],
            "revocation_permissions": ["sharing:revoke"],
        }
    else:
        policy = {
            "policy_version": "pol-2026-12-06",
            "revocation_roles": ["owner", "admin", "security_officer", "approver"],
            "revocation_permissions": ["sharing:revoke"],
        }
    return {
        "config_version": 3,
        "space": {"id": "spc-myspace", "name": "我的空间", "owner_id": "u_owner"},
        "sharing": {
            "enabled": False,
            "status": rp.STATUS_REVOKED,
            "mode": "link",
            "revision": 4,
            "revoked_at": MIDWAY_TS,
            "revocation_reason": "security_revocation_midway",
        },
        "secrets": {
            "link_token": "tok_newlink_555566667777",
            "webhook_secret": "whsec_newwhhook_ddddeeeeffff",
        },
        "policy": policy,
        "approvals": [],
    }


def invalid_local_doc():
    """A malformed local config that needs a lawful correction first."""
    return {
        "config_version": 2,
        "space": {"id": "spc-myspace", "name": "我的空间"},
        "sharing": {
            "enabled": True,
            "status": rp.STATUS_DISABLED,
            "mode": "public",
            "revision": 2,
        },
        "secrets": {"link_token": "tok_local_999988887777"},
        "policy": {
            "policy_version": "pol-2026-12-01",
            "revocation_roles": ["owner", "admin", "security_officer", "approver"],
            "revocation_permissions": ["sharing:revoke"],
        },
    }


LAWFUL_CORRECTION = [
    {"op": "add", "path": "/space/owner_id", "value": "u_owner"},
    {"op": "replace", "path": "/sharing/mode", "value": "link"},
    {"op": "replace", "path": "/sharing/enabled", "value": False},
    {"op": "replace", "path": "/sharing/status", "value": "disabled"},
]


def corrected_invalid_doc():
    return jsonpatch.apply_patch(invalid_local_doc(), LAWFUL_CORRECTION)


def safe_revocation_patch_v2():
    return rp.build_revocation_patch(
        disabled_v2_doc(), reason="owner_signoff", revoked_at=SIGN_TS
    )


class ValidationTests(unittest.TestCase):
    def test_valid_docs_have_no_error_issues(self):
        for doc in (disabled_v2_doc(), revoked_v3_doc(), corrected_invalid_doc()):
            errors = [issue for issue in rp.validate_config(doc) if issue.severity == "error"]
            self.assertEqual(errors, [], [issue.to_dict() for issue in errors])

    def test_invalid_local_doc_reports_all_violations(self):
        codes = {issue.code for issue in rp.validate_config(invalid_local_doc())}
        self.assertIn(rp.Code.MISSING_OWNER, codes)
        self.assertIn(rp.Code.INVALID_SHARING_MODE, codes)
        self.assertIn(rp.Code.SHARING_STATE_INCONSISTENT, codes)

    def test_non_mapping_document_is_invalid(self):
        issues = rp.validate_config([1, 2, 3])
        self.assertEqual(issues[0].code, rp.Code.CONFIG_NOT_OBJECT)


class RevocationSourceTests(unittest.TestCase):
    def test_source_only_keeps_retained_scalars_and_references(self):
        source = {
            "kind": "approval",
            "approval_id": "APR-1",
            "approver_id": "u_owner",
            "decision": "approved",
            "issued_at": "2026-12-06T09:00:00+08:00",
            "config_version": 1,
            "policy_version": "pol-2026-01-01",
            "reason": "sign off revocation",
            "target_paths": [
                "/sharing/status",
                "/sharing/enabled",
                "/secrets/link_token",
                "/some/unretained/field",
            ],
            "secrets": {"link_token": "tok_abcdef123456"},
            "unexpected_nested": {"answer": 42},
            "note": "not in allowlist",
        }
        safe = rp.build_revocation_source(source)
        data = safe.to_dict()

        self.assertEqual(safe.kind, "approval")
        self.assertEqual(data["approval_id"], "APR-1")
        self.assertEqual(data["actor_id"], "u_owner")
        self.assertEqual(data["config_version"], 1)
        self.assertEqual(
            safe.field_refs,
            ["/sharing/enabled", "/sharing/status"],
        )
        self.assertIn("/secrets", safe.redacted_fields)
        self.assertIn("/secrets/link_token", safe.redacted_fields)
        self.assertIn("/some/unretained/field", safe.dropped_fields)
        self.assertIn("/unexpected_nested", safe.dropped_fields)
        self.assertIn("/note", safe.dropped_fields)

        serialized = json.dumps(data, ensure_ascii=False)
        self.assertNotIn("tok_abcdef123456", serialized)
        self.assertNotIn('"unexpected_nested":', serialized)
        self.assertNotIn('"answer"', serialized)
        self.assertNotIn("secrets", data)
        safe.assert_safe()

    def test_source_extracts_refs_from_embedded_patch_and_accepts_instance(self):
        approval = approved_v1_doc()["approvals"][0]
        safe = rp.build_revocation_source(approval)
        self.assertEqual(
            safe.field_refs, ["/sharing/enabled", "/sharing/status"]
        )
        again = rp.build_revocation_source(safe)
        self.assertIs(again, safe)

    def test_source_rejects_non_mapping(self):
        with self.assertRaises(rp.RevocationPreviewError):
            rp.build_revocation_source(["not", "an", "object"])


class PathReorganizationTests(unittest.TestCase):
    def test_groups_classifies_and_redacts_paths(self):
        patch = [
            {"op": "add", "path": "/sharing/mode", "value": "link"},
            {"op": "replace", "path": "/sharing/enabled", "value": True},
            {"op": "replace", "path": "/sharing/status", "value": "active"},
            {"op": "move", "from": "/tmp/a", "path": "/sharing/revision"},
            {"op": "copy", "from": "/secrets/link_token", "path": "/shared/echo"},
            {"op": "remove", "path": "/old/field"},
            {"op": "test", "path": "/config_version", "value": 3},
            {"op": "replace", "path": "/secrets/webhook_secret",
             "value": "whsec_newvalue123456"},
            {"op": "replace", "path": "/policy/policy_version", "value": "p2"},
        ]
        reorg = rp.reorganize_paths(patch)

        self.assertEqual(
            reorg.eligibility_paths,
            ["/sharing/enabled", "/sharing/status"],
        )
        self.assertEqual(reorg.secret_paths, ["/secrets/webhook_secret"])
        self.assertEqual(reorg.privileged_paths, ["/policy/policy_version"])
        self.assertEqual(
            [op.index for op in reorg.enabling_writes], [1, 2]
        )

        move_op = reorg.ops[3]
        self.assertEqual(move_op.op, "move")
        self.assertEqual(move_op.source_canonical_path, "/tmp/a")
        self.assertEqual(move_op.source_category, rp.CAT_OTHER)

        copy_op = reorg.ops[4]
        self.assertEqual(copy_op.source_canonical_path, "/secrets/link_token")
        self.assertEqual(copy_op.source_category, rp.CAT_SECRET)

        revision_target = reorg.target_map["/sharing/revision"]
        self.assertEqual(revision_target.net_effect, "move-target")
        self.assertEqual(revision_target.op_indices, [3])
        source_target = reorg.target_map["/tmp/a"]
        self.assertEqual(source_target.net_effect, "remove-by-move")

        report = reorg.to_dict()
        serialized = json.dumps(report, ensure_ascii=False)
        self.assertNotIn("whsec_newvalue123456", serialized)
        secret_op = report["ops"][7]
        self.assertEqual(secret_op["value"], rp.REDACTED)
        self.assertEqual(report["operation_count"], 9)

    def test_accepts_json_patch_and_string_input(self):
        patch = jsonpatch.JsonPatch([
            {"op": "replace", "path": "/sharing/status", "value": "revoked"}
        ])
        self.assertEqual(
            rp.reorganize_paths(patch).targets[0].path, "/sharing/status"
        )
        reorg = rp.reorganize_paths(json.dumps([
            {"op": "replace", "path": "/sharing/enabled", "value": False}
        ]))
        self.assertEqual(reorg.eligibility_paths, ["/sharing/enabled"])


class PermissionTests(unittest.TestCase):
    def test_owner_role_and_owner_id_both_grant(self):
        decision = rp.check_revocation_permission(disabled_v2_doc(), OWNER)
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.policy_version, "pol-2026-12-01")
        self.assertIn("owner", decision.matched_roles)

        by_id = rp.check_revocation_permission(disabled_v2_doc(), "u_owner")
        self.assertTrue(by_id.allowed)
        self.assertIn("owner", by_id.matched_roles)

    def test_unauthorized_role_denied_under_current_policy(self):
        decision = rp.check_revocation_permission(disabled_v2_doc(), VIEWER)
        self.assertFalse(decision.allowed)
        self.assertTrue(any(r.code == rp.Code.PERMISSION_DENIED for r in decision.reasons))

    def test_missing_actor_denied(self):
        decision = rp.check_revocation_permission(disabled_v2_doc(), None)
        self.assertFalse(decision.allowed)
        self.assertTrue(any(r.code == rp.Code.ACTOR_REQUIRED for r in decision.reasons))

    def test_explicit_permission_string_grants(self):
        decision = rp.check_revocation_permission(
            disabled_v2_doc(), {"id": "u_ops", "permissions": ["sharing:revoke"]}
        )
        self.assertTrue(decision.allowed)
        self.assertIn("sharing:revoke", decision.matched_permissions)

    def test_policy_override_is_used(self):
        strict = {"policy_version": "override-v9", "revocation_roles": ["admin"]}
        decision = rp.check_revocation_permission(disabled_v2_doc(), APPROVER, strict)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.policy_version, "override-v9")


class LawfulCorrectionFlowTests(unittest.TestCase):
    def test_uncorrected_invalid_config_is_denied(self):
        doc = invalid_local_doc()
        patch = rp.build_revocation_patch(corrected_invalid_doc())
        result = rp.preview_revocation(doc, patch, actor=OWNER)
        self.assertEqual(result.verdict, rp.Verdict.DENIED)
        self.assertTrue(result.has_code(rp.Code.CONFIG_INVALID))
        self.assertFalse(result.ok)

    def test_lawful_correction_then_revocation_is_allowed(self):
        doc = invalid_local_doc()
        snapshot = copy.deepcopy(doc)
        corrected = corrected_invalid_doc()
        patch = rp.build_revocation_patch(
            corrected, reason="owner_signoff", revoked_at=SIGN_TS
        )
        source = {
            "approval_id": "APR-SIGN-2",
            "actor_id": "u_owner",
            "decision": "approved",
            "issued_at": SIGN_TS,
            "config_version": 2,
            "policy_version": "pol-2026-12-01",
            "reason": "approver signs after lawful correction",
            "field_refs": ["/sharing/status", "/sharing/revision"],
        }
        result = rp.preview_revocation(
            doc,
            patch,
            actor=OWNER,
            source=source,
            correction_patch=LAWFUL_CORRECTION,
        )

        self.assertEqual(result.verdict, rp.Verdict.ALLOWED, result.reason_codes)
        self.assertTrue(result.has_code(rp.Code.CORRECTION_APPLIED))
        self.assertTrue(result.has_code(rp.Code.PERMISSION_GRANTED))
        self.assertTrue(result.has_code(rp.Code.REVOCATION_CONVERGES))
        self.assertTrue(result.has_code(rp.Code.SOURCE_SAFE))

        correction = result.correction
        self.assertTrue(correction["applied"])
        self.assertEqual(len(correction["issues_before"]), 3)
        self.assertEqual(len(correction["issues_after"]), 0)

        self.assertEqual(result.after_state["status"], rp.STATUS_REVOKED)
        self.assertFalse(result.after_state["enabled"])
        self.assertEqual(result.after_state["revision"], 3)
        self.assertTrue(result.after_state["revoked"])

        # The input document and its secret values are never mutated.
        self.assertEqual(doc, snapshot)
        self.assertEqual(doc["sharing"]["mode"], "public")
        self.assertNotIn("owner_id", doc["space"])

        # In-memory post state keeps values; the sign-off packet is redacted.
        self.assertEqual(
            result.post_document["secrets"]["link_token"], "tok_local_999988887777"
        )
        packet = result.to_json()
        parsed = json.loads(packet)
        self.assertEqual(parsed["verdict"], "allowed")
        self.assertNotIn("tok_local_999988887777", packet)
        self.assertEqual(
            result.to_dict()["post_document"]["secrets"]["link_token"], rp.REDACTED
        )

        report = result.report_text()
        self.assertIn("允许撤销", report)
        self.assertIn("合法更正", report)
        self.assertIn("APR-SIGN-2", report)
        self.assertIn("签字前核对", report)

    def test_correction_rewriting_policy_is_not_lawful(self):
        correction = LAWFUL_CORRECTION + [
            {"op": "replace", "path": "/policy/revocation_roles", "value": ["viewer"]}
        ]
        result = rp.preview_revocation(
            invalid_local_doc(),
            safe_revocation_patch_v2(),
            actor=OWNER,
            correction_patch=correction,
        )
        self.assertEqual(result.verdict, rp.Verdict.DENIED)
        self.assertTrue(result.has_code(rp.Code.CORRECTION_SCOPE_VIOLATION))
        self.assertFalse(result.correction["applied"])
        self.assertTrue(result.correction["scope_reasons"])

    def test_malformed_correction_patch_is_reported(self):
        result = rp.preview_revocation(
            invalid_local_doc(),
            safe_revocation_patch_v2(),
            actor=OWNER,
            correction_patch=[{"op": "not_a_real_operation"}],
        )
        self.assertEqual(result.verdict, rp.Verdict.DENIED)
        self.assertTrue(result.has_code(rp.Code.CORRECTION_PATCH_INVALID))


class ResurrectionGuardTests(unittest.TestCase):
    def _stale_source(self):
        approval = approved_v1_doc()["approvals"][0]
        source = dict(approval)
        source.update({
            "secrets": approved_v1_doc()["secrets"],
            "sharing": approved_v1_doc()["sharing"],
            "target_paths": [
                "/sharing/status",
                "/sharing/enabled",
                "/secrets/link_token",
                "/totally/unknown",
            ],
        })
        return source

    def test_old_grant_approval_cannot_reenable_revoked_sharing(self):
        doc = revoked_v3_doc()
        snapshot = copy.deepcopy(doc)
        approval = approved_v1_doc()["approvals"][0]
        result = rp.preview_revocation(
            doc, approval["patch"], actor="u_sec", source=approval
        )
        self.assertEqual(result.verdict, rp.Verdict.BLOCKED)
        self.assertTrue(result.has_code(rp.Code.RESURRECTION_DETECTED))
        self.assertTrue(result.has_code(rp.Code.REVOCATION_MARKER_REVERTED))
        self.assertTrue(result.has_code(rp.Code.STALE_APPROVAL_BLOCKED))
        self.assertTrue(result.safety["transition"]["resurrected"])
        self.assertEqual(result.after_state["status"], rp.STATUS_ACTIVE)
        self.assertEqual(doc, snapshot)

    def test_stale_reverse_snapshot_patch_is_blocked_and_packet_safe(self):
        v1 = approved_v1_doc()
        v3 = revoked_v3_doc()
        trap_reverse = jsonpatch.make_patch(v3, v1).patch
        result = rp.preview_revocation(
            v3, trap_reverse, actor=SECURITY, source=self._stale_source()
        )

        self.assertEqual(result.verdict, rp.Verdict.BLOCKED)
        self.assertTrue(result.has_code(rp.Code.RESURRECTION_DETECTED))
        self.assertTrue(result.has_code(rp.Code.REVOCATION_MARKER_REVERTED))
        self.assertTrue(result.has_code(rp.Code.STALE_APPROVAL_BLOCKED))
        self.assertTrue(result.has_code(rp.Code.SOURCE_SECRETS_REDACTED))

        packet = result.to_json()
        self.assertNotIn("tok_oldlink_000111222333", packet)
        self.assertNotIn("whsec_oldwebhook_aaaabbbbcccc", packet)
        self.assertNotIn("tok_newlink_555566667777", packet.replace(rp.REDACTED, ""))

        source = result.source
        self.assertEqual(
            source["field_refs"], ["/sharing/enabled", "/sharing/status"]
        )
        self.assertNotIn("tok_oldlink_000111222333", json.dumps(source, ensure_ascii=False))
        self.assertIn("/secrets/link_token", source["redacted_fields"])

        report = result.report_text()
        self.assertIn("阻断签字", report)
        self.assertIn("RESURRECTION_DETECTED", report)
        self.assertIn("旧批准与反向操作", report)

    def test_safe_revocation_on_already_revoked_state_is_idempotent(self):
        doc = revoked_v3_doc()
        patch = rp.build_revocation_patch(
            doc, reason="confirm_signoff", revoked_at=SIGN_TS
        )
        result = rp.preview_revocation(doc, patch, actor=OWNER)
        self.assertEqual(result.verdict, rp.Verdict.ALLOWED, result.reason_codes)
        self.assertTrue(result.has_code(rp.Code.SHARING_ALREADY_REVOKED))
        self.assertFalse(result.has_code(rp.Code.RESURRECTION_DETECTED))
        self.assertEqual(result.after_state["status"], rp.STATUS_REVOKED)
        self.assertFalse(result.after_state["enabled"])
        self.assertEqual(result.after_state["revision"], 5)

    def test_disabled_state_converges_to_revoked(self):
        result = rp.preview_revocation(
            disabled_v2_doc(), safe_revocation_patch_v2(), actor=OWNER
        )
        self.assertEqual(result.verdict, rp.Verdict.ALLOWED)
        self.assertTrue(result.has_code(rp.Code.REVOCATION_CONVERGES))
        self.assertEqual(result.after_state["status"], rp.STATUS_REVOKED)

    def test_failing_test_op_signals_midway_state_change(self):
        patch = [
            {"op": "test", "path": "/sharing/status", "value": rp.STATUS_ACTIVE},
            {"op": "replace", "path": "/sharing/enabled", "value": False},
        ]
        result = rp.preview_revocation(revoked_v3_doc(), patch, actor=SECURITY)
        self.assertEqual(result.verdict, rp.Verdict.DENIED)
        self.assertTrue(result.has_code(rp.Code.PATCH_APPLY_FAILED))
        self.assertTrue(result.has_code(rp.Code.STATE_CHANGED_MIDWAY))
        self.assertIsNotNone(result.apply_error)


class CrossVersionReevaluationTests(unittest.TestCase):
    def test_same_plan_reevaluated_after_config_version_update(self):
        plan = rp.RevocationPreview(safe_revocation_patch_v2(), actor=OWNER)
        first = plan.evaluate(disabled_v2_doc())
        second = plan.evaluate(revoked_v3_doc())

        self.assertEqual(first.verdict, rp.Verdict.ALLOWED)
        self.assertEqual(second.verdict, rp.Verdict.ALLOWED)
        self.assertTrue(second.has_code(rp.Code.SHARING_ALREADY_REVOKED))

        changes = rp.compare_evaluations(first, second)
        codes = {change["code"] for change in changes}
        self.assertIn("CONFIG_VERSION_ADVANCED", codes)
        self.assertIn("SHARING_STATE_CHANGED", codes)
        self.assertIn("POLICY_VERSION_CHANGED", codes)

    def test_policy_update_can_flip_permission_verdict_with_reasons(self):
        plan = rp.RevocationPreview(safe_revocation_patch_v2(), actor=APPROVER)
        first = plan.evaluate(disabled_v2_doc())
        second = plan.evaluate(revoked_v3_doc(strict_policy=True))

        self.assertEqual(first.verdict, rp.Verdict.ALLOWED)
        self.assertEqual(second.verdict, rp.Verdict.DENIED)
        self.assertTrue(second.has_code(rp.Code.PERMISSION_DENIED))
        self.assertFalse(second.permission["allowed"])
        self.assertEqual(second.policy_version, "pol-2026-12-06-strict")

        changes = rp.compare_evaluations(first, second)
        codes = {change["code"] for change in changes}
        self.assertIn("VERDICT_CHANGED", codes)
        self.assertIn("POLICY_VERSION_CHANGED", codes)
        self.assertIn("CONFIG_VERSION_ADVANCED", codes)

    def test_expected_version_mismatch_blocks_stale_preview(self):
        patch = rp.build_revocation_patch(revoked_v3_doc())
        result = rp.preview_revocation(
            revoked_v3_doc(), patch, actor=OWNER, expected_config_version=2
        )
        self.assertEqual(result.verdict, rp.Verdict.DENIED)
        self.assertTrue(result.has_code(rp.Code.VERSION_CONFLICT))


class PatchHelperTests(unittest.TestCase):
    def test_reverse_patch_roundtrips(self):
        base = {
            "sharing": {"enabled": False, "status": "disabled"},
            "keep": 1,
        }
        grant = [
            {"op": "replace", "path": "/sharing/enabled", "value": True},
            {"op": "replace", "path": "/sharing/status", "value": "active"},
        ]
        patched = jsonpatch.apply_patch(base, grant)
        reverse = rp.reverse_patch(base, grant)
        restored = jsonpatch.apply_patch(patched, reverse)
        self.assertEqual(restored, base)

    def test_combine_and_single_transaction_match_staged_apply(self):
        doc = invalid_local_doc()
        correction = LAWFUL_CORRECTION
        revocation = rp.build_revocation_patch(corrected_invalid_doc())

        staged = jsonpatch.apply_patch(
            jsonpatch.apply_patch(doc, correction), revocation
        )
        combined = rp.combine_patches(None, correction, revocation, None)
        self.assertEqual(len(combined), len(correction) + len(revocation))
        transactional = rp.apply_transaction(doc, correction, revocation)
        self.assertEqual(transactional, staged)

    def test_json_string_patch_is_accepted(self):
        patch_text = json.dumps(safe_revocation_patch_v2())
        result = rp.preview_revocation(disabled_v2_doc(), patch_text, actor=OWNER)
        self.assertEqual(result.verdict, rp.Verdict.ALLOWED)

    def test_invalid_patch_returns_denied_result(self):
        result = rp.preview_revocation(
            disabled_v2_doc(),
            [{"op": "frobnicate", "path": "/sharing/status"}],
            actor=OWNER,
        )
        self.assertEqual(result.verdict, rp.Verdict.DENIED)
        self.assertTrue(result.has_code(rp.Code.PATCH_INVALID))

    def test_guarded_patch_starts_with_version_tests(self):
        doc = disabled_v2_doc()
        guarded = rp.build_guarded_revocation_patch(doc, revoked_at=SIGN_TS)
        self.assertEqual(guarded[0]["op"], "test")
        self.assertEqual(guarded[0]["path"], "/config_version")
        self.assertEqual(guarded[0]["value"], 2)
        self.assertEqual(guarded[1]["path"], "/sharing/revision")
        self.assertEqual(guarded[1]["value"], 3)
        applied = jsonpatch.apply_patch(doc, guarded)
        self.assertEqual(applied["sharing"]["status"], rp.STATUS_REVOKED)

    def test_redact_document_handles_nested_secrets(self):
        redacted, paths = rp.redact_document({
            "a": {"token": "tok_should_redact_123"},
            "b": ["x", {"password": "p@ssw0rd-value"}],
            "c": "plain",
        })
        self.assertEqual(redacted["a"]["token"], rp.REDACTED)
        self.assertEqual(redacted["b"][1]["password"], rp.REDACTED)
        self.assertEqual(redacted["c"], "plain")
        self.assertIn("/a/token", paths)
        self.assertIn("/b/1/password", paths)


if __name__ == "__main__":
    unittest.main(verbosity=2)
