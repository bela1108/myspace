# -*- coding: utf-8 -*-

import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO

from signedjson.key import (
    encode_verify_key_base64,
    generate_signing_key,
    get_verify_key,
    read_old_signing_keys,
)
from signedjson.policy import (
    DECISION_ACCEPTED,
    DECISION_INVALID,
    DECISION_MANUAL_REVIEW,
    DECISION_REJECTED,
    DECISION_REVOKED,
    ReleaseApprovalPolicy,
    build_demo,
    main,
)
from signedjson.sign import (
    SignatureVerifyException,
    sign_json,
    signature_ids,
    verify_signed_json,
)


def make_record(product="alpha", record_id="approval-alpha-001"):
    record = {
        "record_id": record_id,
        "department": "test",
        "release": "%s-1.0" % product,
        "approved": True,
    }
    if product is not None:
        record["product"] = product
    return record


class ReleaseApprovalPolicyTestCase(unittest.TestCase):
    def setUp(self):
        self.signing_key = generate_signing_key("test-2026")
        self.verify_key = get_verify_key(self.signing_key)
        self.alpha = sign_json(
            make_record("alpha", "approval-alpha-001"),
            "test",
            self.signing_key,
        )
        self.beta = sign_json(
            make_record("beta", "approval-beta-001"),
            "test",
            self.signing_key,
        )

    def test_same_key_revocation_only_changes_target_product(self):
        policy = ReleaseApprovalPolicy()
        policy.trust_key("test", self.verify_key, products=["alpha", "beta"])

        before = policy.audit([self.alpha, self.beta])
        self.assertEqual(
            [e.decision for e in before.evaluations],
            [DECISION_ACCEPTED, DECISION_ACCEPTED],
        )

        policy.revoke("test", "alpha", reason="governance withdrawal")
        after = policy.audit([self.alpha, self.beta])

        self.assertEqual(
            [e.decision for e in after.evaluations],
            [DECISION_REVOKED, DECISION_ACCEPTED],
        )
        self.assertEqual(
            [e.record_id for e in after.affected], ["approval-alpha-001"]
        )
        self.assertEqual(
            [r["record_id"] for r in after.affected_records], ["approval-alpha-001"]
        )
        self.assertEqual(
            [e.record_id for e in after.still_valid], ["approval-beta-001"]
        )

        self.assertEqual(
            signature_ids(self.alpha, "test"), signature_ids(self.beta, "test")
        )

    def test_key_scope_rejects_other_products(self):
        policy = ReleaseApprovalPolicy()
        policy.trust_key("test", self.verify_key, products=["alpha"])

        self.assertEqual(policy.evaluate(self.alpha).decision, DECISION_ACCEPTED)
        beta = policy.evaluate(self.beta)
        self.assertEqual(beta.decision, DECISION_REJECTED)
        self.assertIn("outside the trusted key scope", beta.reason)

    def test_scope_is_enforced_by_the_signer(self):
        verify_signed_json(self.alpha, "test", self.verify_key, scope="alpha")
        verify_signed_json(
            self.alpha, "test", self.verify_key, scope=["alpha", "gamma"]
        )
        with self.assertRaises(SignatureVerifyException):
            verify_signed_json(self.beta, "test", self.verify_key, scope="alpha")
        with self.assertRaises(SignatureVerifyException):
            verify_signed_json(
                self.beta,
                "test",
                self.verify_key,
                scope=lambda record: record.get("product") == "alpha",
            )

    def test_missing_product_scope_needs_manual_review(self):
        legacy = sign_json(
            make_record(None, "approval-legacy-scope-001"),
            "test",
            self.signing_key,
        )
        policy = ReleaseApprovalPolicy()
        policy.trust_key("test", self.verify_key, products=["alpha", "beta"])

        evaluation = policy.evaluate(legacy)
        self.assertEqual(evaluation.decision, DECISION_MANUAL_REVIEW)
        self.assertIn("no product scope", evaluation.reason)

        report = policy.audit([legacy])
        self.assertEqual(
            [e.record_id for e in report.manual_review],
            ["approval-legacy-scope-001"],
        )

    def test_old_key_needs_manual_review_even_on_revoked_product(self):
        old_signing_key = generate_signing_key("old-2020")
        old_verify_key = get_verify_key(old_signing_key)
        old_verify_key.expired = 1577836800
        old_record = sign_json(
            make_record("alpha", "approval-legacy-key-001"),
            "test",
            old_signing_key,
        )

        policy = ReleaseApprovalPolicy()
        policy.trust_key("test", old_verify_key, products=["alpha"])
        policy.revoke("test", "alpha")

        evaluation = policy.evaluate(old_record)
        self.assertEqual(evaluation.decision, DECISION_MANUAL_REVIEW)
        self.assertIn("legacy key", evaluation.reason)

    def test_old_key_stream_marks_key_as_legacy(self):
        old_signing_key = generate_signing_key("old-2020")
        old_verify_key = get_verify_key(old_signing_key)
        stream = [
            "ed25519 old-2020 1577836800 %s"
            % encode_verify_key_base64(old_verify_key)
        ]
        old_key = read_old_signing_keys(stream)[0]
        old_record = sign_json(
            make_record("alpha", "approval-legacy-stream-001"),
            "test",
            old_signing_key,
        )

        policy = ReleaseApprovalPolicy()
        trusted = policy.trust_key("test", old_key, products=["alpha"])
        self.assertTrue(trusted.legacy)
        self.assertEqual(policy.evaluate(old_record).decision, DECISION_MANUAL_REVIEW)

    def test_record_legacy_marker_needs_manual_review(self):
        legacy = sign_json(
            {
                "record_id": "approval-marked-legacy",
                "product": "beta",
                "legacy": True,
            },
            "test",
            self.signing_key,
        )
        policy = ReleaseApprovalPolicy()
        policy.trust_key("test", self.verify_key, products=["alpha", "beta"])

        evaluation = policy.evaluate(legacy)
        self.assertEqual(evaluation.decision, DECISION_MANUAL_REVIEW)
        self.assertIn("marked legacy", evaluation.reason)

    def test_tampered_revoked_record_is_invalid_not_accepted(self):
        policy = ReleaseApprovalPolicy()
        policy.trust_key("test", self.verify_key, products=["alpha"])
        policy.revoke("test", "alpha")

        tampered = dict(self.alpha)
        tampered["release"] = "alpha-2.0"
        self.assertEqual(policy.evaluate(tampered).decision, DECISION_INVALID)

    def test_unknown_signing_department_is_invalid(self):
        other_key = generate_signing_key("other-2026")
        other_record = sign_json(
            make_record("alpha", "approval-other-001"),
            "other",
            other_key,
        )
        policy = ReleaseApprovalPolicy()
        policy.trust_key("test", self.verify_key, products=["alpha"])

        self.assertEqual(policy.evaluate(other_record).decision, DECISION_INVALID)

    def test_department_is_inferred_from_a_single_signature(self):
        record = sign_json(
            {"record_id": "approval-no-department", "product": "alpha"},
            "test",
            self.signing_key,
        )
        policy = ReleaseApprovalPolicy()
        policy.trust_key("test", self.verify_key, products=["alpha"])

        report = policy.audit([record])
        self.assertEqual(report.still_valid[0].department, "test")

    def test_revocation_can_be_limited_to_one_key(self):
        newer_signing_key = generate_signing_key("test-2027")
        newer_verify_key = get_verify_key(newer_signing_key)
        policy = ReleaseApprovalPolicy()
        policy.trust_key("test", self.verify_key, products=["alpha"])
        policy.trust_key("test", newer_verify_key, products=["alpha"])
        policy.revoke("test", "alpha", key_id="ed25519:test-2026")

        newer_record = sign_json(
            make_record("alpha", "approval-alpha-2027"),
            "test",
            newer_signing_key,
        )
        self.assertEqual(policy.evaluate(self.alpha).decision, DECISION_REVOKED)
        self.assertEqual(policy.evaluate(newer_record).decision, DECISION_ACCEPTED)

    def test_audit_report_is_json_serializable(self):
        policy = ReleaseApprovalPolicy()
        policy.trust_key("test", self.verify_key, products=["alpha", "beta"])
        policy.revoke("test", "alpha")
        report = policy.audit([self.alpha, self.beta])

        encoded = json.dumps(report.to_dict(), sort_keys=True)
        decoded = json.loads(encoded)
        self.assertEqual(decoded["summary"][DECISION_REVOKED], 1)
        self.assertEqual(decoded["summary"][DECISION_ACCEPTED], 1)


class DemoTestCase(unittest.TestCase):
    def setUp(self):
        self.output_dir = tempfile.mkdtemp(prefix="signedjson-policy-")

    def tearDown(self):
        shutil.rmtree(self.output_dir, ignore_errors=True)

    def test_demo_outputs_affected_and_manual_review(self):
        payload = build_demo(self.output_dir)

        self.assertEqual(payload["test_key_id"], "ed25519:test-2026")
        self.assertEqual(
            payload["same_key_products"],
            [
                {"product": "alpha", "decision": DECISION_REVOKED},
                {"product": "beta", "decision": DECISION_ACCEPTED},
            ],
        )
        self.assertEqual(
            [entry["product"] for entry in payload["audit"]["affected"]],
            ["alpha"],
        )
        self.assertEqual(len(payload["audit"]["manual_review"]), 2)
        self.assertEqual(
            [entry["product"] for entry in payload["audit"]["still_valid"]],
            ["beta"],
        )

        records_path = os.path.join(self.output_dir, "release-records.json")
        report_path = os.path.join(self.output_dir, "audit-report.json")
        policy_path = os.path.join(self.output_dir, "policy.json")
        self.assertTrue(os.path.exists(records_path))
        self.assertTrue(os.path.exists(report_path))
        self.assertTrue(os.path.exists(policy_path))
        with open(report_path) as handle:
            report = json.load(handle)
        self.assertEqual(report["summary"][DECISION_REVOKED], 1)
        self.assertEqual(report["summary"][DECISION_MANUAL_REVIEW], 2)

        rerun_path = os.path.join(self.output_dir, "audit-rerun.json")
        self.assertEqual(
            main(
                [
                    "audit",
                    "--records",
                    records_path,
                    "--policy",
                    policy_path,
                    "--output",
                    rerun_path,
                ]
            ),
            0,
        )
        with open(rerun_path) as handle:
            rerun = json.load(handle)
        self.assertEqual(rerun["summary"], report["summary"])

    def test_cli_demo_writes_report(self):
        with redirect_stdout(StringIO()):
            self.assertEqual(main(["demo", "--output", self.output_dir]), 0)
        with open(os.path.join(self.output_dir, "audit-report.json")) as handle:
            report = json.load(handle)
        self.assertEqual(report["affected"][0]["record"]["product"], "alpha")
        self.assertEqual(len(report["manual_review"]), 2)

    def test_cli_demo_text_output_lists_both_categories(self):
        output = StringIO()
        with redirect_stdout(output):
            self.assertEqual(main(["demo", "--format", "text"]), 0)

        rendered = output.getvalue()
        self.assertIn("1 affected, 2 pending manual review, 1 still valid", rendered)
        self.assertIn("approval-alpha-001", rendered)
        self.assertIn("approval-legacy-scope-001", rendered)
        self.assertIn("approval-beta-001", rendered)

    def test_cli_audit_supports_text_output_and_mapping_keys(self):
        build_demo(self.output_dir)
        policy_path = os.path.join(self.output_dir, "policy.json")
        with open(policy_path) as handle:
            policy_document = json.load(handle)
        policy_document["keys"] = {
            "test": [
                dict(entry, department="test") for entry in policy_document["keys"]
            ]
        }
        with open(policy_path, "w") as handle:
            json.dump(policy_document, handle)

        output = StringIO()
        with redirect_stdout(output):
            self.assertEqual(
                main(
                    [
                        "audit",
                        "--records",
                        os.path.join(self.output_dir, "release-records.json"),
                        "--policy",
                        policy_path,
                        "--format",
                        "text",
                    ]
                ),
                0,
            )
        rendered = output.getvalue()
        self.assertIn("Affected releases:", rendered)
        self.assertIn("Manual review:", rendered)

    def test_no_command_prints_help(self):
        output = StringIO()
        with redirect_stdout(output):
            self.assertEqual(main([]), 2)
        self.assertIn("usage:", output.getvalue())


if __name__ == "__main__":
    unittest.main()
