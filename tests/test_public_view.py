# -*- coding: utf-8 -*-

# Copyright 2026 The signedjson contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import signedjson.public_view as pv
from signedjson.key import (
    encode_verify_key_base64,
    generate_signing_key,
    get_verify_key,
    write_signing_keys,
)
from signedjson.public_view import (
    MODE_OMIT,
    MODE_REVEAL,
    MODE_SUMMARIZE,
    PublicViewVerificationError,
    PurposeList,
    check_public_view,
    create_public_view,
    digest_value,
    get_path,
    is_public_view,
    is_summary_marker,
    purpose_list,
    verify_public_view,
    view_derived_from,
)
from signedjson.sign import SignatureVerifyException, sign_json, verify_signed_json

REPO_ROOT = Path(pv.__file__).resolve().parent.parent

ORG_SIGNER = "org-audit"
ARCHIVE_SIGNER = "internal-archive"
ORG_KEY_VERSION = "k2026"
ARCHIVE_KEY_VERSION = "arc1"

GENERATED_AT = "2026-12-04T10:00:00+08:00"
LINE_ENDING = chr(10)

SECRET_BUSINESS_NOTE = (
    "内部业务说明：该供应商为连续三年合作的归档客户，本次合同含保密报价与"
    "附页条款，报价细节仅限内审与法务查阅。"
)
SECRET_ARCHIVE_MEMO = (
    "内部归档意见：资质材料经双人复核，纳税状态正常；备注：历史曾有一次"
    "地址变更，已核实。"
)
SECRET_CLERK = "clerk-zhang"

# Purpose list A: customer delivery.  Core verification facts are released in
# full; business prose is reduced to digest commitments; the archive clerk id
# is removed; the internal archive signature is hidden.
PURPOSE_CUSTOMER = purpose_list(
    "external_customer",
    description="交付外部客户的公开校验清单：核心核验事实完整披露，业务说明与"
    "内部备忘仅保留摘要承诺，并隐藏内部归档签名。",
    reveal=[
        "schema",
        "case_id",
        "material_id",
        "title",
        "result",
        "verified_at",
        "facts.entity_name",
        "facts.credit_code",
        "facts.risk_level",
        "facts.amount_cny",
        "facts.verified",
        "archive.archive_id",
        "archive.retention_years",
    ],
    summarize=["business_note", "archive.internal_memo"],
    omit=["archive.clerk"],
    hide_signers=[ARCHIVE_SIGNER],
)

EXPECTED_A_REVEAL = [
    "schema",
    "case_id",
    "material_id",
    "title",
    "result",
    "verified_at",
    "facts.entity_name",
    "facts.credit_code",
    "facts.risk_level",
    "facts.amount_cny",
    "facts.verified",
    "archive.archive_id",
    "archive.retention_years",
]
EXPECTED_A_SUMMARY = ["business_note", "archive.internal_memo"]
EXPECTED_A_WITHHELD = ["archive.clerk"]

# Purpose list B: strict contract-renewal scope.  Unlisted leaves default to
# omit (whitelist); commercial and archive references become summaries.
PURPOSE_RENEWAL = purpose_list(
    "contract_renewal",
    description="合同续审核对清单（最小披露）：仅释放续期所需事实，金额与归档"
    "编号改为摘要，其余字段默认不披露。",
    default_mode=MODE_OMIT,
    reveal=[
        "case_id",
        "material_id",
        "result",
        "facts.entity_name",
        "facts.risk_level",
    ],
    summarize=[
        "facts.amount_cny",
        "archive.archive_id",
        "business_note",
        "archive.internal_memo",
    ],
    hide_signers=[ARCHIVE_SIGNER],
)

EXPECTED_B_REVEAL = [
    "case_id",
    "material_id",
    "result",
    "facts.entity_name",
    "facts.risk_level",
]
EXPECTED_B_SUMMARY = [
    "facts.amount_cny",
    "business_note",
    "archive.archive_id",
    "archive.internal_memo",
]
EXPECTED_B_WITHHELD = [
    "schema",
    "title",
    "verified_at",
    "facts.credit_code",
    "facts.verified",
    "archive.retention_years",
    "archive.clerk",
]


def build_source_object():
    """Build the internal signed material packet with two local signers."""
    source = {
        "schema": "audit-material/v1",
        "case_id": "AUDIT-2026-1204-033",
        "material_id": "MAT-2026-0771",
        "title": "供应商准入核验记录",
        "result": "passed",
        "verified_at": "2026-12-04T09:30:00+08:00",
        "facts": {
            "entity_name": "杭州云栖示例科技有限公司",
            "credit_code": "91330100MA2EXAMPLE1",
            "risk_level": "low",
            "amount_cny": 128000,
            "verified": True,
        },
        "business_note": SECRET_BUSINESS_NOTE,
        "archive": {
            "archive_id": "ARC-2026-0778",
            "retention_years": 10,
            "clerk": SECRET_CLERK,
            "internal_memo": SECRET_ARCHIVE_MEMO,
        },
        "unsigned": {
            "channel": "internal-archive-drive",
            "received_at": "2026-12-03T18:00:00+08:00",
        },
    }
    return source


class PublicViewScenarioTestCase(unittest.TestCase):
    def setUp(self):
        self.org_key = generate_signing_key(ORG_KEY_VERSION)
        self.archive_key = generate_signing_key(ARCHIVE_KEY_VERSION)
        self.org_vk = get_verify_key(self.org_key)
        self.archive_vk = get_verify_key(self.archive_key)

        self.source = build_source_object()
        sign_json(self.source, ORG_SIGNER, self.org_key)
        sign_json(self.source, ARCHIVE_SIGNER, self.archive_key)
        self.source_snapshot = copy.deepcopy(self.source)

        # The public side only holds the organisation verify key.  The
        # archive verify key exists in the test harness to prove that even
        # with it, the hidden archive attestation cannot be reached.
        self.public_keys = {ORG_SIGNER: self.org_vk}
        self.all_keys = {ORG_SIGNER: self.org_vk, ARCHIVE_SIGNER: self.archive_vk}

        self.view_customer = create_public_view(
            self.source,
            PURPOSE_CUSTOMER,
            ORG_SIGNER,
            self.org_key,
            generated_at=GENERATED_AT,
            source_label="audit-packet-033",
        )
        self.view_renewal = create_public_view(
            self.source,
            PURPOSE_RENEWAL,
            ORG_SIGNER,
            self.org_key,
            generated_at=GENERATED_AT,
            source_label="audit-packet-033",
        )

    def test_original_object_carries_two_valid_signatures(self):
        verify_signed_json(self.source, ORG_SIGNER, self.org_vk)
        verify_signed_json(self.source, ARCHIVE_SIGNER, self.archive_vk)
        self.assertIn(ORG_SIGNER, self.source["signatures"])
        self.assertIn(ARCHIVE_SIGNER, self.source["signatures"])
        org_key_id = "ed25519:%s" % ORG_KEY_VERSION
        self.assertIn(org_key_id, self.source["signatures"][ORG_SIGNER])

    def test_source_is_not_mutated_by_view_generation(self):
        self.assertEqual(self.source, self.source_snapshot)
        self.assertIn(SECRET_BUSINESS_NOTE, self.source["business_note"])
        self.assertIn(SECRET_ARCHIVE_MEMO, self.source["archive"]["internal_memo"])

    def test_views_are_marked_and_source_is_not(self):
        self.assertFalse(is_public_view(self.source))
        self.assertTrue(is_public_view(self.view_customer))
        self.assertTrue(is_public_view(self.view_renewal))
        manifest = self.view_customer["public_view"]
        self.assertEqual(manifest["format"], pv.PUBLIC_VIEW_FORMAT)
        self.assertEqual(manifest["version"], pv.PUBLIC_VIEW_VERSION)
        self.assertEqual(manifest["purpose"], "external_customer")
        self.assertTrue(view_derived_from(self.view_customer, self.source))
        different_source = build_source_object()
        different_source["case_id"] = "AUDIT-DIFFERENT-000"
        self.assertFalse(view_derived_from(self.view_customer, different_source))

    def test_customer_purpose_scope_on_public_side(self):
        report = verify_public_view(self.view_customer, self.public_keys)
        self.assertIsInstance(report, pv.PublicViewReport)
        self.assertTrue(report.is_public_view)
        self.assertTrue(report.view_valid, msg=report.render_text())
        self.assertTrue(report.valid, msg=report.render_text())

        self.assertEqual(report.purpose, "external_customer")
        self.assertEqual(report.verifiable_paths, EXPECTED_A_REVEAL)
        self.assertEqual(report.summary_paths, EXPECTED_A_SUMMARY)
        self.assertEqual(report.withheld_paths, EXPECTED_A_WITHHELD)

        projection = self.view_customer["public_view"]["projection"]
        for path in EXPECTED_A_REVEAL:
            found_view, view_value = get_path(projection, path)
            found_source, source_value = get_path(self.source, path)
            self.assertTrue(found_view, msg="missing revealed path %s" % path)
            self.assertTrue(found_source)
            self.assertEqual(view_value, source_value, msg=path)

        for path in EXPECTED_A_SUMMARY:
            marker = get_path(projection, path)[1]
            self.assertTrue(is_summary_marker(marker), msg=path)
            original = get_path(self.source, path)[1]
            self.assertEqual(marker["digest"], digest_value(original))
            field = next(f for f in report.fields if f.path == path)
            self.assertEqual(field.status, pv.STATUS_SUMMARY_ONLY)
            self.assertEqual(field.digest, digest_value(original))

        self.assertEqual(get_path(projection, "archive.clerk"), (False, None))

        view_scopes = [s for s in report.view_signatures if s.signer == ORG_SIGNER]
        self.assertEqual(len(view_scopes), 1)
        self.assertTrue(view_scopes[0].verified)
        self.assertEqual(view_scopes[0].key_id, "ed25519:%s" % ORG_KEY_VERSION)

        attestations = report.original_attestations
        self.assertEqual(
            {(s.signer, s.key_id) for s in attestations},
            {(ORG_SIGNER, "ed25519:%s" % ORG_KEY_VERSION)},
        )
        self.assertTrue(all(s.verified is None for s in attestations))

    def test_renewal_purpose_has_a_different_precise_scope(self):
        report = verify_public_view(self.view_renewal, self.public_keys)
        self.assertTrue(report.valid, msg=report.render_text())
        self.assertEqual(report.purpose, "contract_renewal")
        self.assertEqual(report.verifiable_paths, EXPECTED_B_REVEAL)
        self.assertEqual(report.summary_paths, EXPECTED_B_SUMMARY)
        self.assertEqual(sorted(report.withheld_paths), sorted(EXPECTED_B_WITHHELD))

        projection = self.view_renewal["public_view"]["projection"]
        self.assertEqual(
            set(projection["facts"].keys()),
            {"entity_name", "risk_level", "amount_cny"},
        )
        self.assertEqual(projection["facts"]["entity_name"], "杭州云栖示例科技有限公司")
        self.assertTrue(is_summary_marker(projection["facts"]["amount_cny"]))
        self.assertEqual(
            projection["facts"]["amount_cny"]["digest"],
            digest_value(self.source["facts"]["amount_cny"]),
        )
        self.assertNotIn("credit_code", projection["facts"])
        self.assertNotIn("verified", projection["facts"])
        self.assertNotIn("title", projection)
        self.assertNotIn("schema", projection)

    def test_internal_archive_signature_and_business_text_are_hidden(self):
        for view in (self.view_customer, self.view_renewal):
            rendered = json.dumps(view, ensure_ascii=False)
            archive_sig = self.source["signatures"][ARCHIVE_SIGNER][
                "ed25519:%s" % ARCHIVE_KEY_VERSION
            ]
            self.assertNotIn(archive_sig, rendered)
            self.assertNotIn(SECRET_BUSINESS_NOTE, rendered)
            self.assertNotIn(SECRET_ARCHIVE_MEMO, rendered)
            self.assertNotIn(SECRET_CLERK, rendered)

        customer_manifest = self.view_customer["public_view"]
        self.assertNotIn(ARCHIVE_SIGNER, self.view_customer["signatures"])
        self.assertNotIn(ARCHIVE_SIGNER, customer_manifest["original_signatures"])
        self.assertEqual(customer_manifest["hidden_signers"], [ARCHIVE_SIGNER])

        renewal_manifest = self.view_renewal["public_view"]
        self.assertNotIn(ARCHIVE_SIGNER, self.view_renewal["signatures"])
        self.assertNotIn(ARCHIVE_SIGNER, renewal_manifest["original_signatures"])
        self.assertEqual(renewal_manifest["hidden_signers"], [ARCHIVE_SIGNER])

    def test_public_side_cannot_verify_hidden_archive_even_with_key(self):
        # The customer verifier may hold the archive verify key, but the
        # public view simply does not contain the archive signature.
        report = verify_public_view(self.view_customer, self.all_keys)
        self.assertTrue(report.view_valid)
        archive_view_scopes = [
            s for s in report.view_signatures if s.signer == ARCHIVE_SIGNER
        ]
        self.assertEqual(len(archive_view_scopes), 1)
        self.assertFalse(archive_view_scopes[0].present)
        self.assertIsNone(archive_view_scopes[0].verified)
        self.assertEqual(report.hidden_signers, [ARCHIVE_SIGNER])

        with self.assertRaises(SignatureVerifyException):
            verify_signed_json(self.view_customer, ARCHIVE_SIGNER, self.archive_vk)

        # The retained organisation view signature still verifies with stock
        # signedjson machinery.
        verify_signed_json(self.view_customer, ORG_SIGNER, self.org_vk)

    def test_unsigned_block_is_compatible_and_not_signature_covered(self):
        # The source unsigned block is carried into the view unchanged.
        self.assertEqual(
            self.view_customer["unsigned"]["channel"],
            self.source["unsigned"]["channel"],
        )
        self.assertEqual(
            self.view_customer["unsigned"]["received_at"],
            self.source["unsigned"]["received_at"],
        )
        # unsigned is excluded from the signed message, exactly as in
        # signedjson's own contract: changing it does not invalidate the view
        # signature, while changing a protected fact does.
        self.view_customer["unsigned"]["channel"] = "tampered-channel"
        verify_signed_json(self.view_customer, ORG_SIGNER, self.org_vk)
        tampered_fact = copy.deepcopy(self.view_customer)
        tampered_fact["public_view"]["projection"]["case_id"] = "CHANGED"
        with self.assertRaises(SignatureVerifyException):
            verify_signed_json(tampered_fact, ORG_SIGNER, self.org_vk)

    def test_embedded_original_signature_is_distinct_from_view_signature(self):
        manifest = self.view_customer["public_view"]
        original_org_sig = self.source["signatures"][ORG_SIGNER][
            "ed25519:%s" % ORG_KEY_VERSION
        ]
        embedded_org_sig = manifest["original_signatures"][ORG_SIGNER][
            "ed25519:%s" % ORG_KEY_VERSION
        ]
        view_sig = self.view_customer["signatures"][ORG_SIGNER][
            "ed25519:%s" % ORG_KEY_VERSION
        ]
        self.assertEqual(embedded_org_sig, original_org_sig)
        self.assertNotEqual(view_sig, original_org_sig)
        # Each signature verifies against its own payload layer.
        verify_signed_json(self.source, ORG_SIGNER, self.org_vk)
        verify_signed_json(self.view_customer, ORG_SIGNER, self.org_vk)

    def test_internal_audit_full_verification_with_source(self):
        report = verify_public_view(
            self.view_customer,
            self.public_keys,
            source=self.source,
            source_keys=self.all_keys,
        )
        self.assertTrue(report.valid, msg=report.render_text())
        self.assertTrue(report.source_binding_verified)
        self.assertTrue(report.summary_digests_verified)
        self.assertTrue(report.projection_faithful)
        source_results = {s.signer: s.verified for s in report.source_signatures}
        self.assertEqual(
            source_results,
            {ORG_SIGNER: True, ARCHIVE_SIGNER: True},
        )

        text_report = report.render_text()
        self.assertIn("overall: VALID", text_report)
        self.assertIn(ARCHIVE_SIGNER, text_report)
        self.assertIn("source signature internal-archive", text_report)

        serializable = json.dumps(report.to_dict(), ensure_ascii=False)
        self.assertIn("external_customer", serializable)

    def test_check_public_view_raises_on_wrong_key(self):
        with self.assertRaises(PublicViewVerificationError):
            check_public_view(self.view_customer, {ORG_SIGNER: self.archive_vk})

    def test_naive_redaction_cannot_impersonate_original(self):
        # A hand-redacted object that keeps the original organisation
        # signature is the "deleted object disguised as original" anti-
        # pattern: the old signature no longer covers the payload.
        naive = copy.deepcopy(self.source)
        del naive["signatures"][ARCHIVE_SIGNER]
        naive["business_note"] = "业务说明已删除"
        del naive["archive"]["internal_memo"]
        del naive["archive"]["clerk"]

        self.assertFalse(is_public_view(naive))
        report = verify_public_view(naive, self.public_keys)
        self.assertFalse(report.is_public_view)
        self.assertFalse(report.valid)
        with self.assertRaises(SignatureVerifyException):
            verify_signed_json(naive, ORG_SIGNER, self.org_vk)

        # The sanctioned view is a different, marked artifact that verifies
        # cleanly with the published key.
        check_public_view(self.view_customer, self.public_keys)

    def test_tampering_with_facts_digests_or_binding_is_detected(self):
        tampered_fact = copy.deepcopy(self.view_customer)
        tampered_fact["public_view"]["projection"]["case_id"] = "FORGED"
        report = verify_public_view(tampered_fact, self.public_keys)
        self.assertFalse(report.valid)
        self.assertFalse(report.view_signatures[0].verified)

        tampered_digest = copy.deepcopy(self.view_customer)
        marker = tampered_digest["public_view"]["projection"]["business_note"]
        marker["digest"] = "sha256:" + "0" * 64
        report = verify_public_view(tampered_digest, self.public_keys)
        self.assertFalse(report.valid)

        tampered_binding = copy.deepcopy(self.view_customer)
        tampered_binding["public_view"]["source"]["digest"] = "sha256:" + "f" * 64
        report = verify_public_view(tampered_binding, self.public_keys)
        self.assertFalse(report.valid)

        # A view signed by an unrelated key is rejected.
        stranger_key = generate_signing_key("stranger")
        stranger_vk = get_verify_key(stranger_key)
        report = verify_public_view(self.view_customer, {ORG_SIGNER: stranger_vk})
        self.assertFalse(report.valid)

    def test_offline_generation_is_deterministic(self):
        from canonicaljson import encode_canonical_json

        first = create_public_view(
            self.source,
            PURPOSE_CUSTOMER,
            ORG_SIGNER,
            self.org_key,
            generated_at=GENERATED_AT,
        )
        second = create_public_view(
            self.source,
            PURPOSE_CUSTOMER,
            ORG_SIGNER,
            self.org_key,
            generated_at=GENERATED_AT,
        )
        self.assertEqual(encode_canonical_json(first), encode_canonical_json(second))

    def test_policy_dict_roundtrip_and_validation(self):
        roundtrip = PurposeList.from_dict(PURPOSE_CUSTOMER.to_dict())
        self.assertEqual(roundtrip.name, PURPOSE_CUSTOMER.name)
        self.assertEqual(
            [rule.path for rule in roundtrip.rules],
            [rule.path for rule in PURPOSE_CUSTOMER.rules],
        )
        self.assertEqual(roundtrip.hide_signers, PURPOSE_CUSTOMER.hide_signers)

        shorthand = PurposeList.from_dict(
            {
                "name": "shorthand",
                "reveal": ["case_id"],
                "summarize": ["business_note"],
                "omit": ["archive.clerk"],
                "hide_signers": [ARCHIVE_SIGNER],
            }
        )
        self.assertEqual(
            [(r.path, r.mode) for r in shorthand.rules],
            [
                ("case_id", MODE_REVEAL),
                ("business_note", MODE_SUMMARIZE),
                ("archive.clerk", MODE_OMIT),
            ],
        )

        with self.assertRaises(pv.PublicViewError):
            PurposeList("bad", [pv.FieldRule(path="", mode=MODE_REVEAL)])
        with self.assertRaises(pv.PublicViewError):
            PurposeList("bad", [pv.FieldRule(path="case_id", mode="nope")])
        with self.assertRaises(pv.PublicViewError):
            create_public_view(
                self.source,
                purpose_list("missing-path", reveal=["does.not.exist"]),
                ORG_SIGNER,
                self.org_key,
            )

    def test_alias_modules_expose_same_api(self):
        from signedjson.publicview import (
            create_public_view as create_via_publicview,
            verify_public_view as verify_via_publicview,
        )
        from signedjson.redaction import redact_json, redact_signed_object
        from signedjson.disclosure import (
            DisclosurePolicy,
            verify_disclosure_view,
        )

        view = create_via_publicview(
            self.source, PURPOSE_CUSTOMER, ORG_SIGNER, self.org_key
        )
        report = verify_via_publicview(view, self.public_keys)
        self.assertTrue(report.valid)

        redacted, dispositions = redact_json(
            pv.source_protected_object(self.source), PURPOSE_CUSTOMER
        )
        self.assertIn("case_id", redacted)
        self.assertTrue(
            any(
                d["path"] == "business_note" and d["mode"] == MODE_SUMMARIZE
                for d in dispositions
            )
        )
        projection, _ = redact_signed_object(self.source, PURPOSE_CUSTOMER)
        self.assertTrue(is_summary_marker(projection["business_note"]))

        policy = DisclosurePolicy.from_dict(PURPOSE_CUSTOMER.to_dict())
        report = verify_disclosure_view(view, self.public_keys)
        self.assertEqual(policy.name, "external_customer")
        self.assertTrue(report.valid)

    def test_cli_build_verify_and_tamper_offline(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            source_path = tmp_path / "source.json"
            policy_path = tmp_path / "policy.json"
            signing_key_path = tmp_path / "org-signing.key"
            org_verify_path = tmp_path / "org-verify.key"
            archive_verify_path = tmp_path / "archive-verify.key"
            view_path = tmp_path / "customer-view.json"

            source_path.write_text(
                json.dumps(self.source, ensure_ascii=False), encoding="utf-8"
            )
            policy_path.write_text(
                json.dumps(PURPOSE_CUSTOMER.to_dict(), ensure_ascii=False),
                encoding="utf-8",
            )
            with signing_key_path.open("w", encoding="utf-8") as stream:
                write_signing_keys(stream, [self.org_key])
            org_verify_path.write_text(
                "ed25519 %s %s%s"
                % (
                    ORG_KEY_VERSION,
                    encode_verify_key_base64(self.org_vk),
                    LINE_ENDING,
                ),
                encoding="utf-8",
            )
            archive_verify_path.write_text(
                "ed25519 %s %s%s"
                % (
                    ARCHIVE_KEY_VERSION,
                    encode_verify_key_base64(self.archive_vk),
                    LINE_ENDING,
                ),
                encoding="utf-8",
            )

            env = dict(os.environ)
            env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
            base_cmd = [sys.executable, "-m", "signedjson.public_view"]

            build = subprocess.run(
                base_cmd
                + [
                    "build",
                    "--source",
                    str(source_path),
                    "--policy",
                    str(policy_path),
                    "--signing-key",
                    str(signing_key_path),
                    "--signer-name",
                    ORG_SIGNER,
                    "--generated-at",
                    GENERATED_AT,
                    "--output",
                    str(view_path),
                ],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(build.returncode, 0, msg=build.stderr)
            self.assertTrue(view_path.exists())

            verify = subprocess.run(
                base_cmd
                + [
                    "verify",
                    "--view",
                    str(view_path),
                    "--verify-key",
                    "%s=%s" % (ORG_SIGNER, org_verify_path),
                ],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(verify.returncode, 0, msg=verify.stderr)
            report_json = json.loads(verify.stdout)
            self.assertTrue(report_json["valid"])
            self.assertEqual(report_json["verifiable_paths"], EXPECTED_A_REVEAL)
            self.assertEqual(report_json["summary_paths"], EXPECTED_A_SUMMARY)

            full_verify = subprocess.run(
                base_cmd
                + [
                    "verify",
                    "--view",
                    str(view_path),
                    "--format",
                    "text",
                    "--verify-key",
                    "%s=%s" % (ORG_SIGNER, org_verify_path),
                    "--source",
                    str(source_path),
                    "--source-verify-key",
                    "%s=%s" % (ORG_SIGNER, org_verify_path),
                    "--source-verify-key",
                    "%s=%s" % (ARCHIVE_SIGNER, archive_verify_path),
                ],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(full_verify.returncode, 0, msg=full_verify.stderr)
            self.assertIn("overall: VALID", full_verify.stdout)
            self.assertIn(
                "source signature internal-archive ed25519:%s [VERIFIED]"
                % ARCHIVE_KEY_VERSION,
                full_verify.stdout,
            )

            tampered = json.loads(view_path.read_text(encoding="utf-8"))
            tampered["public_view"]["projection"]["result"] = "rejected"
            view_path.write_text(
                json.dumps(tampered, ensure_ascii=False), encoding="utf-8"
            )
            tampered_verify = subprocess.run(
                base_cmd
                + [
                    "verify",
                    "--view",
                    str(view_path),
                    "--verify-key",
                    "%s=%s" % (ORG_SIGNER, org_verify_path),
                ],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(tampered_verify.returncode, 1)
            tampered_report = json.loads(tampered_verify.stdout)
            self.assertFalse(tampered_report["valid"])


if __name__ == "__main__":
    unittest.main()
