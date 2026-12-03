# -*- coding: utf-8 -*-

"""Tests for the optional field-category claim authorization layer."""

import json
import unittest

from unpaddedbase64 import encode_base64

from signedjson.claims import (
    AUTH_GRANTED,
    AUTH_NOT_GRANTED,
    AUTH_REVOKED,
    AuthorizationRegistry,
    AuthorizationView,
    ClaimSchema,
    Grant,
    KeyRing,
    Revocation,
    STATUS_ACCEPTED,
    STATUS_MISSING_SIGNATURE,
    STATUS_NOT_AUTHORIZED,
    STATUS_REVOKED,
    STATUS_SIGNATURE_INVALID,
    STATUS_UNKNOWN_CATEGORY,
    STATUS_UNKNOWN_SIGNER,
    evaluate_claims,
)
from signedjson.key import generate_signing_key, get_verify_key
from signedjson.sign import SignatureVerifyException, sign_json, verify_signed_json

ENTITY_A = "supplier-packaging"
ENTITY_B = "license-authority"
CATEGORY_PACKAGING = "packaging"
CATEGORY_LICENSE = "license"
LINE_ALPHA = "line-alpha"
LINE_BETA = "line-beta"
ALPHA_LABEL = "product_line=%s" % LINE_ALPHA
BETA_LABEL = "product_line=%s" % LINE_BETA

KNOWN_CATEGORIES = [CATEGORY_PACKAGING, CATEGORY_LICENSE]


def build_checklist():
    """Fresh delivery checklist with two categories, a composite and an unknown."""
    return {
        "checklist_id": "DELIVERY-CHECKLIST-20261203-099",
        "title": "Delivery checklist: packaging and license confirmations",
        "program": "compliance-field-category-claims/v1",
        "issued_at": "2026-12-03T09:00:00+08:00",
        "items": [
            {
                "item_id": "PKG-ALPHA-001",
                "field": "outer_packaging",
                "field_label": "Outer packaging field",
                "category": CATEGORY_PACKAGING,
                "product_line": LINE_ALPHA,
                "value": {
                    "material": "corrugated-board",
                    "layers": 5,
                    "sealing": "pressure-sensitive-tape",
                    "moisture_barrier": True,
                },
            },
            {
                "item_id": "PKG-BETA-001",
                "field": "inner_packaging",
                "field_label": "Inner packaging field",
                "category": CATEGORY_PACKAGING,
                "product_line": LINE_BETA,
                "value": {"bag_material": "pe", "food_contact": True, "seal_strength_n": 42},
            },
            {
                "item_id": "LIC-ALPHA-001",
                "field": "license_certificate",
                "field_label": "License field for alpha line",
                "category": CATEGORY_LICENSE,
                "product_line": LINE_ALPHA,
                "value": {
                    "license_no": "LIC-ED-ALPHA-2026-0001",
                    "issuer": "test-license-authority",
                    "valid_until": "2027-12-31",
                },
            },
            {
                "item_id": "LIC-BETA-001",
                "field": "license_certificate",
                "field_label": "License field for beta line",
                "category": CATEGORY_LICENSE,
                "product_line": LINE_BETA,
                "value": {
                    "license_no": "LIC-ED-BETA-2026-0002",
                    "issuer": "test-license-authority",
                    "valid_until": "2027-12-31",
                },
            },
            {
                "item_id": "COMBO-ALPHA-001",
                "field": "packaging_license_combo",
                "field_label": "Composite field: packaging plus license",
                "categories": [CATEGORY_PACKAGING, CATEGORY_LICENSE],
                "product_line": LINE_ALPHA,
                "value": {
                    "packaging_summary": "outer and inner packaging confirmed",
                    "license_ref": "LIC-ED-ALPHA-2026-0001",
                },
            },
            {
                "item_id": "BIZ-UNKNOWN-001",
                "field": "carbon_footprint_metric",
                "field_label": "Unknown business field outside the category catalog",
                "category": "carbon_footprint",
                "product_line": LINE_ALPHA,
                "value": {"kg_co2e_per_unit": 1.234, "method": "test-method"},
            },
        ],
    }


def build_registry(with_revocation=False):
    registry = AuthorizationRegistry(known_categories=KNOWN_CATEGORIES)
    registry.add_grant(
        ENTITY_A, CATEGORY_PACKAGING, {"product_line": LINE_ALPHA},
        grant_id="GRANT-A-PKG-ALPHA", granted_at="2026-12-03T09:00:00+08:00",
        reason="Compliance group authorizes supplier A for alpha packaging",
    )
    registry.add_grant(
        ENTITY_A, CATEGORY_PACKAGING, {"product_line": LINE_BETA},
        grant_id="GRANT-A-PKG-BETA", granted_at="2026-12-03T09:00:00+08:00",
        reason="Compliance group authorizes supplier A for beta packaging",
    )
    registry.add_grant(
        ENTITY_B, CATEGORY_LICENSE, {"product_line": LINE_ALPHA},
        grant_id="GRANT-B-LIC-ALPHA", granted_at="2026-12-03T09:00:00+08:00",
        reason="Entity B is qualified for alpha license fields",
    )
    registry.add_grant(
        ENTITY_B, CATEGORY_LICENSE, {"product_line": LINE_BETA},
        grant_id="GRANT-B-LIC-BETA", granted_at="2026-12-03T09:00:00+08:00",
        reason="Entity B is qualified for beta license fields",
    )
    if with_revocation:
        registry.revoke(
            ENTITY_A, CATEGORY_PACKAGING, {"product_line": LINE_ALPHA},
            revocation_id="REV-A-PKG-ALPHA-20261203",
            revoked_at="2026-12-03T15:30:00+08:00",
            reason="Only supplier A alpha product-line packaging qualification is revoked",
        )
    return registry


def sign_delivery(checklist=None, key_a=None, key_b=None):
    checklist = checklist if checklist is not None else build_checklist()
    key_a = key_a if key_a is not None else generate_signing_key("supplier-a")
    key_b = key_b if key_b is not None else generate_signing_key("license-b")
    signed = sign_json(checklist, ENTITY_A, key_a)
    signed = sign_json(signed, ENTITY_B, key_b)
    ring = KeyRing()
    ring.register(ENTITY_A, get_verify_key(key_a))
    ring.register(ENTITY_B, get_verify_key(key_b))
    return signed, ring, key_a, key_b


class ClaimsScenarioTestCase(unittest.TestCase):
    def setUp(self):
        self.signed, self.ring, self.key_a, self.key_b = sign_delivery()
        self.registry = build_registry()
        self.publication = evaluate_claims(
            self.signed, self.ring, self.registry.snapshot(),
            mode="publication_proof", evaluated_at="2026-12-03T09:05:00+08:00",
        )
        self.registry.revoke(
            ENTITY_A, CATEGORY_PACKAGING, {"product_line": LINE_ALPHA},
            revocation_id="REV-A-PKG-ALPHA-20261203",
            revoked_at="2026-12-03T15:30:00+08:00",
        )
        self.current = evaluate_claims(
            self.signed, self.ring, self.registry.snapshot(),
            mode="current_review", evaluated_at="2026-12-03T16:00:00+08:00",
        )

    def conclusion(self, report, category, label):
        return report.category_conclusions[category][label]

    def field_result(self, report, item_id):
        return next(field for field in report.fields if field.item_id == item_id)

    def test_original_signature_verification_remains_the_basis(self):
        verify_signed_json(self.signed, ENTITY_A, get_verify_key(self.key_a))
        verify_signed_json(self.signed, ENTITY_B, get_verify_key(self.key_b))
        self.assertTrue(self.publication.proof_intact)
        self.assertTrue(self.current.proof_intact)
        self.assertEqual(
            self.current.signature_summary,
            {"present": 2, "valid": 2, "invalid": 0, "unverifiable": 0},
        )
        self.assertEqual(
            {(r.entity, r.key_id) for r in self.current.signature_results},
            {(ENTITY_A, "ed25519:supplier-a"), (ENTITY_B, "ed25519:license-b")},
        )
        self.assertIn("signatures", self.signed)
        self.assertEqual(
            set(self.signed["signatures"]), {ENTITY_A, ENTITY_B}
        )

    def test_publication_proof_accepts_every_known_category(self):
        expected = [
            (CATEGORY_PACKAGING, ALPHA_LABEL, ENTITY_A, "PKG-ALPHA-001"),
            (CATEGORY_PACKAGING, BETA_LABEL, ENTITY_A, "PKG-BETA-001"),
            (CATEGORY_LICENSE, ALPHA_LABEL, ENTITY_B, "LIC-ALPHA-001"),
            (CATEGORY_LICENSE, BETA_LABEL, ENTITY_B, "LIC-BETA-001"),
        ]
        for category, label, signer, item_id in expected:
            conclusion = self.conclusion(self.publication, category, label)
            self.assertEqual(conclusion["status"], STATUS_ACCEPTED, conclusion)
            self.assertTrue(conclusion["accepted"])
            self.assertEqual(conclusion["signers"], [signer])
            self.assertIn(item_id, conclusion["item_ids"])

        combo = self.field_result(self.publication, "COMBO-ALPHA-001")
        self.assertEqual(combo.status, STATUS_ACCEPTED)
        self.assertTrue(combo.accepted)
        self.assertFalse(combo.partial)
        self.assertEqual(
            {c.category for c in combo.category_results},
            {CATEGORY_PACKAGING, CATEGORY_LICENSE},
        )

    def test_unknown_business_field_has_explicit_result_in_both_views(self):
        for report in (self.publication, self.current):
            unknown = self.field_result(report, "BIZ-UNKNOWN-001")
            self.assertEqual(unknown.status, STATUS_UNKNOWN_CATEGORY)
            self.assertFalse(unknown.accepted)
            self.assertEqual(unknown.category_results[0].status, STATUS_UNKNOWN_CATEGORY)
            self.assertEqual(unknown.category_results[0].roles, [])
            self.assertTrue(
                any(flag.startswith("unknown_category:BIZ-UNKNOWN-001")
                    for flag in report.review_flags)
            )
            conclusion = report.category_conclusions["carbon_footprint"][ALPHA_LABEL]
            self.assertEqual(conclusion["status"], STATUS_UNKNOWN_CATEGORY)
            self.assertFalse(conclusion["accepted"])

    def test_scoped_revocation_takes_effect_only_locally(self):
        revoked_pkg_alpha = self.conclusion(self.current, CATEGORY_PACKAGING, ALPHA_LABEL)
        self.assertEqual(revoked_pkg_alpha["status"], STATUS_REVOKED)
        self.assertFalse(revoked_pkg_alpha["accepted"])
        self.assertEqual(revoked_pkg_alpha["signers"], [ENTITY_A])
        self.assertIn(
            "REV-A-PKG-ALPHA-20261203", " ".join(revoked_pkg_alpha["reasons"])
        )

        # Same supplier, different product line: still accepted.
        self.assertEqual(
            self.conclusion(self.current, CATEGORY_PACKAGING, BETA_LABEL)["status"],
            STATUS_ACCEPTED,
        )
        # The other qualified entity and its license categories are untouched.
        self.assertEqual(
            self.conclusion(self.current, CATEGORY_LICENSE, ALPHA_LABEL)["status"],
            STATUS_ACCEPTED,
        )
        self.assertEqual(
            self.conclusion(self.current, CATEGORY_LICENSE, BETA_LABEL)["status"],
            STATUS_ACCEPTED,
        )
        # The publication-time snapshot keeps the historical acceptance proof.
        self.assertEqual(
            self.conclusion(self.publication, CATEGORY_PACKAGING, ALPHA_LABEL)["status"],
            STATUS_ACCEPTED,
        )
        # Cryptographic proof survives the business revocation.
        self.assertTrue(self.current.proof_intact)

    def test_composite_field_is_partial_when_one_category_revoked(self):
        combo = self.field_result(self.current, "COMBO-ALPHA-001")
        self.assertFalse(combo.accepted)
        self.assertTrue(combo.partial)
        self.assertEqual(combo.status, STATUS_REVOKED)
        by_category = {c.category: c for c in combo.category_results}
        self.assertEqual(by_category[CATEGORY_PACKAGING].status, STATUS_REVOKED)
        self.assertFalse(by_category[CATEGORY_PACKAGING].accepted)
        self.assertEqual(
            by_category[CATEGORY_PACKAGING].status, STATUS_REVOKED
        )
        revoked_role = next(
            role
            for role in by_category[CATEGORY_PACKAGING].roles
            if role.entity == ENTITY_A
        )
        self.assertEqual(
            revoked_role.revocation_id, "REV-A-PKG-ALPHA-20261203"
        )
        self.assertEqual(revoked_role.authorization_status, AUTH_REVOKED)
        self.assertEqual(by_category[CATEGORY_LICENSE].status, STATUS_ACCEPTED)
        self.assertTrue(by_category[CATEGORY_LICENSE].accepted)

        standalone = self.field_result(self.current, "PKG-ALPHA-001")
        self.assertEqual(standalone.status, STATUS_REVOKED)
        self.assertFalse(standalone.partial)

    def test_report_serializes_to_json(self):
        payload = self.current.to_dict()
        encoded = json.dumps(payload, ensure_ascii=False)
        self.assertIn("REV-A-PKG-ALPHA-20261203", encoded)
        self.assertEqual(payload["mode"], "current_review")
        self.assertEqual(payload["document_id"], "DELIVERY-CHECKLIST-20261203-099")
        self.assertTrue(payload["review_required"])
        self.assertFalse(payload["accepted"])
        self.assertEqual(payload["counts"]["fields"], 6)
        self.assertEqual(payload["counts"]["revoked"], 2)


class SignatureAndPolicyFailureTestCase(unittest.TestCase):
    def test_tampered_payload_invalidates_both_signatures(self):
        signed, ring, key_a, _key_b = sign_delivery()
        signed["items"][0]["value"]["material"] = "tampered-material"

        report = evaluate_claims(signed, ring, build_registry().snapshot())
        self.assertFalse(report.proof_intact)
        invalid_entities = {
            result.entity
            for result in report.signature_results
            if result.status == STATUS_SIGNATURE_INVALID
        }
        self.assertEqual(invalid_entities, {ENTITY_A, ENTITY_B})
        conclusion = report.category_conclusions[CATEGORY_PACKAGING][ALPHA_LABEL]
        self.assertEqual(conclusion["status"], STATUS_SIGNATURE_INVALID)
        with self.assertRaises(SignatureVerifyException):
            verify_signed_json(signed, ENTITY_A, get_verify_key(key_a))

    def test_tampered_single_signature_does_not_affect_other_role(self):
        signed, ring, _key_a, _key_b = sign_delivery()
        key_id = "ed25519:supplier-a"
        signed["signatures"][ENTITY_A][key_id] = encode_base64(b"x" * 64)

        report = evaluate_claims(signed, ring, build_registry().snapshot())
        a_results = [r for r in report.signature_results if r.entity == ENTITY_A]
        b_results = [r for r in report.signature_results if r.entity == ENTITY_B]
        self.assertEqual(a_results[0].status, STATUS_SIGNATURE_INVALID)
        self.assertFalse(a_results[0].valid)
        self.assertTrue(all(result.valid for result in b_results))

        conclusion = report.category_conclusions[CATEGORY_PACKAGING][ALPHA_LABEL]
        self.assertEqual(conclusion["status"], STATUS_SIGNATURE_INVALID)
        self.assertEqual(conclusion["signers"], [ENTITY_A])

    def test_document_without_signatures_reports_missing(self):
        report = evaluate_claims(build_checklist(), KeyRing(), build_registry().snapshot())
        self.assertEqual(report.signature_results, [])
        self.assertFalse(report.proof_intact)
        for category in (CATEGORY_PACKAGING, CATEGORY_LICENSE):
            for label in (ALPHA_LABEL, BETA_LABEL):
                self.assertEqual(
                    report.category_conclusions[category][label]["status"],
                    STATUS_MISSING_SIGNATURE,
                )
        self.assertIn("no_signatures_present", report.review_flags)

    def test_signature_without_registered_key_is_unknown_signer(self):
        signed, _ring, _key_a, _key_b = sign_delivery()
        report = evaluate_claims(signed, KeyRing(), build_registry().snapshot())
        self.assertEqual(len(report.signature_results), 2)
        self.assertTrue(
            all(
                result.status == STATUS_UNKNOWN_SIGNER and not result.verifiable
                for result in report.signature_results
            )
        )
        conclusion = report.category_conclusions[CATEGORY_PACKAGING][ALPHA_LABEL]
        self.assertEqual(conclusion["status"], STATUS_UNKNOWN_SIGNER)

    def test_valid_signature_from_unauthorized_entity(self):
        checklist = build_checklist()
        key_b = generate_signing_key("license-b")
        signed = sign_json(checklist, ENTITY_B, key_b)
        ring = KeyRing().register(ENTITY_B, get_verify_key(key_b))
        registry = AuthorizationRegistry(known_categories=KNOWN_CATEGORIES)
        registry.add_grant(ENTITY_A, CATEGORY_PACKAGING, {"product_line": LINE_ALPHA})

        report = evaluate_claims(signed, ring, registry.snapshot())
        conclusion = report.category_conclusions[CATEGORY_PACKAGING][ALPHA_LABEL]
        self.assertEqual(conclusion["status"], STATUS_NOT_AUTHORIZED)
        self.assertFalse(conclusion["accepted"])
        pkg_field = next(
            field for field in report.fields if field.item_id == "PKG-ALPHA-001"
        )
        pkg_category = pkg_field.category_results[0]
        self.assertEqual(pkg_category.status, STATUS_NOT_AUTHORIZED)
        role = pkg_category.roles[0]
        self.assertEqual(role.entity, ENTITY_B)
        self.assertTrue(role.signature_valid)
        self.assertEqual(role.authorization_status, AUTH_NOT_GRANTED)

    def test_entity_with_two_keys_is_aggregated(self):
        key_v1 = generate_signing_key("v1")
        key_v2 = generate_signing_key("v2")
        signed = sign_json(build_checklist(), ENTITY_A, key_v1)
        signed = sign_json(signed, ENTITY_A, key_v2)
        ring = KeyRing()
        ring.register(ENTITY_A, get_verify_key(key_v1))
        ring.register(ENTITY_A, get_verify_key(key_v2))
        registry = AuthorizationRegistry(known_categories=KNOWN_CATEGORIES)
        registry.add_grant(ENTITY_A, CATEGORY_PACKAGING, {"product_line": LINE_ALPHA})

        report = evaluate_claims(signed, ring, registry.snapshot())
        self.assertEqual(report.signature_summary["present"], 2)
        self.assertTrue(report.proof_intact)
        conclusion = report.category_conclusions[CATEGORY_PACKAGING][ALPHA_LABEL]
        self.assertEqual(conclusion["status"], STATUS_ACCEPTED)
        self.assertEqual(conclusion["signers"], [ENTITY_A])


class PolicyScopeTestCase(unittest.TestCase):
    def test_broad_grant_with_scoped_revocation(self):
        registry = AuthorizationRegistry()
        registry.add_grant(ENTITY_A, CATEGORY_PACKAGING, {})
        registry.revoke(
            ENTITY_A, CATEGORY_PACKAGING, {"product_line": LINE_ALPHA},
            revocation_id="R1",
        )
        view = registry.snapshot()
        self.assertEqual(
            view.decide(ENTITY_A, CATEGORY_PACKAGING, {"product_line": LINE_ALPHA}).status,
            AUTH_REVOKED,
        )
        self.assertEqual(
            view.decide(ENTITY_A, CATEGORY_PACKAGING, {"product_line": LINE_BETA}).status,
            AUTH_GRANTED,
        )
        self.assertEqual(
            view.decide(ENTITY_A, CATEGORY_LICENSE, {"product_line": LINE_ALPHA}).status,
            AUTH_NOT_GRANTED,
        )

    def test_revocation_scope_dimensions_are_subset_constraints(self):
        view = AuthorizationView(
            grants=(
                Grant(
                    entity=ENTITY_A, category=CATEGORY_PACKAGING, scope={}
                ),
            ),
            revocations=(
                Revocation(
                    entity=ENTITY_A, category=CATEGORY_PACKAGING, scope={"region": "cn"}
                ),
            ),
        )
        self.assertEqual(
            view.decide(ENTITY_A, CATEGORY_PACKAGING, {"product_line": LINE_ALPHA}).status,
            AUTH_GRANTED,
        )
        self.assertEqual(
            view.decide(
                ENTITY_A, CATEGORY_PACKAGING,
                {"region": "cn", "product_line": LINE_ALPHA},
            ).status,
            AUTH_REVOKED,
        )

    def test_known_categories_catalog(self):
        view = AuthorizationView(known_categories=frozenset([CATEGORY_PACKAGING]))
        self.assertTrue(view.is_known_category(CATEGORY_PACKAGING))
        self.assertFalse(view.is_known_category(CATEGORY_LICENSE))

    def test_evaluate_accepts_registry_or_view(self):
        signed, ring, _key_a, _key_b = sign_delivery()
        registry = build_registry(with_revocation=True)
        via_registry = evaluate_claims(signed, ring, registry)
        via_view = evaluate_claims(signed, ring, registry.snapshot())
        self.assertEqual(
            via_registry.category_conclusions[CATEGORY_PACKAGING][ALPHA_LABEL]["status"],
            STATUS_REVOKED,
        )
        self.assertEqual(
            via_view.category_conclusions[CATEGORY_PACKAGING][ALPHA_LABEL]["status"],
            STATUS_REVOKED,
        )


class CustomSchemaTestCase(unittest.TestCase):
    def test_custom_key_names(self):
        checklist = {
            "checklist_id": "CUSTOM-1",
            "rows": [
                {
                    "id": "ROW-1",
                    "name": "custom-field",
                    "kind": CATEGORY_PACKAGING,
                    "line": LINE_ALPHA,
                    "payload": {"ok": True},
                }
            ],
        }
        key = generate_signing_key("custom")
        signed = sign_json(checklist, "custom-entity", key)
        ring = KeyRing().register("custom-entity", get_verify_key(key))
        registry = AuthorizationRegistry(known_categories=[CATEGORY_PACKAGING])
        registry.add_grant(
            "custom-entity", CATEGORY_PACKAGING, {"line": LINE_ALPHA}
        )
        schema = ClaimSchema(
            items_key="rows",
            item_id_key="id",
            field_key="name",
            category_key="kind",
            scope_key="line",
        )
        report = evaluate_claims(signed, ring, registry.snapshot(), schema=schema)
        self.assertEqual(report.fields[0].status, STATUS_ACCEPTED)
        conclusion = report.category_conclusions[CATEGORY_PACKAGING]["line=%s" % LINE_ALPHA]
        self.assertEqual(conclusion["status"], STATUS_ACCEPTED)
        self.assertEqual(conclusion["signers"], ["custom-entity"])


if __name__ == "__main__":
    unittest.main()
