# -*- coding: utf-8 -*-

import copy
import unittest

from signedjson.acceptance import verify_package_object, verify_package_objects
from signedjson.key import generate_signing_key, get_verify_key
from signedjson.sign import sign_json


class PackageAcceptanceTestCase(unittest.TestCase):
    def setUp(self):
        self.package_a_signing_key = generate_signing_key("package-a")
        self.package_b_signing_key = generate_signing_key("package-b")

        self.package_a_verify_key = get_verify_key(
            self.package_a_signing_key
        )
        self.package_b_verify_key = get_verify_key(
            self.package_b_signing_key
        )
        self.verify_keys = {
            "package-a": {
                "ed25519:package-a": self.package_a_verify_key,
            },
            "package-b": {
                "ed25519:package-b": self.package_b_verify_key,
            },
        }

        self.object_a = sign_json(
            {"object_id": "object-a", "payload": "alpha"},
            "package-a",
            self.package_a_signing_key,
        )
        self.object_b = sign_json(
            {"object_id": "object-b", "payload": "bravo"},
            "package-b",
            self.package_b_signing_key,
        )

        self.manifest_a = sign_json(
            {
                "package_id": "package-a",
                "object_ids": ["object-a"],
            },
            "package-a",
            self.package_a_signing_key,
        )
        self.manifest_b = sign_json(
            {
                "package_id": "package-b",
                "object_ids": ["object-b"],
            },
            "package-b",
            self.package_b_signing_key,
        )

    def test_accepts_object_from_matching_signed_package(self):
        result = verify_package_object(
            "package-a",
            "object-a",
            self.object_a,
            self.manifest_a,
            self.verify_keys,
        )

        self.assertTrue(result.object_signature_valid)
        self.assertTrue(result.manifest_signature_valid)
        self.assertTrue(result.package_membership_valid)
        self.assertTrue(result.publishable)
        self.assertIn(
            "object signature valid: object-a for package-a "
            "verified with ed25519:package-a",
            result.evidence,
        )
        self.assertIn(
            "publish decision: accepted for package-a",
            result.evidence,
        )

    def test_rejects_swapped_object_without_revoking_its_signature(self):
        result = verify_package_object(
            "package-a",
            "object-b",
            self.object_b,
            self.manifest_a,
            self.verify_keys,
        )

        self.assertTrue(result.object_signature_valid)
        self.assertTrue(result.manifest_signature_valid)
        self.assertFalse(result.package_membership_valid)
        self.assertFalse(result.publishable)
        self.assertIn(
            "object signature valid: object-b for package-b "
            "verified with ed25519:package-b",
            result.evidence,
        )
        self.assertIn(
            "package membership invalid: manifest for package-a does not list object-b",
            result.evidence,
        )
        self.assertIn(
            "publish decision: rejected for package-a",
            result.evidence,
        )

    def test_original_package_still_accepts_swapped_object(self):
        result = verify_package_object(
            "package-b",
            "object-b",
            self.object_b,
            self.manifest_b,
            self.verify_keys,
        )

        self.assertTrue(result.publishable)

    def test_verifies_each_object_in_short_two_package_fixture(self):
        results = verify_package_objects(
            "package-a",
            {
                "object-a": self.object_a,
                "object-b": self.object_b,
            },
            self.manifest_a,
            self.verify_keys,
        )

        self.assertTrue(results["object-a"].publishable)
        self.assertFalse(results["object-b"].publishable)
        self.assertTrue(results["object-b"].object_signature_valid)

    def test_tampered_object_fails_signature_while_manifest_remains_valid(self):
        tampered_object = copy.deepcopy(self.object_a)
        tampered_object["payload"] = "changed"

        result = verify_package_object(
            "package-a",
            "object-a",
            tampered_object,
            self.manifest_a,
            self.verify_keys,
        )

        self.assertFalse(result.object_signature_valid)
        self.assertTrue(result.manifest_signature_valid)
        self.assertTrue(result.package_membership_valid)
        self.assertFalse(result.publishable)

    def test_unsigned_manifest_does_not_establish_package_membership(self):
        unsigned_manifest = {
            "package_id": "package-a",
            "object_ids": ["object-a"],
        }

        result = verify_package_object(
            "package-a",
            "object-a",
            self.object_a,
            unsigned_manifest,
            self.verify_keys,
        )

        self.assertTrue(result.object_signature_valid)
        self.assertFalse(result.manifest_signature_valid)
        self.assertFalse(result.package_membership_valid)
        self.assertFalse(result.publishable)
        self.assertIn(
            "package membership not checked: manifest for package-a is not valid",
            result.evidence,
        )

    def test_object_from_unknown_signer_is_not_trusted(self):
        unknown_signing_key = generate_signing_key("unknown")
        unknown_object = sign_json(
            {"object_id": "unknown-object"},
            "unknown-package",
            unknown_signing_key,
        )

        result = verify_package_object(
            "package-a",
            "unknown-object",
            unknown_object,
            self.manifest_a,
            self.verify_keys,
        )

        self.assertFalse(result.object_signature_valid)
        self.assertTrue(result.manifest_signature_valid)
        self.assertFalse(result.package_membership_valid)
        self.assertFalse(result.publishable)
        self.assertIn(
            "object signature invalid: no verify key for signer unknown-package",
            result.evidence,
        )

    def test_manifest_for_another_package_does_not_establish_membership(self):
        result = verify_package_object(
            "package-a",
            "object-b",
            self.object_b,
            self.manifest_b,
            self.verify_keys,
            manifest_signer="package-b",
        )

        self.assertTrue(result.object_signature_valid)
        self.assertTrue(result.manifest_signature_valid)
        self.assertFalse(result.package_membership_valid)
        self.assertFalse(result.publishable)
        self.assertIn(
            "package membership invalid: manifest package package-b "
            "does not match package-a",
            result.evidence,
        )

    def test_result_exposes_machine_readable_evidence(self):
        result = verify_package_object(
            "package-a",
            "object-a",
            self.object_a,
            self.manifest_a,
            self.verify_keys,
        )

        self.assertEqual(
            result.as_dict(),
            {
                "object_signature_valid": True,
                "manifest_signature_valid": True,
                "package_membership_valid": True,
                "publishable": True,
                "evidence": result.evidence,
            },
        )
