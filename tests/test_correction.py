# -*- coding: utf-8 -*-

import copy
import hashlib
import json
import os
import unittest

import nacl.signing
from unpaddedbase64 import decode_base64

from signedjson.correction import (
    ApprovalContract,
    STATUS_APPROVED,
    STATUS_INVALID,
    STATUS_PENDING,
    SIGNATURE_INVALID,
    SIGNATURE_UNVERIFIED,
    correction_digest,
    recompute_offline,
)
from signedjson.key import decode_verify_key_bytes
from signedjson.sign import sign_json


FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


def _load_fixture(name):
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as f:
        return json.load(f)


def _make_signing_key(label):
    seed = hashlib.sha256(("signedjson-correction-" + label).encode("utf-8")).digest()
    key = nacl.signing.SigningKey(seed)
    key.alg = "ed25519"
    key.version = "2026-11"
    return key


class CorrectionFixtureTestCase(unittest.TestCase):
    def setUp(self):
        self.original = _load_fixture("local_fact_original.json")
        self.approved = _load_fixture("correction_approved.json")
        self.pending = _load_fixture("correction_pending.json")
        self.raw_keys = _load_fixture("correction_verify_keys.json")
        self.keyring = {
            signer: {
                key_id: decode_verify_key_bytes(key_id, decode_base64(key_base64))
                for key_id, key_base64 in keys.items()
            }
            for signer, keys in self.raw_keys.items()
        }
        self.two_signer_contract = ApprovalContract(
            ("trading", "operations"), min_signers=2
        )
        self.one_signer_contract = ApprovalContract(
            ("trading", "operations"), min_signers=1
        )

    def _recompute(self, correction, contract=None):
        return recompute_offline(
            self.original,
            correction,
            self.keyring,
            contract or self.two_signer_contract,
        )

    def _resign_with_alice(self, correction):
        correction["signatures"] = {}
        sign_json(correction, "alice", _make_signing_key("alice"))

    def test_approved_correction_meets_the_contract(self):
        result = self._recompute(self.approved)

        self.assertEqual(result.status, STATUS_APPROVED)
        self.assertTrue(result.contract.approved)
        self.assertEqual(result.reasons, ())
        self.assertEqual(result.original_signature_integrity, "valid")
        self.assertEqual(result.correction_signature_integrity, "valid")
        self.assertIs(result.original, self.original)
        self.assertIs(result.correction, self.approved)

        self.assertTrue(result.relationship.valid)
        self.assertEqual(result.relationship.changed_declarations, ("shipment.route",))
        self.assertEqual(result.contract.counted_signers, ("alice", "bob"))
        self.assertEqual(result.contract.covered_roles, ("operations", "trading"))
        self.assertEqual(result.contract.missing_roles, ())
        self.assertEqual(result.contract.missing_signers, 0)
        self.assertEqual(result.contract.missing_declarations, ())
        self.assertEqual(result.approved_declarations, ("shipment.route",))

    def test_dual_role_signer_counts_as_one_contract_signer(self):
        result = self._recompute(self.pending)

        self.assertEqual(result.status, STATUS_PENDING)
        self.assertEqual(result.correction_signature_integrity, "valid")
        self.assertTrue(result.relationship.valid)

        alice = result.approvals[0]
        self.assertEqual(alice.signer, "alice")
        self.assertEqual(alice.roles, ("trading", "operations"))
        self.assertTrue(alice.signature_valid)
        self.assertTrue(alice.scope_valid)
        self.assertTrue(alice.counted)
        self.assertEqual(result.contract.counted_signers, ("alice",))
        self.assertEqual(result.contract.covered_roles, ("operations", "trading"))

    def test_pending_correction_is_only_one_signer_short(self):
        self.assertEqual(self.approved["fact"], self.pending["fact"])
        self.assertEqual(
            set(self.approved["approvals"]) - set(self.pending["approvals"]),
            {"bob"},
        )
        self.assertEqual(
            set(self.approved["signatures"]) - set(self.pending["signatures"]),
            {"bob"},
        )

        result = self._recompute(self.pending)

        self.assertEqual(result.status, STATUS_PENDING)
        self.assertEqual(result.contract.missing_roles, ())
        self.assertEqual(result.contract.missing_signers, 1)
        self.assertEqual(result.contract.missing_declarations, ())
        self.assertEqual(result.reasons, ("missing 1 distinct signer",))
        self.assertEqual(result.approved_declarations, ("shipment.route",))
        self.assertFalse(result.contract.approved)
        self.assertTrue(
            all(check.valid for check in result.correction_signature_checks)
        )

    def test_same_pending_document_can_meet_a_one_signer_contract(self):
        result = self._recompute(self.pending, self.one_signer_contract)

        self.assertEqual(result.status, STATUS_APPROVED)
        self.assertTrue(result.contract.approved)
        self.assertEqual(result.contract.counted_signers, ("alice",))
        self.assertEqual(result.contract.missing_signers, 0)

    def test_valid_signature_without_scope_is_not_an_approval(self):
        correction = copy.deepcopy(self.approved)
        del correction["approvals"]["alice"]
        self._resign_with_alice(correction)

        result = self._recompute(correction, self.one_signer_contract)

        self.assertEqual(result.status, STATUS_PENDING)
        self.assertEqual(result.correction_signature_integrity, "valid")
        alice = result.approvals[0]
        self.assertTrue(alice.signature_valid)
        self.assertFalse(alice.scope_valid)
        self.assertFalse(alice.counted)
        self.assertIn("no explicit approval scope", alice.reasons)
        self.assertEqual(result.approved_declarations, ())

    def test_signature_does_not_approve_an_out_of_scope_declaration(self):
        correction = copy.deepcopy(self.approved)
        correction["approvals"] = {
            "alice": {
                "roles": ["trading", "operations"],
                "declarations": ["shipment.value"],
            }
        }
        self._resign_with_alice(correction)

        result = self._recompute(correction, self.one_signer_contract)

        alice = result.approvals[0]
        self.assertTrue(alice.signature_valid)
        self.assertFalse(alice.scope_valid)
        self.assertFalse(alice.counted)
        self.assertEqual(result.approved_declarations, ())
        self.assertEqual(result.status, STATUS_PENDING)
        self.assertIn(
            "approval scope is outside the correction: shipment.value",
            alice.reasons,
        )

    def test_invalid_correction_signature_is_reported_as_invalid(self):
        correction = copy.deepcopy(self.approved)
        correction["fact"]["declarations"]["shipment.value"] = 1300

        result = self._recompute(correction)

        self.assertEqual(result.status, STATUS_INVALID)
        self.assertEqual(result.correction_signature_integrity, SIGNATURE_INVALID)
        self.assertTrue(
            any(
                check.status == SIGNATURE_INVALID
                for check in result.correction_signature_checks
            )
        )
        self.assertIn(
            "undeclared declaration changed: shipment.value", result.relationship.issues
        )

    def test_digest_mismatch_breaks_the_original_relationship(self):
        correction = copy.deepcopy(self.pending)
        correction["fact"]["corrects"]["digest"] = "sha256:" + "0" * 64

        result = self._recompute(correction)

        self.assertEqual(result.status, STATUS_INVALID)
        self.assertFalse(result.relationship.valid)
        self.assertIn(
            "original digest does not match corrects digest",
            result.relationship.issues,
        )

    def test_tampering_with_the_retained_original_is_detected(self):
        original = copy.deepcopy(self.original)
        original["fact"]["declarations"]["shipment.value"] = 1300

        result = recompute_offline(
            original,
            self.approved,
            self.keyring,
            self.two_signer_contract,
        )

        self.assertEqual(result.status, STATUS_INVALID)
        self.assertEqual(result.original_signature_integrity, SIGNATURE_INVALID)
        self.assertFalse(result.relationship.valid)
        self.assertIn(
            "original digest does not match corrects digest",
            result.relationship.issues,
        )

    def test_missing_local_key_is_unverified_not_invalid(self):
        keyring = dict(self.keyring)
        del keyring["bob"]

        result = recompute_offline(
            self.original,
            self.approved,
            keyring,
            self.two_signer_contract,
        )

        self.assertEqual(result.correction_signature_integrity, SIGNATURE_UNVERIFIED)
        self.assertEqual(result.status, STATUS_PENDING)
        self.assertEqual(result.contract.missing_signers, 1)

    def test_base64_key_ring_and_signed_digest_are_supported(self):
        digest = correction_digest(self.original)
        self.assertEqual(digest, self.approved["fact"]["corrects"]["digest"])

        with_extra_unsigned_data = copy.deepcopy(self.original)
        with_extra_unsigned_data["unsigned"] = {"cache": "ignored"}
        self.assertEqual(correction_digest(with_extra_unsigned_data), digest)

        result = recompute_offline(
            self.original,
            self.approved,
            self.raw_keys,
            self.two_signer_contract,
        )
        self.assertEqual(result.status, STATUS_APPROVED)

    def test_malformed_original_does_not_raise(self):
        result = recompute_offline(
            {}, self.pending, self.keyring, self.two_signer_contract
        )

        self.assertEqual(result.status, STATUS_INVALID)
        self.assertFalse(result.relationship.valid)
        self.assertIn("original.fact must be a JSON object", result.relationship.issues)

    def test_contract_rejects_invalid_configuration(self):
        with self.assertRaises(ValueError):
            ApprovalContract("trading")
        with self.assertRaises(ValueError):
            ApprovalContract(("trading",), min_signers=-1)
        with self.assertRaises(ValueError):
            ApprovalContract(("",))


if __name__ == "__main__":
    unittest.main()
