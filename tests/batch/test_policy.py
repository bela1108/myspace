# -*- coding: utf-8 -*-

# Copyright 2026 The Matrix.org Foundation C.I.C.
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

import unittest

from signedjson.batch.policy import (
    POLICY_VERSION_1,
    SigningPolicy,
    SigningPolicyError,
    policy_fingerprint,
)
from signedjson.batch.registry import PolicyRegistry


class SigningPolicyTestCase(unittest.TestCase):
    def test_canonical_representation_is_stable(self):
        left = SigningPolicy("v1", ["Alice", "Bob"])
        right = SigningPolicy("v1", ["Alice", "Bob"])
        self.assertEqual(left.representation, right.representation)
        self.assertEqual(left.fingerprint, right.fingerprint)
        self.assertEqual(
            left.fingerprint, policy_fingerprint("v1", ["Alice", "Bob"])
        )
        self.assertTrue(left.fingerprint.startswith("sha256:"))

    def test_order_and_version_change_fingerprint(self):
        base = SigningPolicy("v1", ["Alice", "Bob"])
        reordered = SigningPolicy("v1", ["Bob", "Alice"])
        reversioned = SigningPolicy("v2", ["Alice", "Bob"])
        self.assertNotEqual(base.fingerprint, reordered.fingerprint)
        self.assertNotEqual(base.fingerprint, reversioned.fingerprint)

    def test_representation_contains_format(self):
        policy = SigningPolicy("v1", ["Alice"])
        self.assertIn(POLICY_VERSION_1.encode("utf-8"), policy.representation)

    def test_invalid_policies(self):
        with self.assertRaises(SigningPolicyError):
            SigningPolicy("", ["Alice"])
        with self.assertRaises(SigningPolicyError):
            SigningPolicy("v1", [])
        with self.assertRaises(SigningPolicyError):
            SigningPolicy("v1", ["Alice", "Alice"])
        with self.assertRaises(SigningPolicyError):
            SigningPolicy("v1", [""])

    def test_round_trip_reverifies_fingerprint(self):
        policy = SigningPolicy("v1", ["Alice", "Bob"])
        restored = SigningPolicy.from_dict(policy.to_dict())
        self.assertEqual(restored, policy)
        self.assertEqual(restored.representation, policy.representation)

        tampered = policy.to_dict()
        tampered["signers"] = ["Alice", "Mallory"]
        with self.assertRaises(SigningPolicyError):
            SigningPolicy.from_dict(tampered)

    def test_from_dict_rejects_malformed_records(self):
        policy = SigningPolicy("v1", ["Alice"])
        good = policy.to_dict()
        del good["version"]
        with self.assertRaises(SigningPolicyError):
            SigningPolicy.from_dict(good)

        wrong_format = policy.to_dict()
        wrong_format["format"] = "policy-2"
        with self.assertRaises(SigningPolicyError):
            SigningPolicy.from_dict(wrong_format)

        bad_signers = policy.to_dict()
        bad_signers["signers"] = "Alice"
        with self.assertRaises(SigningPolicyError):
            SigningPolicy.from_dict(bad_signers)

    def test_constructor_rejects_external_fingerprint_mismatch(self):
        with self.assertRaises(SigningPolicyError):
            SigningPolicy("v1", ["Alice"], fingerprint="sha256:deadbeef")

    def test_equality_hash_and_repr(self):
        policy = SigningPolicy("v1", ["Alice"])
        self.assertEqual(hash(policy), hash(policy.fingerprint))
        self.assertIs(policy.__eq__("not a policy"), NotImplemented)
        self.assertEqual(policy.eligible_signers(), ("Alice",))
        self.assertIn("v1", repr(policy))


class PolicyRegistryTestCase(unittest.TestCase):
    def setUp(self):
        self.registry = PolicyRegistry()
        self.v1 = SigningPolicy("v1", ["Alice", "Bob"])
        self.v2 = SigningPolicy("v2", ["Alice", "Carol"])

    def test_new_version_only_changes_latest_snapshot(self):
        self.registry.publish(self.v1)
        first = self.registry.latest_policy()
        self.registry.publish(self.v2)
        self.assertEqual(self.registry.latest_policy(), self.v2)
        # The old snapshot remains resolvable and byte-for-byte unchanged.
        resolved = self.registry.resolve("v1", self.v1.fingerprint)
        self.assertEqual(resolved, first)
        self.assertEqual(resolved.signers, ("Alice", "Bob"))

    def test_republish_same_version_requires_identical_definition(self):
        self.registry.publish(self.v1)
        self.registry.publish(SigningPolicy("v1", ["Alice", "Bob"]))
        conflicting = SigningPolicy("v1", ["Bob"])
        with self.assertRaises(SigningPolicyError):
            self.registry.publish(conflicting)

    def test_revocation_is_immediate_across_snapshots(self):
        self.registry.publish(self.v1)
        record = self.registry.revoke_signer("Bob", "key compromise")
        self.assertTrue(self.registry.is_revoked("Bob"))
        self.assertEqual(
            self.registry.effective_signers(self.v1), ("Alice",)
        )
        revoked = self.registry.revoked_signers_in(self.v1)
        self.assertEqual([item.signer for item in revoked], ["Bob"])
        self.assertEqual(revoked[0], record)
        # Re-revocation is idempotent and keeps the original audit record.
        self.assertIs(
            self.registry.revoke_signer("Bob", "again"), record
        )

    def test_publish_refuses_fully_revoked_policy(self):
        self.registry.revoke_signer("Alice", "left")
        with self.assertRaises(SigningPolicyError):
            self.registry.publish(SigningPolicy("v-only", ["Alice"]))

    def test_resolve_rejects_fingerprint_mismatch(self):
        self.registry.publish(self.v1)
        with self.assertRaises(SigningPolicyError):
            self.registry.resolve("v1", self.v2.fingerprint)

    def test_registry_round_trip(self):
        self.registry.publish(self.v1)
        self.registry.revoke_signer("Bob", "compromise")
        restored = PolicyRegistry.from_dict(self.registry.to_dict())
        self.assertEqual(
            restored.resolve("v1", self.v1.fingerprint), self.v1
        )
        self.assertTrue(restored.is_revoked("Bob"))
        self.assertEqual(restored.latest_policy().version, "v1")
        self.assertEqual(
            [record.signer for record in restored.revocation_history()],
            ["Bob"],
        )

    def test_registry_error_branches(self):
        with self.assertRaises(SigningPolicyError):
            self.registry.latest_policy()
        with self.assertRaises(SigningPolicyError):
            self.registry.get_policy("missing")
        with self.assertRaises(SigningPolicyError):
            self.registry.revoke_signer("", "blank")

        self.registry.publish(self.v1)
        record = self.registry.revoke_signer("Bob", "reason")
        self.assertIs(self.registry.revocation("Bob"), record)
        self.assertIsNone(self.registry.revocation("Nobody"))
        self.assertIs(record.__eq__("other"), NotImplemented)
        self.assertIn("Bob", repr(record))

    def test_registry_from_dict_rejects_bad_payloads(self):
        with self.assertRaises(SigningPolicyError):
            PolicyRegistry.from_dict({})
        with self.assertRaises(SigningPolicyError):
            PolicyRegistry.from_dict(
                {"policies": {}, "revocations": []}
            )
        with self.assertRaises(SigningPolicyError):
            PolicyRegistry.from_dict(
                {
                    "policies": [self.v1.to_dict()],
                    "revocations": [],
                    "latest_version": "missing",
                }
            )
        with self.assertRaises(SigningPolicyError):
            PolicyRegistry.from_dict(
                {
                    "policies": [self.v1.to_dict()],
                    "revocations": [{"signer": "Bob"}],
                }
            )


if __name__ == "__main__":
    unittest.main()
