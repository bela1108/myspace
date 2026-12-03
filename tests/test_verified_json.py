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
import unittest

from signedjson.key import generate_signing_key, get_verify_key
from signedjson.sign import (
    SignatureVerifyException,
    VerifiedJson,
    sign_json,
    verify_signed_json,
    verify_signed_json_all,
    verify_signed_json_many,
    verify_signed_json_material,
    verify_signed_json_multiple,
    verify_signed_json_object,
    verify_signed_json_verified,
)


class VerifiedJsonTestCase(unittest.TestCase):
    def setUp(self):
        self.alice_signing_key = generate_signing_key("alice1")
        self.bob_signing_key = generate_signing_key("bob1")
        self.alice_verify_key = get_verify_key(self.alice_signing_key)
        self.bob_verify_key = get_verify_key(self.bob_signing_key)

        self.payload = {
            "batch": "BATCH-2026-0042",
            "amount": 100,
            "items": [{"sku": "SKU-1", "quantity": 2}],
        }
        signed = sign_json(copy.deepcopy(self.payload), "Alice", self.alice_signing_key)
        signed["unsigned"] = {"internal_note": "original note"}
        signed = sign_json(signed, "Bob", self.bob_signing_key)
        self.signed = signed

    def test_optional_interface_keeps_existing_return_value(self):
        self.assertIsNone(
            verify_signed_json(self.signed, "Alice", self.alice_verify_key)
        )

        verified = verify_signed_json(
            self.signed,
            "Alice",
            self.alice_verify_key,
            return_verified=True,
        )
        self.assertIsInstance(verified, VerifiedJson)

        positional = verify_signed_json(
            self.signed, "Alice", self.alice_verify_key, True
        )
        self.assertIsInstance(positional, VerifiedJson)

    def test_all_optional_flag_names(self):
        flags = [
            "return_verified",
            "return_verified_json",
            "return_verified_material",
            "return_material",
            "as_verified",
            "verified",
            "verified_json",
            "with_verified",
            "materialize",
            "optional",
        ]
        for flag in flags:
            verified = verify_signed_json(
                self.signed, "Alice", self.alice_verify_key, **{flag: True}
            )
            self.assertIsInstance(verified, VerifiedJson)

    def test_unknown_option_rejected(self):
        with self.assertRaises(TypeError):
            verify_signed_json(
                self.signed,
                "Alice",
                self.alice_verify_key,
                not_a_real_option=True,
            )

    def test_multi_signer_material(self):
        verified = verify_signed_json_many(
            self.signed,
            {"Alice": self.alice_verify_key, "Bob": self.bob_verify_key},
        )
        self.assertEqual(verified.signature_names, ("Alice", "Bob"))
        self.assertEqual(
            verified.signers,
            {
                "Alice": ("ed25519:alice1",),
                "Bob": ("ed25519:bob1",),
            },
        )
        self.assertEqual(
            verified.signer_ids,
            (("Alice", "ed25519:alice1"), ("Bob", "ed25519:bob1")),
        )

    def test_add_second_signer_incrementally(self):
        alice_only = verify_signed_json_verified(
            self.signed, "Alice", self.alice_verify_key
        )
        both = alice_only.verify_signer("Bob", self.bob_verify_key)

        self.assertEqual(alice_only.signature_names, ("Alice",))
        self.assertEqual(both.signature_names, ("Alice", "Bob"))
        self.assertEqual(both.payload, alice_only.payload)
        self.assertNotEqual(both.identity, alice_only.identity)

    def test_multiple_helper_names(self):
        for helper in (
            verify_signed_json_material,
            verify_signed_json_object,
        ):
            verified = helper(self.signed, "Alice", self.alice_verify_key)
            self.assertEqual(verified.signature_names, ("Alice",))

        for helper in (
            verify_signed_json_multiple,
            verify_signed_json_all,
        ):
            verified = helper(
                self.signed,
                {"Alice": self.alice_verify_key, "Bob": self.bob_verify_key},
            )
            self.assertEqual(verified.signature_names, ("Alice", "Bob"))

    def test_reverify_from_stored_canonical_input(self):
        verified = verify_signed_json_verified(
            self.signed, "Alice", self.alice_verify_key
        )
        self.assertTrue(verified.is_valid())

        self.signed["amount"] = 999
        with self.assertRaises(SignatureVerifyException):
            verify_signed_json(self.signed, "Alice", self.alice_verify_key)

        self.assertTrue(verified.is_valid())
        verified.assert_valid()
        self.assertEqual(verified.payload["amount"], 100)

    def test_reverify_rejects_wrong_key(self):
        verified = verify_signed_json_verified(
            self.signed, "Alice", self.alice_verify_key
        )
        wrong_key = get_verify_key(generate_signing_key("alice1"))
        self.assertFalse(verified.is_valid({"Alice": wrong_key}))
        with self.assertRaises(SignatureVerifyException):
            verified.reverify({"Alice": wrong_key})

    def test_two_readers_get_isolated_views(self):
        verified = verify_signed_json_many(
            self.signed,
            {"Alice": self.alice_verify_key, "Bob": self.bob_verify_key},
        )
        original_view = copy.deepcopy(verified.view)

        reader_one = verified.view
        reader_one["display_title"] = "First reader presentation"
        reader_one["items"][0]["sku"] = "MUTATED-BY-READER-ONE"
        reader_one["unsigned"]["display_note"] = "only for reader one"

        reader_two = verified.view
        self.assertEqual(reader_two, original_view)
        self.assertNotIn("display_title", reader_two)
        self.assertEqual(reader_two["items"][0]["sku"], "SKU-1")
        self.assertNotIn("display_note", reader_two["unsigned"])

        self.assertEqual(verified.payload["items"][0]["sku"], "SKU-1")
        self.assertEqual(
            verified.unsigned["internal_note"],
            "original note",
        )

    def test_annotations_are_not_part_of_approved_material(self):
        verified = verify_signed_json_verified(
            self.signed, "Alice", self.alice_verify_key
        )
        annotated = verified.annotate(display_title="Approved batch")
        self.assertEqual(
            annotated["unsigned"]["display_title"],
            "Approved batch",
        )

        after = verified.view
        self.assertNotIn("display_title", after)
        self.assertEqual(after["batch"], self.payload["batch"])
        self.assertEqual(verified.payload, self.payload)

    def test_view_is_callable_and_top_level_annotations(self):
        verified = verify_signed_json_verified(
            self.signed, "Alice", self.alice_verify_key
        )
        annotated = verified.view(display_title="Readable title", top_level=True)
        self.assertEqual(annotated["display_title"], "Readable title")
        self.assertNotIn("display_title", verified.payload)

    def test_verification_input_and_unsigned_are_separate(self):
        verified = verify_signed_json_verified(
            self.signed, "Alice", self.alice_verify_key
        )
        self.assertNotIn("signatures", verified.payload)
        self.assertNotIn("unsigned", verified.payload)
        self.assertEqual(
            verified.unsigned,
            {"internal_note": "original note"},
        )
        self.assertEqual(verified.message_bytes, verified.canonical_json)

        self.signed["unsigned"]["internal_note"] = "changed after verification"
        self.assertEqual(
            verified.unsigned,
            {"internal_note": "original note"},
        )

    def test_cache_identity(self):
        first = verify_signed_json_many(
            self.signed,
            {"Alice": self.alice_verify_key, "Bob": self.bob_verify_key},
        )
        second = verify_signed_json_many(
            copy.deepcopy(self.signed),
            {"Bob": self.bob_verify_key, "Alice": self.alice_verify_key},
        )
        self.assertEqual(first.identity, second.identity)
        self.assertEqual(first.cache_key, second.cache_key)
        self.assertEqual(first.cache_identity, second.cache_identity)
        self.assertEqual(first, second)
        self.assertEqual(hash(first), hash(second))

        cache = {first: "approved batch"}
        self.assertEqual(cache[second], "approved batch")

        alice_only = verify_signed_json_verified(
            self.signed, "Alice", self.alice_verify_key
        )
        self.assertNotEqual(first.identity, alice_only.identity)

        self.assertEqual(first.content_digest, "sha256:" + first.digest)
        self.assertEqual(first.key, first.identity)
        self.assertEqual(first.signature_identity, first.signer_ids)

    def test_mapping_style_reads_are_copies(self):
        verified = verify_signed_json_verified(
            self.signed, "Alice", self.alice_verify_key
        )
        self.assertEqual(verified["batch"], self.payload["batch"])
        self.assertIn("batch", verified)
        self.assertEqual(len(verified), len(self.payload))
        self.assertEqual(sorted(verified.keys()), sorted(self.payload))

        items = verified["items"]
        items[0]["sku"] = "MUTATED"
        self.assertEqual(verified["items"][0]["sku"], "SKU-1")

    def test_different_payload_has_different_identity(self):
        first = verify_signed_json_verified(self.signed, "Alice", self.alice_verify_key)
        other_payload = {
            "batch": "BATCH-2026-0042",
            "amount": 101,
            "items": [{"sku": "SKU-1", "quantity": 2}],
        }
        other = sign_json(
            copy.deepcopy(other_payload),
            "Alice",
            self.alice_signing_key,
        )
        second = verify_signed_json_verified(other, "Alice", self.alice_verify_key)
        self.assertNotEqual(first.digest, second.digest)
        self.assertNotEqual(first.identity, second.identity)

    def test_invalid_additional_signer(self):
        broken = copy.deepcopy(self.signed)
        broken["signatures"]["Bob"]["ed25519:bob1"] = "not base64"
        alice_only = verify_signed_json_verified(broken, "Alice", self.alice_verify_key)
        with self.assertRaises(SignatureVerifyException):
            alice_only.verify_signer("Bob", self.bob_verify_key)

    def test_class_entry_points(self):
        one = VerifiedJson.verify(self.signed, "Alice", self.alice_verify_key)
        two = VerifiedJson.from_signed_json(
            self.signed,
            {"Alice": self.alice_verify_key, "Bob": self.bob_verify_key},
        )
        self.assertEqual(one.signature_names, ("Alice",))
        self.assertEqual(two.signature_names, ("Alice", "Bob"))
        self.assertEqual(
            VerifiedJson.verify_multiple(
                self.signed,
                {"Alice": self.alice_verify_key, "Bob": self.bob_verify_key},
            ).signature_names,
            ("Alice", "Bob"),
        )


if __name__ == "__main__":
    unittest.main()
