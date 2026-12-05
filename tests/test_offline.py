# -*- coding: utf-8 -*-

import copy
import unittest

from signedjson.key import generate_signing_key, get_verify_key
from signedjson.offline import (
    check_signed_json,
    format_json_path,
    verify_signed_json_offline,
)
from signedjson.sign import (
    SignatureVerifyException,
    get_signed_json_scope,
    sign_json,
    verify_signed_json,
)


class OfflineCheckTestCase(unittest.TestCase):
    def setUp(self):
        self.signing_key = generate_signing_key("test")
        self.verify_key = get_verify_key(self.signing_key)
        self.payload = {
            "contract_type": "health",
            "index": [{"id": "doc-1", "contract_type": "health"}],
        }
        self.signed = sign_json(
            copy.deepcopy(self.payload), "Underwriter", self.signing_key
        )

    def test_unsigned_handler_is_not_signer_confirmed(self):
        self.signed["unsigned"] = {"handler": "Alice"}
        verify_signed_json(self.signed, "Underwriter", self.verify_key)

        result = check_signed_json(
            self.signed,
            "Underwriter",
            self.verify_key,
            described_scope={
                "contract_type": "health",
                "handler": "Alice",
                "attachment_1": None,
            },
        )

        self.assertTrue(result.verified)
        self.assertEqual(result.signer_confirmed["contract_type"], "health")
        self.assertEqual(result.unconfirmed["handler"], "Alice")
        self.assertIn("attachment_1", result.missing)
        self.assertNotIn("handler", result.signer_confirmed)

    def test_blacklist_restores_signature_after_export_added_column(self):
        self.signed["handler"] = "Alice"
        with self.assertRaises(SignatureVerifyException):
            verify_signed_json(self.signed, "Underwriter", self.verify_key)

        result = check_signed_json(
            self.signed,
            "Underwriter",
            self.verify_key,
            blacklist=["handler"],
            described_scope={"contract_type": "health", "handler": "Alice"},
        )

        self.assertTrue(result.verified)
        self.assertEqual(result.comparisons[1]["status"], "blacklisted")
        self.assertFalse(result.comparisons[1]["signer_confirmed"])
        self.assertEqual(result.signer_confirmed, {"contract_type": "health"})

    def test_late_column_without_blacklist_is_never_confirmed(self):
        self.signed["handler"] = "Alice"
        result = check_signed_json(
            self.signed,
            "Underwriter",
            self.verify_key,
            described_scope={"contract_type": "health", "handler": "Alice"},
        )

        self.assertFalse(result.verified)
        self.assertEqual(result.signer_confirmed, {})
        self.assertEqual(result.unconfirmed["handler"], "Alice")

    def test_blacklist_is_applied_to_a_copy_only(self):
        self.signed["index"][0]["handler"] = "Bob"
        snapshot = copy.deepcopy(self.signed)

        result = check_signed_json(
            self.signed,
            "Underwriter",
            self.verify_key,
            blacklist=[("index", 0, "handler")],
            described_scope=[("index", 0, "id"), ("index", 0, "handler")],
        )

        self.assertTrue(result.verified)
        self.assertEqual(result.signer_confirmed["index[0].id"], "doc-1")
        self.assertIn("index[0].handler", result.unconfirmed)
        self.assertEqual(self.signed, snapshot)

    def test_missing_attachments_do_not_invalidate_signed_metadata(self):
        result = check_signed_json(
            self.signed,
            "Underwriter",
            self.verify_key,
            described_scope=["contract_type", "attachment_1"],
        )

        self.assertTrue(result.verified)
        self.assertEqual(result.signer_confirmed, {"contract_type": "health"})
        self.assertEqual(result.missing, ["attachment_1"])
        self.assertEqual(result.unsigned_scope, {})

    def test_scope_comparison_reports_value_mismatch(self):
        result = check_signed_json(
            self.signed,
            "Underwriter",
            self.verify_key,
            described_scope={"contract_type": "life"},
        )

        self.assertTrue(result.verified)
        self.assertIn("contract_type", result.value_mismatches)
        self.assertEqual(result.comparisons[0]["status"], "signed_value_mismatch")
        self.assertEqual(result.signer_confirmed["contract_type"], "health")

    def test_signed_contract_type_is_retained_as_evidence(self):
        self.signed["unsigned"] = {"handler": "Alice"}
        result = check_signed_json(
            self.signed, "Underwriter", self.verify_key, blacklist=["handler"]
        )

        self.assertTrue(result.verified)
        self.assertEqual(result.evidence["signed_values"]["contract_type"], "health")
        self.assertEqual(result.evidence["public_metadata"]["contract_type"], "health")
        self.assertIsNotNone(result.evidence["canonical_json"])

    def test_repeated_checks_are_idempotent(self):
        first = check_signed_json(
            self.signed, "Underwriter", self.verify_key, blacklist=["handler"]
        )
        second = check_signed_json(
            self.signed, "Underwriter", self.verify_key, blacklist=["handler"]
        )

        self.assertTrue(first.verified)
        self.assertTrue(second.verified)
        self.assertEqual(first.evidence["source"], second.evidence["source"])

    def test_verify_offline_raises_for_invalid_signature(self):
        self.signed["contract_type"] = "life"
        with self.assertRaises(SignatureVerifyException):
            verify_signed_json_offline(self.signed, "Underwriter", self.verify_key)

    def test_invalid_signature_never_confirms_any_field(self):
        self.signed["contract_type"] = "life"
        result = check_signed_json(
            self.signed,
            "Underwriter",
            self.verify_key,
            described_scope={"contract_type": "life"},
        )

        self.assertFalse(result.verified)
        self.assertEqual(result.signer_confirmed, {})
        self.assertEqual(result.comparisons[0]["status"], "unverified")
        self.assertEqual(result.unconfirmed["contract_type"], "life")
        self.assertIsNone(result.evidence["canonical_json"])

    def test_verify_offline_returns_result_for_valid_signature(self):
        result = verify_signed_json_offline(
            self.signed, "Underwriter", self.verify_key, blacklist=["handler"]
        )
        self.assertTrue(result.verified)

    def test_described_scope_accepts_single_path_and_entry_mappings(self):
        single = check_signed_json(
            self.signed, "Underwriter", self.verify_key, described_scope="contract_type"
        )
        self.assertEqual(single.comparisons[0]["status"], "signed")

        entries = check_signed_json(
            self.signed,
            "Underwriter",
            self.verify_key,
            described_scope=[
                {"path": "contract_type", "value": "health"},
                {"field": "contract_type", "expected": "health"},
                {"name": "contract_type"},
            ],
        )
        self.assertEqual(
            [comparison["status"] for comparison in entries.comparisons],
            ["signed", "signed", "signed"],
        )

    def test_described_scope_entry_requires_a_path(self):
        with self.assertRaises(ValueError):
            check_signed_json(
                self.signed,
                "Underwriter",
                self.verify_key,
                described_scope=[{"value": "health"}],
            )

    def test_unresolvable_described_paths_are_missing(self):
        result = check_signed_json(
            self.signed,
            "Underwriter",
            self.verify_key,
            described_scope=[("index", 9), ("contract_type", "nested")],
        )
        self.assertEqual(result.missing, ["index[9]", "contract_type.nested"])

    def test_non_mapping_unsigned_data_is_still_reported(self):
        self.signed["unsigned"] = "attachment"
        result = check_signed_json(self.signed, "Underwriter", self.verify_key)
        self.assertTrue(result.verified)
        self.assertEqual(result.unsigned_scope, {"unsigned": "attachment"})

    def test_blacklist_accepts_mapping_and_tuple_forms(self):
        self.signed["index"][0]["handler"] = "Bob"
        by_mapping = check_signed_json(
            self.signed,
            "Underwriter",
            self.verify_key,
            blacklist={"handler": "Bob"},
        )
        self.assertFalse(by_mapping.verified)

        by_tuple = check_signed_json(
            self.signed,
            "Underwriter",
            self.verify_key,
            blacklist=("index", 0, "handler"),
        )
        self.assertTrue(by_tuple.verified)

    def test_result_unknown_attribute_raises(self):
        result = check_signed_json(self.signed, "Underwriter", self.verify_key)
        with self.assertRaises(AttributeError):
            result.unknown


class SignedScopeTestCase(unittest.TestCase):
    def test_scope_contains_only_signed_payload(self):
        signing_key = generate_signing_key("scope")
        signed = sign_json(
            {"foo": {"bar": 1}, "unsigned": {"handler": "Alice"}},
            "Underwriter",
            signing_key,
        )

        scope = get_signed_json_scope(signed)
        self.assertEqual(
            scope,
            {("foo", "bar"): 1},
        )
        self.assertEqual(get_signed_json_scope(signed, ["foo"]), {})

    def test_format_json_path(self):
        self.assertEqual(format_json_path(("index", 0, "id")), "index[0].id")
        self.assertEqual(format_json_path(("contract_type",)), "contract_type")

    def test_scope_handles_empty_containers_and_blacklist_edges(self):
        signing_key = generate_signing_key("edges")
        signed = sign_json(
            {
                "a": 1,
                "list": [{"x": 1}, {"y": 2}],
                "nested": {"b": 2, "c": 3},
                "empty": {},
                "empty_list": [],
            },
            "Underwriter",
            signing_key,
        )

        scope = get_signed_json_scope(
            signed,
            blacklist=[
                (),
                ("a", "missing", "x"),
                ("nested", "missing", "x"),
                ("list", 5, "x"),
                ("list", 0),
            ],
        )
        self.assertEqual(scope[("a",)], 1)
        self.assertEqual(scope[("list", 0, "y")], 2)
        self.assertEqual(scope[("nested", "b")], 2)
        self.assertEqual(scope[("empty",)], {})
        self.assertEqual(scope[("empty_list",)], [])


if __name__ == "__main__":
    unittest.main()
