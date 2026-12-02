#!/usr/bin/env python
"""Tests for :mod:`jsonpatch_evidence`.

Run directly with ``python evidence_tests.py`` or through the repository's
``tests.py`` suite (its ``load_tests`` hook loads this module).
"""

from __future__ import annotations

import copy
import hashlib
import json
import unittest

import jsonpatch
from jsonpointer import JsonPointer, JsonPointerException

import jsonpatch_evidence as evidence


APPROVED_PATCH = [
    {
        "value": {"dest": "stdout", "level": "info"},
        "path": "/logging",
        "op": "add",
    },
    {
        "op": "add",
        "value": {"window_seconds": 60, "requests": 100},
        "path": "/rate_limit",
    },
    {
        "path": "/rate_limit/requests",
        "op": "replace",
        "value": 200,
    },
    {
        "value": True,
        "op": "add",
        "path": "/features/new_checkout",
    },
]

CONFIG = {
    "logging": None,
    "rate_limit": None,
    "features": {"new_checkout": False},
}

OUTER_FIELDS = {
    "change_id": "CFG-2026-117",
    "environment": "production",
    "approver": "ops-lead@example.com",
    "ticket": "OPS-1170",
}


def reformatted_copy(patch):
    """Simulate a formatter/compression pipeline: sorted keys + indentation."""
    text = json.dumps(patch, indent=2, sort_keys=True, ensure_ascii=False)
    return json.loads(text), text


def swapped_copy(patch, first=1, second=2):
    swapped = copy.deepcopy(patch)
    swapped[first], swapped[second] = swapped[second], swapped[first]
    return swapped


class CanonicalizationTests(unittest.TestCase):
    def test_dictionary_order_and_whitespace_are_irrelevant(self):
        original = [
            {"op": "add", "path": "/a", "value": {"b": 1, "a": [3, {"d": 4, "c": 2}]}},
        ]
        formatted, raw_text = reformatted_copy(original)
        self.assertIn("\n", raw_text)

        original_canonical = evidence.canonicalize_patch(original)
        formatted_canonical = evidence.canonicalize_patch(formatted)
        self.assertEqual(original_canonical.text, formatted_canonical.text)
        self.assertEqual(original_canonical.digest, formatted_canonical.digest)
        self.assertEqual(
            original_canonical.operation_digests,
            formatted_canonical.operation_digests,
        )

    def test_operation_order_is_preserved(self):
        first = [
            {"op": "add", "path": "/a", "value": 1},
            {"op": "add", "path": "/b", "value": 2},
        ]
        second = list(reversed(first))
        canonical_first = evidence.canonicalize_patch(first)
        canonical_second = evidence.canonicalize_patch(second)
        self.assertNotEqual(canonical_first.digest, canonical_second.digest)
        # Per-operation fingerprints are position independent.
        self.assertEqual(
            canonical_first.operation_digests,
            canonical_second.operation_digests[::-1],
        )

    def test_array_value_order_is_significant(self):
        ordered_one = [{"op": "add", "path": "/a", "value": [1, 2, 3]}]
        ordered_two = [{"op": "add", "path": "/a", "value": [3, 2, 1]}]
        self.assertNotEqual(
            evidence.canonicalize_patch(ordered_one).digest,
            evidence.canonicalize_patch(ordered_two).digest,
        )

    def test_canonical_json_is_stable_and_rejects_non_json(self):
        self.assertEqual(
            evidence.canonical_json({"b": 2, "a": 1}),
            evidence.canonical_json({"a": 1, "b": 2}),
        )
        with self.assertRaises(evidence.EvidenceError):
            evidence.canonical_json(float("nan"))

    def test_digest_uses_standard_sha256(self):
        self.assertEqual(evidence.DIGEST_ALGORITHM, "sha256")
        self.assertEqual(
            evidence.digest_text("abc"),
            hashlib.sha256(b"abc").hexdigest(),
        )


class PointerNormalizationTests(unittest.TestCase):
    def test_equivalent_legal_pointer_spellings_normalize_equal(self):
        variants = [
            "/a~0b",
            "/a~0b/~0x",
            "#/a~0b",
            "#/a%7E0b",
            JsonPointer("/a~0b"),
        ]
        expected = [
            "/a~0b",
            "/a~0b/~0x",
            "/a~0b",
            "/a~0b",
            "/a~0b",
        ]
        for variant, wanted in zip(variants, expected):
            with self.subTest(variant=variant):
                self.assertEqual(evidence.normalize_pointer(variant), wanted)

    def test_root_pointer_and_empty_fragment(self):
        self.assertEqual(evidence.normalize_pointer(""), "")
        self.assertEqual(evidence.normalize_pointer("#"), "")
        self.assertEqual(evidence.normalize_pointer("/"), "/")

    def test_invalid_pointer_raises_evidence_error(self):
        with self.assertRaises(evidence.EvidenceError):
            evidence.normalize_pointer(123)
        with self.assertRaises(evidence.EvidenceError):
            evidence.normalize_pointer(b"\xff")

    def test_path_and_from_are_normalized_in_operations(self):
        operation = {
            "op": "move",
            "from": "#/old~1name",
            "path": JsonPointer("/new~0name"),
        }
        normalized = evidence.normalize_operation(operation)
        self.assertEqual(normalized["from"], "/old~1name")
        self.assertEqual(normalized["path"], "/new~0name")
        # The original operation mapping is not mutated.
        self.assertIsInstance(operation["path"], JsonPointer)

    def test_pointer_spelling_difference_does_not_change_op_digest(self):
        first = [{"op": "replace", "path": "/a~1b", "value": 1}]
        second = [{"op": "replace", "path": "#/a~1b", "value": 1}]
        self.assertEqual(
            evidence.canonicalize_patch(first).operation_digests,
            evidence.canonicalize_patch(second).operation_digests,
        )


class DescriptorSerializationTests(unittest.TestCase):
    def test_build_and_round_trip(self):
        descriptor = evidence.build_evidence(
            APPROVED_PATCH,
            outer=OUTER_FIELDS,
            voucher={"receipt_id": "R-1", "signer": "lead"},
        )
        self.assertEqual(descriptor.version, evidence.EVIDENCE_VERSION)
        self.assertEqual(descriptor.schema, evidence.SCHEMA_NAME)
        self.assertEqual(
            descriptor.canonicalization, evidence.CANONICALIZATION_ID
        )
        self.assertEqual(len(descriptor.operations), len(APPROVED_PATCH))
        self.assertEqual(set(descriptor.outer_fields), set(OUTER_FIELDS))
        self.assertEqual(descriptor.operations[2].path, "/rate_limit/requests")

        restored = evidence.EvidenceDescriptor.from_json(descriptor.to_json())
        self.assertEqual(restored, descriptor)
        self.assertEqual(restored.to_dict()["patch_digest"], descriptor.patch_digest)

    def test_from_dict_accepts_legacy_outer_digest_shape(self):
        descriptor = evidence.build_evidence(APPROVED_PATCH)
        data = descriptor.to_dict()
        data["outer_fields"] = {"env": "deadbeef"}
        restored = evidence.EvidenceDescriptor.from_dict(data)
        self.assertEqual(restored.outer_fields["env"].digest, "deadbeef")

    def test_missing_digest_is_rejected(self):
        with self.assertRaises(evidence.EvidenceError):
            evidence.EvidenceDescriptor.from_dict({"version": 1})

    def test_newer_version_is_unsupported(self):
        descriptor = evidence.build_evidence(APPROVED_PATCH)
        data = descriptor.to_dict()
        data["version"] = evidence.EVIDENCE_VERSION + 1
        with self.assertRaises(evidence.UnsupportedEvidenceVersion):
            evidence.EvidenceDescriptor.from_dict(data)
        verdict = evidence.compare_evidence(data, APPROVED_PATCH)
        self.assertIs(verdict.status, evidence.VerdictStatus.VERSION_UNSUPPORTED)
        self.assertFalse(verdict.receipt_reusable)

    def test_malformed_json_returns_invalid_verdict(self):
        verdict = evidence.compare_evidence("{not json", APPROVED_PATCH)
        self.assertIs(verdict.status, evidence.VerdictStatus.INVALID)
        self.assertFalse(verdict.receipt_reusable)

    def test_compare_evidence_accepts_descriptor_and_dict(self):
        descriptor = evidence.build_evidence(APPROVED_PATCH, outer=OUTER_FIELDS)
        self.assertIs(
            evidence.compare_evidence(descriptor, APPROVED_PATCH, OUTER_FIELDS).status,
            evidence.VerdictStatus.MATCH,
        )
        self.assertIs(
            evidence.compare_evidence(descriptor.to_dict(), APPROVED_PATCH,
                                        OUTER_FIELDS).status,
            evidence.VerdictStatus.MATCH,
        )


class PatchComparisonTests(unittest.TestCase):
    def test_identical_patch_matches(self):
        comparison = evidence.compare_patches(APPROVED_PATCH, copy.deepcopy(APPROVED_PATCH))
        self.assertIs(comparison.status, evidence.PatchState.MATCH)
        self.assertTrue(comparison.canonical_equal)
        self.assertTrue(comparison.order_preserved)

    def test_reformatting_is_format_equivalent_and_reuses_receipt(self):
        formatted, raw_text = reformatted_copy(APPROVED_PATCH)
        comparison = evidence.compare_patches(APPROVED_PATCH, formatted)
        self.assertIs(comparison.status, evidence.PatchState.FORMAT_EQUIVALENT)
        self.assertTrue(comparison.canonical_equal)

        descriptor = evidence.build_evidence(APPROVED_PATCH, outer=OUTER_FIELDS)
        verdict = descriptor.compare(formatted, outer=OUTER_FIELDS)
        self.assertIs(verdict.status, evidence.VerdictStatus.MATCH)
        self.assertTrue(verdict.receipt_reusable)
        self.assertEqual(verdict.fields_requiring_approval, [])
        self.assertNotEqual(raw_text, json.dumps(APPROVED_PATCH))

    def test_swap_order_dependent_operations_requires_reapproval(self):
        swapped = swapped_copy(APPROVED_PATCH)
        comparison = evidence.compare_patches(APPROVED_PATCH, swapped)
        self.assertIs(comparison.status, evidence.PatchState.ORDER_CHANGED)
        self.assertFalse(comparison.canonical_equal)
        self.assertTrue(comparison.order_swapped)
        self.assertEqual(comparison.changed_indices, [1, 2])

        descriptor = evidence.build_evidence(APPROVED_PATCH)
        verdict = descriptor.compare(swapped)
        self.assertIs(verdict.status, evidence.VerdictStatus.ORDER_CHANGED)
        self.assertFalse(verdict.receipt_reusable)
        self.assertEqual(verdict.fields_requiring_approval, ["patch"])
        self.assertTrue(verdict.patch.order_swapped)

    def test_swap_independent_operations_is_still_detected(self):
        independent = [
            {"op": "add", "path": "/a", "value": 1},
            {"op": "add", "path": "/b", "value": 2},
            {"op": "add", "path": "/c", "value": 3},
        ]
        swapped = swapped_copy(independent, first=0, second=2)
        verdict = evidence.build_evidence(independent).compare(swapped)
        self.assertIs(verdict.status, evidence.VerdictStatus.ORDER_CHANGED)
        self.assertTrue(verdict.patch.order_swapped)

    def test_value_change_is_patch_changed(self):
        changed = copy.deepcopy(APPROVED_PATCH)
        changed[2]["value"] = 999
        verdict = evidence.build_evidence(APPROVED_PATCH).compare(changed)
        self.assertIs(verdict.status, evidence.VerdictStatus.PATCH_CHANGED)
        self.assertFalse(verdict.receipt_reusable)
        self.assertEqual(verdict.patch.changed_indices, [2])
        self.assertEqual(verdict.fields_requiring_approval, ["patch"])

    def test_added_and_removed_operations_are_indexed(self):
        with_added = APPROVED_PATCH + [{"op": "add", "path": "/z", "value": 0}]
        verdict = evidence.build_evidence(APPROVED_PATCH).compare(with_added)
        self.assertIs(verdict.status, evidence.VerdictStatus.PATCH_CHANGED)
        self.assertEqual(verdict.patch.added_indices, [4])

        without_last = APPROVED_PATCH[:-1]
        verdict = evidence.build_evidence(APPROVED_PATCH).compare(without_last)
        self.assertEqual(verdict.patch.removed_indices, [3])

    def test_path_spelling_change_is_canonically_equal(self):
        candidate = copy.deepcopy(APPROVED_PATCH)
        candidate[2]["path"] = "#/rate_limit/requests"
        verdict = evidence.build_evidence(APPROVED_PATCH).compare(candidate)
        self.assertIs(verdict.status, evidence.VerdictStatus.MATCH)


class OuterFieldTests(unittest.TestCase):
    def test_covered_outer_field_key_order_is_irrelevant(self):
        outer_one = {"meta": {"b": 2, "a": 1}, "env": "prod"}
        outer_two = {"env": "prod", "meta": {"a": 1, "b": 2}}
        descriptor = evidence.build_evidence([], outer=outer_one)
        verdict = descriptor.compare([], outer=outer_two)
        self.assertIs(verdict.status, evidence.VerdictStatus.MATCH)
        self.assertTrue(verdict.receipt_reusable)

    def test_changed_covered_outer_field_requires_approval(self):
        descriptor = evidence.build_evidence(APPROVED_PATCH, outer=OUTER_FIELDS)
        candidate_outer = dict(OUTER_FIELDS, environment="staging")
        verdict = descriptor.compare(APPROVED_PATCH, outer=candidate_outer)
        self.assertIs(verdict.status, evidence.VerdictStatus.OUTER_CHANGED)
        self.assertFalse(verdict.receipt_reusable)
        self.assertEqual(verdict.changed_outer_fields, ["environment"])
        self.assertIn("environment", verdict.fields_requiring_approval)
        state = verdict.outer_fields["environment"].state
        self.assertIs(state, evidence.OuterFieldState.CHANGED)

    def test_uncovered_outer_fields_are_flagged_for_new_approval(self):
        # A legacy/patch-only descriptor covers no outer fields.
        descriptor = evidence.build_evidence(APPROVED_PATCH)
        formatted, _ = reformatted_copy(APPROVED_PATCH)
        verdict = descriptor.compare(formatted, outer=OUTER_FIELDS)
        self.assertIs(verdict.status, evidence.VerdictStatus.OUTER_SCOPE_EXTENSION)
        self.assertTrue(verdict.receipt_reusable)
        self.assertEqual(
            verdict.uncovered_outer_fields,
            ["approver", "change_id", "environment", "ticket"],
        )
        for name in OUTER_FIELDS:
            self.assertIn(name, verdict.fields_requiring_approval)
        self.assertIs(
            verdict.outer_fields["environment"].state,
            evidence.OuterFieldState.UNCOVERED,
        )

    def test_missing_covered_outer_field_is_changed(self):
        descriptor = evidence.build_evidence(APPROVED_PATCH, outer=OUTER_FIELDS)
        reduced = {k: v for k, v in OUTER_FIELDS.items() if k != "ticket"}
        verdict = descriptor.compare(APPROVED_PATCH, outer=reduced)
        self.assertIs(verdict.status, evidence.VerdictStatus.OUTER_CHANGED)
        self.assertEqual(verdict.missing_outer_fields, ["ticket"])
        self.assertIn("ticket", verdict.fields_requiring_approval)

    def test_envelope_helper_covers_patch_and_outer(self):
        envelope = {"patch": APPROVED_PATCH, **OUTER_FIELDS}
        patch, outer = evidence.split_envelope(envelope)
        self.assertEqual(patch, APPROVED_PATCH)
        self.assertEqual(outer, OUTER_FIELDS)
        descriptor = evidence.build_evidence_from_envelope(envelope)
        verdict = descriptor.compare(envelope["patch"], outer=outer)
        self.assertIs(verdict.status, evidence.VerdictStatus.MATCH)
        with self.assertRaises(evidence.EvidenceError):
            evidence.split_envelope({"not": "an envelope"})


class LegacyReceiptTests(unittest.TestCase):
    def test_legacy_receipt_is_patch_only_and_keeps_provenance(self):
        original_text = json.dumps(APPROVED_PATCH, ensure_ascii=False)
        legacy_receipt = {
            "receipt_id": "R-OLD-117",
            "algorithm": "sha256",
            "patch_sha256": hashlib.sha256(original_text.encode("utf-8")).hexdigest(),
            "signer": "approval-bot",
            "signed_at": "2026-12-03T09:00:00+08:00",
        }

        descriptor = evidence.EvidenceDescriptor.from_legacy_receipt(
            legacy_receipt, APPROVED_PATCH
        )
        self.assertEqual(descriptor.version, evidence.EVIDENCE_VERSION)
        self.assertEqual(descriptor.outer_fields, {})
        self.assertEqual(descriptor.voucher["receipt_id"], "R-OLD-117")
        self.assertEqual(descriptor.legacy["kind"], "legacy-patch-only-signoff")

        # The exact stored bytes still verify against the old raw digest.
        self.assertTrue(evidence.legacy_digest_matches(legacy_receipt, original_text))
        formatted, formatted_text = reformatted_copy(APPROVED_PATCH)
        self.assertFalse(
            evidence.legacy_digest_matches(legacy_receipt, formatted_text)
        )

        # But the canonical v1 evidence survives reformatting.
        verdict = descriptor.compare(formatted, outer=OUTER_FIELDS)
        self.assertTrue(verdict.patch.canonical_equal)
        self.assertTrue(verdict.receipt_reusable)
        self.assertIs(
            verdict.status, evidence.VerdictStatus.OUTER_SCOPE_EXTENSION
        )

    def test_legacy_digest_matches_returns_none_without_digest(self):
        self.assertIsNone(evidence.legacy_digest_matches({"signer": "x"}, "{}"))


class JsonPatchIntegrationTests(unittest.TestCase):
    def test_accepts_jsonpatch_instance_and_json_text(self):
        patch = jsonpatch.JsonPatch(APPROVED_PATCH)
        descriptor = evidence.build_evidence(patch, outer=OUTER_FIELDS)
        text = json.dumps(APPROVED_PATCH)
        verdict = evidence.compare_evidence(descriptor.to_json(), text, OUTER_FIELDS)
        self.assertIs(verdict.status, evidence.VerdictStatus.MATCH)

    def test_approved_and_reformatted_patches_apply_identically(self):
        formatted, _ = reformatted_copy(APPROVED_PATCH)
        original_result = jsonpatch.apply_patch(copy.deepcopy(CONFIG), APPROVED_PATCH)
        formatted_result = jsonpatch.apply_patch(copy.deepcopy(CONFIG), formatted)
        self.assertEqual(original_result, formatted_result)
        self.assertEqual(original_result["rate_limit"]["requests"], 200)
        self.assertTrue(original_result["features"]["new_checkout"])
        self.assertEqual(original_result["logging"]["level"], "info")

    def test_swapped_order_dependent_patch_fails_to_apply(self):
        swapped = swapped_copy(APPROVED_PATCH)
        # The misplaced replace resolves a pointer under a not-yet-created
        # parent; either the jsonpatch or jsonpointer exception hierarchy is
        # raised depending on the operation path.
        with self.assertRaises((jsonpatch.JsonPatchException, JsonPointerException)):
            jsonpatch.apply_patch(copy.deepcopy(CONFIG), swapped)

    def test_evidence_does_not_treat_extra_op_members_as_aliases(self):
        # Execution keeps ignoring unknown operation members (pinned behavior),
        # while evidence covers them as ordinary signed document content.
        operation = {"op": "replace", "path": "/message",
                     "value": "canonical", "v": "ignored"}
        patch = jsonpatch.JsonPatch([operation])
        self.assertEqual(
            patch.apply({"message": "Hello"}), {"message": "canonical"}
        )
        descriptor = evidence.build_evidence([operation])
        changed_extra = dict(operation, v="changed")
        verdict = descriptor.compare([changed_extra])
        self.assertIs(verdict.status, evidence.VerdictStatus.PATCH_CHANGED)


if __name__ == "__main__":
    unittest.main(verbosity=2)
