# -*- coding: utf-8 -*-

"""Tests for signedjson.merge: explicit signature merge checks.

Two archive stations hand over independent witness statements for the same
material.  The scenario exercises the three merge-check dimensions:

* an organisation renamed from a historical name to a current name keeps the
  same local demo key, so the same-version testimony is recognised as a
  duplicate via the identity map;
* a different organisation happens to label its demo key with the same key id
  (``ed25519:demo``) but owns a different key; its testimony is retained;
* the same material id arriving in a different document version is reported.

All keys are deterministic local demo keys built from fixed seeds and all
materials are produced with the existing ``sign_json`` entry point.
"""

import hashlib
import inspect
import json
import unittest

import nacl.signing
from unpaddedbase64 import encode_base64

from signedjson.key import get_verify_key
from signedjson.merge import (
    CODE_DOCUMENT_CONTENT_MISMATCH,
    CODE_DOCUMENT_VERSION_MISMATCH,
    CODE_DUPLICATE_TESTIMONY,
    CODE_LEAF_SIGNATURE_CONFLICT,
    CODE_ORG_IDENTITY_RESOLVED,
    CODE_SAME_KEY_ID_DIFFERENT_IDENTITY,
    CODE_SIGNATURE_INVALID,
    IdentityMap,
    KeyRegistry,
    MaterialInput,
    check_signature_merge,
    merge_signatures,
)
from signedjson.sign import sign_json

MATERIAL_ID = "JC-ARCHIVE-2026-001"
VERSION_V1 = "v1"
VERSION_V2 = "v2"

OLD_NAME = "江城市档案局"
CURRENT_NAME = "江城市档案馆"
OTHER_ORG = "江城市方志馆"

KEY_ID = "ed25519:demo"

MAIN_SEED = hashlib.sha256(b"local-demo-key/renamed-city-archives").digest()
OTHER_SEED = hashlib.sha256(b"local-demo-key/city-records-hall").digest()


def base_material(version):
    return {
        "material_id": MATERIAL_ID,
        "version": version,
        "title": "江城市2026年度档案移交清册",
        "archive_no": "JC-2026-0001",
        "items": [
            {"code": "A-001", "name": "1949年市政案卷"},
            {"code": "A-002", "name": "1985年机构沿革材料"},
        ],
    }


class MergeCheckScenarioTestCase(unittest.TestCase):
    def setUp(self):
        self.main_key = nacl.signing.SigningKey(MAIN_SEED)
        self.main_key.alg = "ed25519"
        self.main_key.version = "demo"

        self.other_key = nacl.signing.SigningKey(OTHER_SEED)
        self.other_key.alg = "ed25519"
        self.other_key.version = "demo"

        self.identity_map = IdentityMap({OLD_NAME: CURRENT_NAME})

        self.registry = KeyRegistry()
        self.registry.add(OLD_NAME, KEY_ID, get_verify_key(self.main_key))
        self.registry.add(CURRENT_NAME, KEY_ID, get_verify_key(self.main_key))
        self.registry.add(OTHER_ORG, KEY_ID, get_verify_key(self.other_key))

        # Group 1 / station-a: the v1 material witnessed under the historical
        # department name with the renamed organisation's demo key.
        doc_old = base_material(VERSION_V1)
        sign_json(doc_old, OLD_NAME, self.main_key)
        self.bundle_old_v1 = MaterialInput(source="station-a", document=doc_old)
        self.main_sig_old = doc_old["signatures"][OLD_NAME][KEY_ID]

        # Group 2 / station-b: the same v1 material, now signed under the
        # current name by the same organisation/key, plus an unrelated org
        # that coincidentally uses the same key id label.
        doc_new = base_material(VERSION_V1)
        sign_json(doc_new, CURRENT_NAME, self.main_key)
        sign_json(doc_new, OTHER_ORG, self.other_key)
        self.bundle_new_v1 = MaterialInput(source="station-b", document=doc_new)
        self.main_sig_new = doc_new["signatures"][CURRENT_NAME][KEY_ID]
        self.other_sig = doc_new["signatures"][OTHER_ORG][KEY_ID]

        # A later revision of the same material (different document version).
        doc_v2 = base_material(VERSION_V2)
        doc_v2["revision_note"] = "补充机构沿革附件"
        sign_json(doc_v2, CURRENT_NAME, self.main_key)
        self.bundle_v2 = MaterialInput(source="station-a", document=doc_v2)
        self.main_sig_v2 = doc_v2["signatures"][CURRENT_NAME][KEY_ID]

    def test_demo_keys_share_key_name_but_are_distinct(self):
        self.assertEqual(KEY_ID, "%s:%s" % (self.main_key.alg, self.main_key.version))
        self.assertEqual(KEY_ID, "%s:%s" % (self.other_key.alg, self.other_key.version))
        self.assertNotEqual(
            get_verify_key(self.main_key).encode(),
            get_verify_key(self.other_key).encode(),
        )
        # Ed25519 is deterministic: same key + same protected content -> same
        # signature, which is what makes the renamed duplicate recognisable.
        self.assertEqual(self.main_sig_old, self.main_sig_new)
        self.assertNotEqual(self.main_sig_new, self.other_sig)

    def test_identity_map_resolves_historical_name_to_current_org(self):
        report = check_signature_merge(
            [self.bundle_old_v1, self.bundle_new_v1],
            identity_map=self.identity_map,
            key_registry=self.registry,
        )

        organisations = {org["name"]: org for org in report.organizations}
        self.assertTrue(organisations[OLD_NAME]["mapped"])
        self.assertEqual(organisations[OLD_NAME]["canonical"], CURRENT_NAME)
        self.assertIn(CURRENT_NAME, organisations[OLD_NAME]["rule"])
        self.assertFalse(organisations[CURRENT_NAME]["mapped"])

        resolved = report.findings_with_code(CODE_ORG_IDENTITY_RESOLVED)
        self.assertEqual(len(resolved), 1)
        evidence = resolved[0].evidence
        self.assertEqual(evidence["name"], OLD_NAME)
        self.assertEqual(evidence["canonical"], CURRENT_NAME)
        self.assertIn("station-a", evidence["sources"])
        self.assertEqual(evidence["sources"], ["station-a"])

        current_org = organisations[CURRENT_NAME]
        self.assertEqual(current_org["canonical"], CURRENT_NAME)
        self.assertEqual(current_org["sources"], ["station-b"])

        serialised = json.loads(json.dumps(report.to_dict(), ensure_ascii=False))
        self.assertEqual(serialised["identity_map"][OLD_NAME], CURRENT_NAME)

    def test_same_org_same_version_recognised_as_duplicate(self):
        report = check_signature_merge(
            [self.bundle_old_v1, self.bundle_new_v1],
            identity_map=self.identity_map,
            key_registry=self.registry,
        )

        self.assertTrue(report.has_duplicates)
        duplicate_findings = report.findings_with_code(CODE_DUPLICATE_TESTIMONY)
        self.assertEqual(len(duplicate_findings), 1)

        group = report.duplicate_groups[0]
        self.assertEqual(group["canonical_org"], CURRENT_NAME)
        self.assertEqual(group["material_id"], MATERIAL_ID)
        self.assertEqual(group["doc_version"], VERSION_V1)
        self.assertEqual(set(group["signer_names"]), {OLD_NAME, CURRENT_NAME})
        self.assertEqual(set(group["sources"]), {"station-a", "station-b"})
        self.assertEqual(len(group["record_ids"]), 2)
        self.assertTrue(group["signature_values_equal"])
        self.assertEqual(
            group["key_fingerprint"], report.testimonies[0].key_fingerprint
        )

        # The duplicate pair is genuinely the same Ed25519 key and verifies.
        self.assertFalse(report.has_invalid_signatures)
        self.assertTrue(all(record.signature_valid for record in report.testimonies))

    def test_other_org_sharing_signature_key_name_is_retained(self):
        result = merge_signatures(
            [self.bundle_old_v1, self.bundle_new_v1],
            identity_map=self.identity_map,
            key_registry=self.registry,
        )
        report = result.report

        collisions = report.findings_with_code(CODE_SAME_KEY_ID_DIFFERENT_IDENTITY)
        self.assertEqual(len(collisions), 1)
        collision_evidence = collisions[0].evidence
        self.assertEqual(collision_evidence["key_id"], KEY_ID)
        self.assertEqual(collision_evidence["distinct_identity_count"], 2)

        key_group = next(
            group for group in report.same_key_id_groups if group["key_id"] == KEY_ID
        )
        self.assertEqual(key_group["distinct_identity_count"], 2)
        fingerprints = {
            identity["key_fingerprint"] for identity in key_group["identities"]
        }
        self.assertEqual(len(fingerprints), 2)

        # The lossless standard merge keeps every original signer block.
        merged = result.signatures
        self.assertEqual(merged[OLD_NAME][KEY_ID], self.main_sig_old)
        self.assertEqual(merged[CURRENT_NAME][KEY_ID], self.main_sig_new)
        self.assertEqual(merged[OTHER_ORG][KEY_ID], self.other_sig)

        # The canonical merge folds the historical name into the current org
        # block while preserving the unrelated org's identical key-name entry.
        canonical = result.canonical_signatures
        self.assertEqual(canonical[CURRENT_NAME][KEY_ID], self.main_sig_new)
        self.assertEqual(canonical[OTHER_ORG][KEY_ID], self.other_sig)
        self.assertNotEqual(
            canonical[CURRENT_NAME][KEY_ID], canonical[OTHER_ORG][KEY_ID]
        )

    def test_headline_two_groups_duplicate_and_collision_outcomes(self):
        group_a = [self.bundle_old_v1]
        group_b = [self.bundle_new_v1]
        result = merge_signatures(
            group_a + group_b,
            identity_map={OLD_NAME: CURRENT_NAME},
            key_registry=self.registry,
        )
        report = result.report

        self.assertEqual(len(report.duplicate_groups), 1)
        duplicate = report.duplicate_groups[0]
        self.assertEqual(duplicate["canonical_org"], CURRENT_NAME)
        self.assertEqual(duplicate["doc_version"], VERSION_V1)
        self.assertEqual(duplicate["sources"], ["station-a", "station-b"])

        self.assertTrue(report.has_identity_collisions)
        self.assertEqual(result.canonical_signatures[OTHER_ORG][KEY_ID], self.other_sig)
        self.assertEqual(
            result.canonical_signatures[CURRENT_NAME][KEY_ID], self.main_sig_new
        )

    def test_different_document_versions_are_flagged_and_not_deduped(self):
        report = check_signature_merge(
            [self.bundle_old_v1, self.bundle_v2],
            identity_map=self.identity_map,
            key_registry=self.registry,
        )

        self.assertTrue(report.has_version_mismatches)
        version_findings = report.findings_with_code(CODE_DOCUMENT_VERSION_MISMATCH)
        self.assertEqual(len(version_findings), 1)

        version_group = report.version_groups[0]
        self.assertEqual(version_group["material_id"], MATERIAL_ID)
        versions = {entry["version"]: entry for entry in version_group["versions"]}
        self.assertEqual(set(versions), {VERSION_V1, VERSION_V2})
        self.assertNotEqual(
            versions[VERSION_V1]["content_hash"],
            versions[VERSION_V2]["content_hash"],
        )

        # Same organisation and key but different protected version content is
        # not a duplicate testimony.
        self.assertEqual(report.duplicate_groups, [])

        signature_values = {record.signature_b64 for record in report.testimonies}
        self.assertIn(self.main_sig_old, signature_values)
        self.assertIn(self.main_sig_v2, signature_values)
        self.assertNotEqual(self.main_sig_old, self.main_sig_v2)

    def test_full_handoff_batch_reports_all_dimensions(self):
        result = merge_signatures(
            [self.bundle_old_v1, self.bundle_new_v1, self.bundle_v2],
            identity_map=self.identity_map,
            key_registry=self.registry,
        )
        report = result.report
        codes = set(report.codes)

        self.assertIn(CODE_ORG_IDENTITY_RESOLVED, codes)
        self.assertIn(CODE_DUPLICATE_TESTIMONY, codes)
        self.assertIn(CODE_SAME_KEY_ID_DIFFERENT_IDENTITY, codes)
        self.assertIn(CODE_DOCUMENT_VERSION_MISMATCH, codes)

        payload = json.loads(json.dumps(result.to_dict(), ensure_ascii=False))
        self.assertEqual(payload["check"]["status"], "conflict")
        self.assertEqual(payload["check"]["summary"]["testimonies"], 4)

        # MergeResult also supports mapping-style access for callers that treat
        # the handoff output as a plain dictionary.
        self.assertIs(result["report"], report)
        self.assertEqual(result["signatures"], result.signatures)
        self.assertEqual(result["check"]["status"], "conflict")

        # The v2 leaf collides with the v1 leaf under the same canonical
        # (org, key id); the merger preserves the distinct v2 signature under
        # a disambiguated key and records an explicit conflict finding.
        current_block = result.signatures[CURRENT_NAME]
        self.assertEqual(current_block[KEY_ID], self.main_sig_new)
        suffixed_keys = [key for key in current_block if key.startswith(KEY_ID + "#")]
        self.assertEqual(len(suffixed_keys), 1)
        self.assertEqual(current_block[suffixed_keys[0]], self.main_sig_v2)
        self.assertTrue(report.findings_with_code(CODE_LEAF_SIGNATURE_CONFLICT))

    def test_without_identity_map_rename_is_not_merged_as_same_org(self):
        report = check_signature_merge(
            [self.bundle_old_v1, self.bundle_new_v1],
            key_registry=self.registry,
        )
        self.assertEqual(report.duplicate_groups, [])
        canonical = {org["name"]: org["canonical"] for org in report.organizations}
        self.assertEqual(canonical[OLD_NAME], OLD_NAME)
        self.assertEqual(canonical[CURRENT_NAME], CURRENT_NAME)

    def test_accepts_tuple_dict_bundles_and_parallel_sources(self):
        report = check_signature_merge(
            [
                ("station-a", self.bundle_old_v1.document),
                {"source": "station-b", "document": self.bundle_new_v1.document},
            ],
            identity_map=self.identity_map,
        )
        self.assertEqual(len(report.testimonies), 3)
        self.assertEqual(len(report.duplicate_groups), 1)

        report_with_sources = check_signature_merge(
            [self.bundle_old_v1.document, self.bundle_new_v1.document],
            sources=["station-a", "station-b"],
            identity_map=self.identity_map,
            key_registry=self.registry,
        )
        self.assertEqual(
            {record.source for record in report_with_sources.testimonies},
            {"station-a", "station-b"},
        )

    def test_report_without_key_registry_still_detects_duplicate(self):
        report = check_signature_merge(
            [self.bundle_old_v1, self.bundle_new_v1],
            identity_map={OLD_NAME: CURRENT_NAME},
        )
        self.assertEqual(len(report.duplicate_groups), 1)
        self.assertIsNone(report.testimonies[0].key_fingerprint)
        self.assertIsNone(report.testimonies[0].signature_valid)

    def test_sign_json_call_semantics_are_preserved(self):
        parameters = list(inspect.signature(sign_json).parameters)
        self.assertEqual(parameters, ["json_object", "signature_name", "signing_key"])

        document = {"foo": "bar"}
        returned = sign_json(document, "Alice", self.main_key)
        self.assertIs(returned, document)
        self.assertIn("signatures", document)
        self.assertIn("Alice", document["signatures"])
        self.assertIn(KEY_ID, document["signatures"]["Alice"])
        # The original helper still strips and restores the unprotected block.
        document_with_unsigned = {"foo": "bar", "unsigned": {"trace": 1}}
        signed = sign_json(document_with_unsigned, "Alice", self.main_key)
        self.assertEqual(signed["unsigned"], {"trace": 1})
        self.assertEqual(signed["foo"], "bar")


class MergeCheckEdgeCaseTestCase(unittest.TestCase):
    def setUp(self):
        self.key = nacl.signing.SigningKey(
            hashlib.sha256(b"edge-case-demo-key").digest()
        )
        self.key.alg = "ed25519"
        self.key.version = "demo"
        self.registry = KeyRegistry()
        self.registry.add("档案馆", KEY_ID, get_verify_key(self.key))

    def _signed(self, version=VERSION_V1, **overrides):
        document = base_material(version)
        document.update(overrides)
        sign_json(document, "档案馆", self.key)
        return document

    def test_invalid_signature_is_reported_as_error(self):
        document = self._signed()
        document["signatures"]["档案馆"][KEY_ID] = encode_base64(b"x" * 64)

        report = check_signature_merge(
            [MaterialInput("station-a", document)], key_registry=self.registry
        )

        self.assertTrue(report.has_invalid_signatures)
        self.assertEqual(
            report.findings_with_code(CODE_SIGNATURE_INVALID)[0].severity, "error"
        )
        self.assertEqual(report.status, "error")
        self.assertFalse(report.testimonies[0].signature_valid)
        self.assertIsNotNone(report.testimonies[0].signature_error)

    def test_same_version_label_with_different_content_is_conflict(self):
        first = self._signed(VERSION_V1, title="第一版清册")
        second = self._signed(VERSION_V1, title="被改写的清册")

        report = check_signature_merge(
            [
                MaterialInput("station-a", first),
                MaterialInput("station-b", second),
            ],
            key_registry=self.registry,
        )

        version_group = report.version_groups[0]
        self.assertTrue(version_group["same_version_content_conflict"])
        self.assertTrue(report.findings_with_code(CODE_DOCUMENT_CONTENT_MISMATCH))
        self.assertEqual(report.duplicate_groups, [])

    def test_identity_map_follows_rename_chain_and_callable(self):
        identity_map = IdentityMap({"旧科": "局", "局": CURRENT_NAME})
        resolved = identity_map.resolve("旧科")
        self.assertTrue(resolved.mapped)
        self.assertEqual(resolved.canonical, CURRENT_NAME)
        self.assertEqual(resolved.rule, "旧科 -> 局 -> %s" % CURRENT_NAME)

        callable_map = IdentityMap(resolver=lambda name: name.upper())
        self.assertEqual(callable_map.resolve("alice").canonical, "ALICE")

    def test_single_document_and_bad_inputs(self):
        document = self._signed()
        report = check_signature_merge(document, key_registry=self.registry)
        self.assertEqual(len(report.testimonies), 1)
        self.assertEqual(report.testimonies[0].source, "station-01")

        with self.assertRaises(TypeError):
            check_signature_merge([42])

        with self.assertRaises(ValueError):
            check_signature_merge([document], sources=["station-a", "station-b"])


if __name__ == "__main__":
    unittest.main()
