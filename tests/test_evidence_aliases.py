# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""Tests for read-only material alias reconciliation."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from in_toto.evidence_aliases import (
    ALIAS_INPUT_SCHEMA,
    CONFLICT,
    CONTENT_EQUIVALENT,
    MISSING_ORIGINAL_WITNESS,
    PATH_EQUIVALENT,
    audit_material_alias_files,
    load_alias_input,
    normalize_path,
    parse_alias_document,
    reconcile_material_aliases,
    render_report,
)
from in_toto.exceptions import AliasInputError
from in_toto.models.link import Link
from in_toto.models.metadata import Envelope, Metablock, Metadata
from tests.common import PEMS, SignerStore

SOURCE_CONTENT = b"archived source package for alias review\n"
CONFLICT_CONTENT = b"different archived source package\n"

WORKDIR_A = "/archive/build-a/workspace/project"
WORKDIR_B = "/archive/build-b/ci/workspace/project"
PATH_A = f"{WORKDIR_A}/vendor/source.tar.gz"
PATH_B = f"{WORKDIR_B}/vendor/source.tar.gz"
PATH_MISSING = "/archive/build-c/workspace/project/vendor/source.tar.gz"
CANONICAL = "vendor/source.tar.gz"


def digest(data: bytes, algorithm: str = "sha256") -> str:
    return hashlib.new(algorithm, data).hexdigest()


def write_signed_link(  # noqa: PLR0913 - test fixture records one small link
    directory: Path,
    filename: str,
    material_path: str,
    hashes: dict[str, str],
    *,
    signer,
    workdir: str,
    use_dsse: bool = False,
) -> Path:
    """Create a small, correctly signed in-toto link in a temp directory."""

    link = Link(
        name=filename.removesuffix(".link"),
        materials={material_path: hashes},
        products={},
        command=["/usr/bin/make", "package"],
        byproducts={"stdout": "", "stderr": "", "return-value": 0},
        environment={"workdir": workdir},
    )
    metadata = (
        Envelope.from_signable(link) if use_dsse else Metablock(signed=link)
    )
    metadata.create_signature(signer)
    link_path = directory / filename
    metadata.dump(str(link_path))
    return link_path


def write_alias_file(
    directory: Path, document: dict, filename: str = "material-aliases.json"
) -> Path:
    alias_path = directory / filename
    alias_path.write_text(json.dumps(document, indent=2), encoding="utf-8")
    return alias_path


def alias_document(*paths: str, canonical: str = CANONICAL) -> dict:
    return {
        "schema": ALIAS_INPUT_SCHEMA,
        "aliases": [
            {
                "id": "archived-source-package",
                "canonical_material": canonical,
                "reviewer": "reviewer@example.com",
                "reason": "Two archived build hosts used different workdirs.",
                "decision": "accepted-for-review",
                "paths": list(paths),
            }
        ],
    }


class TestMaterialAliasReconciliation(unittest.TestCase):
    """Verify alias classifications using two signed offline links."""

    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.directory = Path(self.temporary_directory.name)
        self.public_keys = [SignerStore.ed25519_pub, SignerStore.ecdsa_pub]
        self.public_key_paths = [
            str(PEMS / "ed25519_public.pem"),
            str(PEMS / "ecdsa_public.pem"),
        ]

    def _matched_pair(self) -> tuple[Path, Path]:
        same_hash = {"sha256": digest(SOURCE_CONTENT)}
        link_a = write_signed_link(
            self.directory,
            f"build-a.{SignerStore.ed25519_pub['keyid'][:8]}.link",
            PATH_A,
            same_hash,
            signer=SignerStore.ed25519,
            workdir=WORKDIR_A,
        )
        link_b = write_signed_link(
            self.directory,
            f"build-b.{SignerStore.ecdsa_pub['keyid'][:8]}.link",
            PATH_B,
            same_hash,
            signer=SignerStore.ecdsa,
            workdir=WORKDIR_B,
        )
        return link_a, link_b

    def test_content_equivalent_pair_can_merge_without_changing_links(self):
        """Matching signed hashes corroborate an explicit path alias."""

        link_a, link_b = self._matched_pair()
        alias_path = write_alias_file(
            self.directory, alias_document(PATH_A, PATH_B)
        )
        link_a_bytes_before = link_a.read_bytes()
        link_b_bytes_before = link_b.read_bytes()

        report = audit_material_alias_files(
            [link_a, link_b], alias_path, public_keys=self.public_keys
        )

        group = report["groups"][0]
        self.assertTrue(report["ok"])
        self.assertEqual(group["classification"], CONTENT_EQUIVALENT)
        self.assertTrue(group["mergeable"])
        self.assertFalse(group["requires_manual_review"])
        self.assertEqual(group["merge_basis"], "content_hash")
        self.assertEqual(group["canonical_material"], CANONICAL)
        self.assertEqual(
            {
                observation["recorded_path"]
                for observation in group["observations"]
            },
            {PATH_A, PATH_B},
        )
        self.assertEqual(
            [
                observation["link_workdir"]
                for observation in group["observations"]
            ],
            [WORKDIR_A, WORKDIR_B],
        )
        self.assertEqual(report["summary"]["counts"][CONTENT_EQUIVALENT], 1)
        self.assertEqual(report["summary"]["signature"]["status"], "valid")
        self.assertEqual(link_a.read_bytes(), link_a_bytes_before)
        self.assertEqual(link_b.read_bytes(), link_b_bytes_before)

        Metadata.load(link_a).verify_signature(SignerStore.ed25519_pub)
        Metadata.load(link_b).verify_signature(SignerStore.ecdsa_pub)

    def test_path_equivalent_without_comparable_content_hash(self):
        """Explicit aliases merge path names when hash algorithms differ."""

        link_a = write_signed_link(
            self.directory,
            "build-a.path.link",
            PATH_A,
            {"sha256": digest(SOURCE_CONTENT, "sha256")},
            signer=SignerStore.ed25519,
            workdir=WORKDIR_A,
        )
        link_b = write_signed_link(
            self.directory,
            "build-b.path.link",
            PATH_B,
            {"sha512": digest(SOURCE_CONTENT, "sha512")},
            signer=SignerStore.ed25519,
            workdir=WORKDIR_B,
        )
        alias_path = write_alias_file(
            self.directory, alias_document(PATH_A, PATH_B)
        )

        report = audit_material_alias_files(
            [link_a, link_b],
            alias_path,
            public_keys=[SignerStore.ed25519_pub],
        )

        group = report["groups"][0]
        self.assertEqual(group["classification"], PATH_EQUIVALENT)
        self.assertTrue(group["mergeable"])
        self.assertEqual(group["merge_basis"], "reviewed_path_alias")
        self.assertEqual(group["comparison"]["matching_algorithms"], [])
        self.assertEqual(group["comparison"]["conflicting_algorithms"], [])
        self.assertIn(
            "content_evidence_unavailable",
            [finding["code"] for finding in group["findings"]],
        )

    def test_missing_original_witness_requires_followup(self):
        """A declared alias path absent from both links is not merged."""

        link_a, link_b = self._matched_pair()
        alias_path = write_alias_file(
            self.directory, alias_document(PATH_A, PATH_B, PATH_MISSING)
        )

        report = audit_material_alias_files([link_a, link_b], alias_path)

        group = report["groups"][0]
        self.assertEqual(group["classification"], MISSING_ORIGINAL_WITNESS)
        self.assertFalse(group["mergeable"])
        self.assertTrue(group["requires_manual_review"])
        self.assertEqual(len(group["observations"]), 2)
        self.assertEqual(
            group["findings"][0]["code"], "original_witness_missing"
        )
        self.assertIn(PATH_MISSING, group["findings"][0]["message"])
        self.assertEqual(report["summary"]["manual_review_groups"], 1)
        self.assertFalse(report["ok"])

    def test_hash_conflict_requires_manual_investigation(self):
        """Same alias and algorithm but different digests is a conflict."""

        link_a = write_signed_link(
            self.directory,
            "build-a.conflict.link",
            PATH_A,
            {"sha256": digest(SOURCE_CONTENT)},
            signer=SignerStore.ed25519,
            workdir=WORKDIR_A,
        )
        link_b = write_signed_link(
            self.directory,
            "build-b.conflict.link",
            PATH_B,
            {"sha256": digest(CONFLICT_CONTENT)},
            signer=SignerStore.ecdsa,
            workdir=WORKDIR_B,
        )
        alias_path = write_alias_file(
            self.directory, alias_document(PATH_A, PATH_B)
        )

        report = audit_material_alias_files(
            [link_a, link_b], alias_path, public_keys=self.public_keys
        )

        group = report["groups"][0]
        self.assertEqual(group["classification"], CONFLICT)
        self.assertFalse(group["mergeable"])
        self.assertTrue(group["requires_manual_review"])
        self.assertEqual(
            group["comparison"]["conflicting_algorithms"], ["sha256"]
        )
        self.assertEqual(group["findings"][0]["code"], "hash_conflict")
        self.assertEqual(report["summary"]["counts"][CONFLICT], 1)
        self.assertFalse(report["ok"])

    def test_flat_mapping_and_contradictory_alias_input(self):
        """Accept simple mappings and reject one path with two owners."""

        link_a, link_b = self._matched_pair()
        report = reconcile_material_aliases(
            [link_a, link_b], {PATH_A: CANONICAL, PATH_B: CANONICAL}
        )
        self.assertEqual(report["groups"][0]["canonical_material"], CANONICAL)
        self.assertEqual(
            report["groups"][0]["classification"], CONTENT_EQUIVALENT
        )

        with self.assertRaises(AliasInputError):
            parse_alias_document(
                {
                    "aliases": [
                        {"canonical_material": "one", "paths": [PATH_A]},
                        {"canonical_material": "two", "paths": [PATH_A]},
                    ]
                }
            )

    def test_invalid_signature_makes_report_not_ok(self):
        """Signature verification failures are evidence-integrity findings."""

        link_a = write_signed_link(
            self.directory,
            "build-a.bad-signature.link",
            PATH_A,
            {"sha256": digest(SOURCE_CONTENT)},
            signer=SignerStore.ed25519,
            workdir=WORKDIR_A,
        )
        alias_path = write_alias_file(self.directory, alias_document(PATH_A))

        report = audit_material_alias_files(
            [link_a], alias_path, public_keys=[SignerStore.rsa_pub]
        )

        self.assertEqual(report["links"][0]["signature_status"], "invalid")
        self.assertEqual(report["summary"]["signature"]["status"], "invalid")
        self.assertFalse(report["ok"])

    def test_dsse_link_reconciles_with_traditional_link(self):
        """The audit reads both DSSE envelopes and traditional metablocks."""

        same_hash = {"sha256": digest(SOURCE_CONTENT)}
        link_a = write_signed_link(
            self.directory,
            "build-a.traditional.link",
            PATH_A,
            same_hash,
            signer=SignerStore.ed25519,
            workdir=WORKDIR_A,
        )
        link_b = write_signed_link(
            self.directory,
            "build-b.dsse.link",
            PATH_B,
            same_hash,
            signer=SignerStore.ecdsa,
            workdir=WORKDIR_B,
            use_dsse=True,
        )
        alias_path = write_alias_file(
            self.directory, alias_document(PATH_A, PATH_B)
        )

        report = audit_material_alias_files(
            [link_a, link_b], alias_path, public_keys=self.public_keys
        )

        self.assertIsInstance(Metadata.load(link_b), Envelope)
        self.assertEqual(
            report["groups"][0]["classification"], CONTENT_EQUIVALENT
        )
        self.assertEqual(report["summary"]["signature"]["status"], "valid")


class TestAliasInputParsing(unittest.TestCase):
    """Validate reviewable alias input and report rendering edge cases."""

    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.directory = Path(self.temporary_directory.name)

    def test_normalize_path_is_lexical_and_filesystem_free(self):
        self.assertEqual(
            normalize_path("C:\\build\\a\\source.tar.gz"),
            "C:/build/a/source.tar.gz",
        )
        self.assertEqual(
            normalize_path("file:///archive/build-a/source.tar.gz"),
            "/archive/build-a/source.tar.gz",
        )
        self.assertEqual(
            normalize_path("/archive/build-a/../build-a/source.tar.gz"),
            "/archive/build-a/source.tar.gz",
        )
        with self.assertRaises(AliasInputError):
            normalize_path(123)  # type: ignore[arg-type]

    def test_load_alias_input_rejects_unreadable_and_invalid_json(self):
        with self.assertRaises(AliasInputError):
            load_alias_input(self.directory / "missing.json")

        invalid_json = self.directory / "invalid.json"
        invalid_json.write_text("{not valid JSON", encoding="utf-8")
        with self.assertRaises(AliasInputError):
            load_alias_input(invalid_json)

        not_object = self.directory / "array.json"
        not_object.write_text("[]", encoding="utf-8")
        with self.assertRaises(AliasInputError):
            load_alias_input(not_object)

    def test_parse_alias_document_rejects_malformed_rules(self):
        malformed_documents = [
            {"aliases": [{"canonical_material": "pkg"}]},
            {"aliases": [{"paths": [PATH_A]}]},
            {"aliases": [{"canonical_material": "pkg", "paths": "not-list"}]},
            {"aliases": [{"canonical_material": "pkg", "paths": [123]}]},
            {"schema": "unsupported/v1", "aliases": []},
        ]
        for document in malformed_documents:
            with (
                self.subTest(document=document),
                self.assertRaises(AliasInputError),
            ):
                parse_alias_document(document)

    def test_render_report_rejects_unknown_format(self):
        with self.assertRaises(AliasInputError):
            render_report({}, "yaml")


if __name__ == "__main__":
    unittest.main()
