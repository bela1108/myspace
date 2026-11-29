# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""Tests for offline delivery receipt verification."""

import unittest

import attr
import securesystemslib.exceptions

from in_toto.exceptions import ReceiptVerificationError
from in_toto.models.layout import Layout, Step
from in_toto.models.link import FILENAME_FORMAT, Link
from in_toto.models.metadata import Envelope, Metablock
from in_toto.verifylib import (
    in_toto_verify,
    normalize_receipts,
    verify_offline_receipts,
)
from tests.common import SignerStore, TmpDirMixin


def digest(char):
    """Return a fictitious SHA-256 hash dictionary."""
    return {"sha256": char * 64}


class TestOfflineReceipts(unittest.TestCase):
    """Test receipt matching against fixed link metadata."""

    @classmethod
    def setUpClass(cls):
        cls.layout = Layout(
            steps=[
                Step(
                    name="build-linux",
                    expected_products=[["CREATE", "linux.deb"]],
                ),
                Step(
                    name="build-mac",
                    expected_products=[["CREATE", "mac.pkg"]],
                ),
                Step(
                    name="publish",
                    expected_products=[["ALLOW", "*"]],
                ),
            ]
        )
        cls.links = {
            "build-linux": Link(
                name="build-linux",
                materials={"source.tar": digest("a")},
                products={"linux.deb": digest("1")},
            ),
            "build-mac": Link(
                name="build-mac",
                materials={
                    "source.tar": digest("a"),
                    "license.txt": digest("b"),
                },
                products={"mac.pkg": digest("2")},
            ),
            "publish": Link(
                name="publish",
                materials={
                    "linux.deb": digest("1"),
                    "mac.pkg": digest("2"),
                },
                products={
                    "linux.deb": digest("1"),
                    "mac.pkg": digest("2"),
                },
            ),
        }

    def test_split_products_share_materials_but_trace_own_steps(self):
        """Each installer is traced to its producer, not the final publisher."""
        receipts = [
            {
                "path": "linux.deb",
                "sha256": "1" * 64,
                "materials": ["source.tar"],
            },
            {
                "path": "mac.pkg",
                "digest": digest("2"),
                "materials": {
                    "source.tar": digest("a"),
                    "license.txt": digest("b"),
                },
            },
        ]

        report = verify_offline_receipts(self.layout, self.links, receipts)

        self.assertTrue(report["ok"])
        self.assertListEqual(
            [(row["artifact"], row["step"]) for row in report["signoff"]],
            [("linux.deb", "build-linux"), ("mac.pkg", "build-mac")],
        )
        self.assertDictEqual(
            report["shared_materials"],
            {"source.tar": ["linux.deb", "mac.pkg"]},
        )

    def test_material_obligation_is_not_shared_between_receipts(self):
        """A shared material cannot satisfy another receipt's obligation."""
        links = {
            "build-linux": Link(
                name="build-linux",
                materials={"source.tar": digest("a")},
                products={"linux.deb": digest("1")},
            ),
            "build-mac": Link(
                name="build-mac",
                materials={},
                products={"mac.pkg": digest("2")},
            ),
        }
        receipts = [
            {
                "path": "linux.deb",
                "digest": digest("1"),
                "materials": ["source.tar"],
            },
            {
                "path": "mac.pkg",
                "digest": digest("2"),
                "materials": ["source.tar"],
            },
        ]

        report = verify_offline_receipts(self.layout, links, receipts)

        self.assertFalse(report["ok"])
        self.assertListEqual(
            report["unresolved"],
            [
                {
                    "artifact": "mac.pkg",
                    "digest": digest("2"),
                    "reason": "material-mismatch",
                    "candidates": ["build-mac"],
                }
            ],
        )

    def test_unresolved_artifacts_are_listed_separately(self):
        """Missing, changed and passthrough-only artifacts are distinguished."""
        links = {
            "build-linux": Link(
                name="build-linux",
                materials={},
                products={"linux.deb": digest("9")},
            ),
            "publish": Link(
                name="publish",
                materials={"mac.pkg": digest("2")},
                products={"mac.pkg": digest("2")},
            ),
        }
        receipts = {
            "missing.zip": digest("3"),
            "linux.deb": digest("1"),
            "mac.pkg": digest("2"),
        }

        report = verify_offline_receipts(self.layout, links, receipts)

        self.assertFalse(report["ok"])
        self.assertListEqual(report["signoff"], [])
        self.assertEqual(
            [row["reason"] for row in report["unresolved"]],
            ["not-in-products", "digest-mismatch", "not-produced"],
        )
        self.assertEqual(len(report["receipts"]), 3)

    def test_accepts_threshold_metadata_collections(self):
        """Links may be wrapped in signed metadata keyed by functionary."""
        keyid = SignerStore.rsa_pub["keyid"]
        link = Metablock(signed=self.links["build-linux"])
        links = {"build-linux": {keyid: link}}

        report = verify_offline_receipts(
            self.layout, links, {"linux.deb": digest("1")}
        )

        self.assertTrue(report["ok"])
        self.assertEqual(report["signoff"][0]["step"], "build-linux")

    def test_receipt_shorthands(self):
        """Normalize digest strings, hash dictionaries and names."""
        normalized = normalize_receipts(
            [
                {"path": "a", "sha256": "1" * 64},
                {"name": "b", "digest": digest("2")},
                "c",
            ]
        )
        normalized.extend(normalize_receipts({"d": "4" * 64}))

        self.assertListEqual(
            [(item["path"], item["digest"]) for item in normalized],
            [
                ("a", digest("1")),
                ("b", digest("2")),
                ("c", None),
                ("d", digest("4")),
            ],
        )

    def test_accepts_all_fixed_link_containers(self):
        """Accept links as objects, raw dictionaries, and lists."""
        raw_link = attr.asdict(self.links["build-linux"])
        metablock = Metablock(signed=self.links["build-linux"]).to_dict()
        envelope = Envelope.from_signable(self.links["build-linux"]).to_dict()

        for payload in [raw_link, metablock, envelope, [raw_link]]:
            report = verify_offline_receipts(
                Metablock(signed=self.layout),
                {"build-linux": payload},
                {"linux.deb": digest("1")},
            )
            self.assertTrue(report["ok"])
            self.assertEqual(report["signoff"][0]["step"], "build-linux")

    def test_layout_is_optional(self):
        """Without a layout, product-vs-material still identifies production."""
        report = verify_offline_receipts(
            None,
            {"build-linux": self.links["build-linux"]},
            {"linux.deb": digest("1")},
        )

        self.assertTrue(report["ok"])
        self.assertEqual(report["signoff"][0]["step"], "build-linux")

    def test_invalid_inputs_are_rejected(self):
        """Reject malformed layouts, links and receipts."""
        with self.assertRaises(securesystemslib.exceptions.FormatError):
            verify_offline_receipts("not-a-layout", self.links, {})

        with self.assertRaises(securesystemslib.exceptions.FormatError):
            verify_offline_receipts(self.layout, [], {})

        with self.assertRaises(securesystemslib.exceptions.FormatError):
            verify_offline_receipts(self.layout, {"build-linux": object()}, {})

        self.assertListEqual(normalize_receipts(None), [])
        with self.assertRaises(securesystemslib.exceptions.FormatError):
            normalize_receipts("not-receipts")
        with self.assertRaises(securesystemslib.exceptions.FormatError):
            normalize_receipts([object()])
        with self.assertRaises(securesystemslib.exceptions.FormatError):
            normalize_receipts([{"sha256": "1" * 64}])
        with self.assertRaises(securesystemslib.exceptions.FormatError):
            normalize_receipts({"linux.deb": 1})
        with self.assertRaises(securesystemslib.exceptions.FormatError):
            normalize_receipts({"linux.deb": {"materials": 1}})


class TestVerifyWithOfflineReceipts(unittest.TestCase, TmpDirMixin):
    """Test receipt checks after normal in-toto verification."""

    @classmethod
    def setUpClass(cls):
        cls.set_up_test_dir()
        keyid = SignerStore.rsa_pub["keyid"]
        cls.layout = Layout(
            keys={keyid: SignerStore.rsa_pub},
            steps=[
                Step(
                    name="build-linux",
                    pubkeys=[keyid],
                    expected_products=[["CREATE", "linux.deb"]],
                ),
                Step(
                    name="build-mac",
                    pubkeys=[keyid],
                    expected_products=[["CREATE", "mac.pkg"]],
                ),
            ],
        )
        cls.layout_metadata = Metablock(signed=cls.layout)
        cls.layout_metadata.create_signature(SignerStore.rsa)

        for step_name, artifact, digest_char in [
            ("build-linux", "linux.deb", "1"),
            ("build-mac", "mac.pkg", "2"),
        ]:
            link_metadata = Metablock(
                signed=Link(
                    name=step_name,
                    materials={"source.tar": digest("a")},
                    products={artifact: digest(digest_char)},
                )
            )
            link_metadata.create_signature(SignerStore.rsa)
            filename = FILENAME_FORMAT.format(step_name=step_name, keyid=keyid)
            link_metadata.dump(filename)

    @classmethod
    def tearDownClass(cls):
        cls.tear_down_test_dir()

    def test_receipt_report_is_attached_after_verification(self):
        """Normal verification returns a report in addition to the summary."""
        summary = in_toto_verify(
            self.layout_metadata,
            {SignerStore.rsa_pub["keyid"]: SignerStore.rsa_pub},
            receipts={
                "linux.deb": digest("1"),
                "mac.pkg": digest("2"),
            },
        )

        self.assertTrue(summary.receipt_report["ok"])
        self.assertListEqual(
            [row["step"] for row in summary.receipt_report["signoff"]],
            ["build-linux", "build-mac"],
        )

    def test_unresolved_receipt_fails_verification_with_report(self):
        """A receipt failure is raised only after normal checks pass."""
        with self.assertRaises(ReceiptVerificationError) as error_ctx:
            in_toto_verify(
                self.layout_metadata,
                {SignerStore.rsa_pub["keyid"]: SignerStore.rsa_pub},
                receipts={"unknown.deb": digest("3")},
            )

        self.assertEqual(
            error_ctx.exception.report["unresolved"][0]["artifact"],
            "unknown.deb",
        )


if __name__ == "__main__":
    unittest.main()
