# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""Tests for the offline three-state evidence ledger."""

import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

import securesystemslib.formats
from securesystemslib.signer import CryptoSigner

from in_toto.evidence import (
    CONFIRMED,
    REFUTED,
    UNKNOWN,
    build_evidence_ledger,
    export_ledger,
    ledger_from_files,
    load_verifiers,
    verifiers_from_layout,
)
from in_toto.in_toto_evidence import main as evidence_main
from in_toto.models.layout import Layout, Step
from in_toto.models.link import Link
from in_toto.models.metadata import Envelope, Metablock


PRODUCT_HASH = {"sha256": "00" * 32}


class TestEvidenceLedger(unittest.TestCase):
    """Test offline comparison of link copies."""

    @classmethod
    def setUpClass(cls):
        cls.signer = CryptoSigner.generate_ed25519()
        cls.public_key = cls.signer.public_key.to_dict()
        cls.public_key["keyid"] = cls.signer.public_key.keyid
        cls.verifiers = {cls.public_key["keyid"]: cls.public_key}

    def _signed_link(
        self,
        exit_value=None,
        include_byproducts=True,
        products=None,
        name="build",
        signer=None,
    ):
        byproducts = {}
        if include_byproducts:
            byproducts = {
                "return-value": exit_value,
                "stdout": "command output",
                "stderr": "",
            }
        link = Link(
            name=name,
            products=products or {"out.txt": PRODUCT_HASH},
            byproducts=byproducts,
        )
        metadata = Metablock(signed=link)
        metadata.create_signature(signer or self.signer)
        return metadata

    def _raw_link_without_byproducts(self, name="build"):
        payload = {
            "_type": "link",
            "name": name,
            "materials": {},
            "products": {"out.txt": PRODUCT_HASH},
            "command": [],
            "environment": {},
        }
        signable = securesystemslib.formats.encode_canonical(payload)
        signature = self.signer.sign(signable.encode("utf-8")).to_dict()
        return {"signatures": [signature], "signed": payload}

    def test_exit_confirmed_from_one_copy_and_gap_in_stale_copy(self):
        """A stale copy keeps its artifact evidence but exposes its exit gap."""
        first = self._signed_link(exit_value=0)
        stale = self._signed_link(include_byproducts=False)

        ledger = build_evidence_ledger(
            [("with-byproducts.link", first), ("artifacts-only.link", stale)],
            self.verifiers,
        )

        self.assertEqual(ledger.exit_declaration.state, CONFIRMED)
        self.assertEqual(
            ledger.exit_declaration.value["verified_values"], [0]
        )
        declarations = ledger.exit_declaration.value["declarations"]
        self.assertEqual(declarations[0]["state"], CONFIRMED)
        self.assertEqual(declarations[1]["state"], UNKNOWN)
        self.assertEqual(
            declarations[1]["gap"], "signed.byproducts.return-value"
        )

        # The copies intentionally have different signed bytes. The stale
        # copy's signature and artifacts remain independently confirmed.
        self.assertEqual(ledger.signable_content.state, REFUTED)
        self.assertIn(
            "byproducts.return-value",
            ledger.signable_content.value["differences"],
        )
        self.assertEqual(ledger.copies[1].signature_state, CONFIRMED)
        self.assertEqual(ledger.confirmed_evidence["state"], CONFIRMED)
        for record in ledger.confirmed_evidence["artifacts"]:
            self.assertEqual(record["state"], CONFIRMED)
        self.assertIn("signed.byproducts.return-value", ledger.gaps)
        summary = ledger.to_dict()["summary"]["records"]
        self.assertEqual(summary[UNKNOWN], 2)
        self.assertTrue(
            any(
                record.kind == "exit-declaration"
                and record.state == UNKNOWN
                and "signed.byproducts.return-value" in record.gaps
                for record in ledger.records
            )
        )

    def test_two_agreeing_signed_copies_confirm_everything(self):
        """Identical copies confirm exit, signable bytes and artifacts."""
        first = self._signed_link(exit_value=0)
        second = self._signed_link(exit_value=0)

        ledger = build_evidence_ledger(
            [("first.link", first), ("second.link", second)],
            self.verifiers,
        )

        self.assertEqual(ledger.exit_declaration.state, CONFIRMED)
        self.assertEqual(ledger.signable_content.state, CONFIRMED)
        self.assertEqual(ledger.confirmed_evidence["state"], CONFIRMED)
        self.assertEqual(ledger.gaps, [])

    def test_conflicting_verified_exit_is_refuted(self):
        """Two valid signed copies with different exits are a refutation."""
        first = self._signed_link(exit_value=0)
        second = self._signed_link(exit_value=1)

        ledger = build_evidence_ledger(
            [("zero.link", first), ("one.link", second)],
            self.verifiers,
        )

        self.assertEqual(ledger.exit_declaration.state, REFUTED)
        self.assertEqual(
            sorted(ledger.exit_declaration.value["verified_values"]),
            [0, 1],
        )
        self.assertEqual(ledger.exit_declaration.gaps, [])

    def test_missing_exit_everywhere_reports_both_gap_paths(self):
        """No exit claim at all is unknown, not refuted."""
        first = self._signed_link(include_byproducts=False)
        second = self._signed_link(include_byproducts=False)

        ledger = build_evidence_ledger(
            [("first.link", first), ("second.link", second)],
            self.verifiers,
        )

        self.assertEqual(ledger.exit_declaration.state, UNKNOWN)
        self.assertEqual(ledger.signable_content.state, CONFIRMED)
        self.assertEqual(
            ledger.exit_declaration.gaps,
            ["signed.byproducts.return-value"],
        )
        declarations = ledger.exit_declaration.value["declarations"]
        self.assertEqual(
            [declaration["gap"] for declaration in declarations],
            ["signed.byproducts.return-value"] * 2,
        )

    def test_without_verifiers_exit_stays_unknown(self):
        """Presence of a signature is not treated as confirmation."""
        first = self._signed_link(exit_value=0)
        second = self._signed_link(exit_value=0)

        ledger = build_evidence_ledger(
            [("first.link", first), ("second.link", second)]
        )

        self.assertEqual(ledger.exit_declaration.state, UNKNOWN)
        self.assertEqual(ledger.signable_content.state, UNKNOWN)
        self.assertEqual(ledger.confirmed_evidence["state"], UNKNOWN)
        self.assertIn(
            f"verifiers.{self.public_key['keyid']}", ledger.gaps
        )

    def test_tampered_exit_is_refuted_and_other_copy_still_confirms(self):
        """A post-signing edit invalidates only the edited copy's evidence."""
        first = self._signed_link(exit_value=0)
        first.signed.byproducts["return-value"] = 1
        second = self._signed_link(exit_value=1)

        ledger = build_evidence_ledger(
            [("tampered.link", first), ("valid.link", second)],
            self.verifiers,
        )

        self.assertEqual(ledger.copies[0].signature_state, REFUTED)
        self.assertEqual(ledger.copies[1].signature_state, CONFIRMED)
        self.assertEqual(ledger.exit_declaration.state, CONFIRMED)
        self.assertEqual(
            ledger.exit_declaration.value["verified_values"], [1]
        )

    def test_dsse_envelope_is_supported(self):
        """DSSE signable bytes are the PAE, and are reported as such."""
        link = Link(
            name="build",
            products={"out.txt": PRODUCT_HASH},
            byproducts={"return-value": 0},
        )
        first = Envelope.from_signable(link)
        first.create_signature(self.signer)
        second = Envelope.from_signable(link)
        second.create_signature(self.signer)

        ledger = build_evidence_ledger(
            [("first.dsse", first), ("second.dsse", second)],
            self.verifiers,
        )

        self.assertEqual(ledger.exit_declaration.state, CONFIRMED)
        self.assertEqual(ledger.signable_content.state, CONFIRMED)
        self.assertEqual(
            ledger.signable_content.value["scopes"], ["dsse.pae"]
        )

    def test_export_is_allowlisted(self):
        """Export returns only requested fields and no stdout/stderr."""
        first = self._signed_link(exit_value=0)
        stale = self._signed_link(include_byproducts=False)
        ledger = build_evidence_ledger(
            [("first.link", first), ("stale.link", stale)],
            self.verifiers,
        )

        exported = ledger.export(
            ["link_name", "exit_declaration.state", "gaps"]
        )
        self.assertEqual(
            set(exported),
            {"link_name", "exit_declaration", "gaps"},
        )
        self.assertEqual(
            exported["exit_declaration"]["state"], CONFIRMED
        )
        self.assertNotIn("command output", json.dumps(exported))

        full_export = export_ledger(ledger.to_dict())
        self.assertNotIn("command output", json.dumps(full_export))

    def test_layout_supplies_authorized_verifiers(self):
        """Layout keys authorize the matching step's link."""
        layout = Layout(
            steps=[Step(name="build", pubkeys=[self.public_key["keyid"]])],
            keys=self.verifiers,
        )
        verifier_set = verifiers_from_layout(layout, "build")
        self.assertTrue(
            verifier_set.is_authorized(self.public_key["keyid"])
        )

        first = self._signed_link(exit_value=0)
        ledger = build_evidence_ledger(
            [("first.link", first)],
            layout=layout,
        )
        self.assertEqual(ledger.exit_declaration.state, CONFIRMED)

    def test_stale_link_signed_without_byproducts_keeps_signature(self):
        """Missing fields are not reinserted before signature verification."""
        raw_copy = self._raw_link_without_byproducts()

        ledger = build_evidence_ledger([("raw.link", raw_copy)], self.verifiers)

        self.assertEqual(ledger.copies[0].signature_state, CONFIRMED)
        self.assertEqual(ledger.exit_declaration.state, UNKNOWN)
        self.assertEqual(
            ledger.exit_declaration.gaps, ["signed.byproducts"]
        )
        self.assertEqual(
            ledger.confirmed_evidence["artifacts"][0]["state"], CONFIRMED
        )

    def test_raw_stale_copy_does_not_erase_verified_exit(self):
        """A raw stale copy is unknown for exit but other evidence survives."""
        full = self._signed_link(exit_value=0)
        raw_stale = self._raw_link_without_byproducts()

        ledger = build_evidence_ledger(
            [("full.link", full), ("raw.link", raw_stale)],
            self.verifiers,
        )

        self.assertEqual(ledger.exit_declaration.state, CONFIRMED)
        self.assertEqual(
            ledger.exit_declaration.value["verified_values"], [0]
        )
        self.assertEqual(ledger.copies[1].signature_state, CONFIRMED)
        self.assertIn("signed.byproducts", ledger.gaps)
        self.assertEqual(
            ledger.exit_declaration.value["declarations"][1]["gap"],
            "signed.byproducts",
        )

    def test_unauthorized_key_is_refuted(self):
        """A valid signature from a non-authorized key is rejected evidence."""
        other_signer = CryptoSigner.generate_ed25519()
        link = Link(
            name="build",
            products={"out.txt": PRODUCT_HASH},
            byproducts={"return-value": 0},
        )
        metadata = Metablock(signed=link)
        metadata.create_signature(other_signer)
        other_public = other_signer.public_key.to_dict()
        other_public["keyid"] = other_signer.public_key.keyid

        ledger = build_evidence_ledger(
            [("other.link", metadata)],
            {other_public["keyid"]: other_public},
            authorized_keyids=[self.public_key["keyid"]],
        )

        self.assertEqual(ledger.copies[0].signature_state, REFUTED)
        self.assertEqual(ledger.exit_declaration.state, UNKNOWN)

    def test_ledger_from_files_uses_temporary_directory(self):
        """The file API works with locally generated signed fixtures."""
        first = self._signed_link(exit_value=0)
        stale = self._signed_link(include_byproducts=False)
        with tempfile.TemporaryDirectory() as root:
            first_path = os.path.join(root, "first.link")
            stale_path = os.path.join(root, "stale.link")
            key_path = os.path.join(root, "verifier.json")
            first.dump(first_path)
            stale.dump(stale_path)
            with open(key_path, "w", encoding="utf8") as file_object:
                json.dump(self.public_key, file_object)

            verifiers = load_verifiers([key_path])
            ledger = ledger_from_files(
                first_path, stale_path, verifiers
            )

        self.assertEqual(ledger.exit_declaration.state, CONFIRMED)
        self.assertEqual(ledger.copies[1].signature_state, CONFIRMED)
        self.assertIn("signed.byproducts.return-value", ledger.gaps)

    def test_cli_exports_review_fields_offline(self):
        """CLI writes only the requested review fields."""
        first = self._signed_link(exit_value=0)
        second = self._signed_link(exit_value=0)
        with tempfile.TemporaryDirectory() as root:
            first_path = os.path.join(root, "first.link")
            second_path = os.path.join(root, "second.link")
            key_path = os.path.join(root, "verifier.json")
            export_path = os.path.join(root, "review.json")
            first.dump(first_path)
            second.dump(second_path)
            with open(key_path, "w", encoding="utf8") as file_object:
                json.dump(self.public_key, file_object)

            argv = [
                "in-toto-evidence",
                "--link",
                first_path,
                second_path,
                "--verifiers",
                key_path,
                "--export",
                export_path,
                "--export-fields",
                "link_name",
                "exit_declaration.state",
                "gaps",
                "--quiet",
            ]
            with (
                patch.object(sys, "argv", argv),
                self.assertRaises(SystemExit) as exit_context,
            ):
                evidence_main()

            self.assertEqual(exit_context.exception.code, 0)
            with open(export_path, encoding="utf8") as file_object:
                exported = json.load(file_object)

        self.assertEqual(
            set(exported),
            {"link_name", "exit_declaration", "gaps"},
        )
        self.assertEqual(
            exported["exit_declaration"]["state"], CONFIRMED
        )


if __name__ == "__main__":
    unittest.main()
