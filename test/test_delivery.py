#!/usr/bin/env python

import os
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timezone

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from signxml import DeliveryPlan, SignatureConfiguration, review_delivery

EXAMPLE_CERT_CONFIG = SignatureConfiguration(verification_time=datetime(2015, 1, 1, tzinfo=timezone.utc))


class TestDeliveryPlan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(os.path.dirname(__file__), "example.pem"), "rb") as fh:
            cls.cert = fh.read()
        with open(os.path.join(os.path.dirname(__file__), "example.key"), "rb") as fh:
            cls.key = fh.read()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = os.path.join(self.tmp.name, "delivery")
        os.makedirs(os.path.join(self.root, "sample-a"))
        os.makedirs(os.path.join(self.root, "sample-b"))
        self._write("manifest.xml", "delivery manifest v1\n")
        self._write("sample-a/notes.txt", "alpha notes\n")
        self._write("sample-b/notes.txt", "bravo notes\n")
        self._write("sample-b/summary.txt", "bravo summary\n")
        self.attachments = ["sample-a/notes.txt", "sample-b/notes.txt", "sample-b/summary.txt"]

    def _write(self, relpath, content):
        with open(os.path.join(self.root, relpath), "w") as fh:
            fh.write(content)

    def _build_and_sign(self):
        plan = DeliveryPlan.build(self.root, "manifest.xml", self.attachments, approval_id="AP-001", plan_id="plan-1")
        return plan, plan.sign(key=self.key, cert=self.cert)

    def _review(self, signed, root=None):
        return review_delivery(signed, root or self.root, x509_cert=self.cert, expect_config=EXAMPLE_CERT_CONFIG)

    def test_roundtrip_confirms_all_items(self):
        plan, signed = self._build_and_sign()
        review = self._review(signed)
        self.assertTrue(review.signature_ok)
        self.assertTrue(review.ok)
        self.assertEqual((), review.affected)
        self.assertEqual(4, len(review.confirmations))
        self.assertEqual("plan-1", review.plan.plan_id)
        self.assertEqual("AP-001", review.plan.approval_id)
        by_path = {confirmation.item.path: confirmation for confirmation in review.confirmations}
        self.assertEqual({"manifest.xml", "sample-a/notes.txt", "sample-b/notes.txt", "sample-b/summary.txt"}, set(by_path))
        self.assertEqual("sample-a", by_path["sample-a/notes.txt"].item.owner)
        self.assertEqual("sample-b", by_path["sample-b/notes.txt"].item.owner)
        self.assertEqual("notes.txt", by_path["sample-a/notes.txt"].item.name)
        self.assertEqual("notes.txt", by_path["sample-b/notes.txt"].item.name)
        self.assertEqual("", by_path["manifest.xml"].item.owner)
        for confirmation in review.confirmations:
            self.assertEqual("confirmed", confirmation.status)
            self.assertEqual("AP-001", confirmation.item.approval_id)
            self.assertEqual(confirmation.actual_digest, confirmation.item.digest)

    def test_same_named_attachments_are_tracked_independently(self):
        plan, _ = self._build_and_sign()
        notes = [item for item in plan.items if item.name == "notes.txt"]
        self.assertEqual(2, len(notes))
        self.assertNotEqual(notes[0].item_id, notes[1].item_id)
        self.assertNotEqual(notes[0].digest, notes[1].digest)
        self.assertEqual({"sample-a", "sample-b"}, {item.owner for item in notes})

    def test_review_after_packaging_dir_relocated(self):
        _, signed = self._build_and_sign()
        new_root = os.path.join(self.tmp.name, "relocated-package")
        shutil.copytree(self.root, new_root)
        review = self._review(signed, root=new_root)
        self.assertTrue(review.signature_ok)
        self.assertTrue(review.ok)

    def test_single_attachment_change_affects_only_its_confirmation(self):
        _, signed = self._build_and_sign()
        self._write("sample-b/notes.txt", "bravo notes EDITED\n")
        review = self._review(signed)
        self.assertTrue(review.signature_ok)
        self.assertFalse(review.ok)
        self.assertEqual(1, len(review.affected))
        affected = review.affected[0]
        self.assertEqual("digest_mismatch", affected.status)
        self.assertEqual("sample-b/notes.txt", affected.item.path)
        self.assertEqual("sample-b", affected.item.owner)
        self.assertEqual("notes.txt", affected.item.name)
        self.assertEqual("AP-001", affected.item.approval_id)
        self.assertNotEqual(affected.actual_digest, affected.item.digest)
        confirmed = {c.item.path for c in review.confirmations if c.status == "confirmed"}
        self.assertEqual({"manifest.xml", "sample-a/notes.txt", "sample-b/summary.txt"}, confirmed)

    def test_missing_attachment_is_reported(self):
        _, signed = self._build_and_sign()
        os.remove(os.path.join(self.root, "sample-b", "summary.txt"))
        review = self._review(signed)
        self.assertTrue(review.signature_ok)
        self.assertFalse(review.ok)
        self.assertEqual(1, len(review.affected))
        affected = review.affected[0]
        self.assertEqual("missing", affected.status)
        self.assertIsNone(affected.actual_digest)
        self.assertEqual("sample-b/summary.txt", affected.item.path)

    def test_tampered_plan_fails_signature_verification(self):
        _, signed = self._build_and_sign()
        tampered = signed.replace(b"AP-001", b"AP-002")
        self.assertNotEqual(signed, tampered)
        review = self._review(tampered)
        self.assertFalse(review.signature_ok)
        self.assertIsNotNone(review.signature_error)
        self.assertFalse(review.ok)

    def test_duplicate_paths_are_rejected(self):
        with self.assertRaises(Exception):
            DeliveryPlan.build(
                self.root, "manifest.xml", ["sample-a/notes.txt", "sample-a/notes.txt"], approval_id="AP-001"
            )


if __name__ == "__main__":
    unittest.main()
