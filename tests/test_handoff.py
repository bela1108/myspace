"""Test cases for handoff analysis."""

import hashlib
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.serialization import load_pem_private_key

from securesystemslib import exceptions
from securesystemslib.dsse import Envelope
from securesystemslib.handoff import (
    HANDOFF_PAYLOAD_TYPE,
    HandoffStatus,
    analyze_handoff,
    manifest_payload,
    reconcile_reports,
)
from securesystemslib.signer import CryptoSigner

PEMS_DIR = Path(__file__).parent / "data" / "pems"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class TestHandoffAnalysis(unittest.TestCase):
    """Test correlating envelope references with backup copies."""

    @classmethod
    def setUpClass(cls):
        with open(PEMS_DIR / "ed25519_private.pem", "rb") as f:
            private_key = load_pem_private_key(f.read(), None)
        cls.signer = CryptoSigner(private_key)
        cls.key = cls.signer.public_key

        with open(PEMS_DIR / "rsa_private.pem", "rb") as f:
            other_key = load_pem_private_key(f.read(), None)
        cls.other_key = CryptoSigner(other_key).public_key

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmpdir, True)
        self.dir_a = os.path.join(self.tmpdir, "backup_a")
        self.dir_b = os.path.join(self.tmpdir, "backup_b")
        os.makedirs(self.dir_a)
        os.makedirs(self.dir_b)

        # Physical copies: "alpha" exists in both directories, "beta" only
        # in dir_b, "gamma" has diverged between the two directories.
        self.content = {
            "alpha": b"alpha payload",
            "beta": b"beta payload",
            "gamma": b"gamma payload",
            "delta": b"delta payload",  # never copied to any directory
        }
        self._write(self.dir_a, "alpha", self.content["alpha"])
        self._write(self.dir_b, "alpha", self.content["alpha"])
        self._write(self.dir_b, "beta", self.content["beta"])
        self._write(self.dir_a, "gamma", self.content["gamma"])
        self._write(self.dir_b, "gamma", b"gamma rewritten payload")

    def _write(self, directory, name, data):
        with open(os.path.join(directory, name), "wb") as f:
            f.write(data)

    def _entry(self, name, digest=None):
        if digest is None:
            digest = _sha256(self.content[name])
        return {"name": name, "digests": {"sha256": digest}}

    def _envelope(self, entries):
        envelope = Envelope(
            payload=manifest_payload(entries),
            payload_type=HANDOFF_PAYLOAD_TYPE,
            signatures={},
        )
        envelope.sign(self.signer)
        return envelope

    def _analyze(self, entries, dirs=None, keys=None):
        if dirs is None:
            dirs = {"dir_a": self.dir_a, "dir_b": self.dir_b}
        if keys is None:
            keys = [self.key]
        return analyze_handoff(self._envelope(entries), dirs, keys)

    def test_complete_handoff(self):
        """All references verified and authenticated: handoff complete."""
        report = self._analyze([self._entry("alpha"), self._entry("beta")])

        self.assertTrue(report.authenticated)
        self.assertEqual(report.accepted_keyids, [self.key.keyid])
        self.assertEqual(report.unreadable_directories, [])
        self.assertTrue(report.is_complete)
        for conclusion in report.conclusions:
            self.assertIs(conclusion.status, HandoffStatus.VERIFIED)
            self.assertTrue(any(c.matches_nominal for c in conclusion.copies))

        # Provenance records both physical copies of "alpha".
        alpha = report.conclusion_for("alpha")
        self.assertEqual(sorted(c.directory for c in alpha.copies), ["dir_a", "dir_b"])

    def test_rewritten_reference_is_not_complete(self):
        """Signature-valid but unattributed claims do not complete a handoff."""
        # "gamma" matches dir_a but not the rewritten copy in dir_b.
        entries = [self._entry("gamma")]
        report = self._analyze(entries)
        self.assertTrue(report.authenticated)
        self.assertTrue(report.is_complete)
        gamma = report.conclusion_for("gamma")
        matches = {c.directory: c.matches_nominal for c in gamma.copies}
        self.assertEqual(matches, {"dir_a": True, "dir_b": False})

        # The nominal reference itself was rewritten during migration: no
        # physical copy backs it, so attribution stays unresolved and the
        # handoff is not complete, even though the envelope verifies.
        rewritten = self._entry("gamma", digest=_sha256(b"not the content"))
        report = self._analyze([rewritten])
        self.assertTrue(report.authenticated)
        self.assertFalse(report.is_complete)
        gamma = report.conclusion_for("gamma")
        self.assertIs(gamma.status, HandoffStatus.REWRITTEN)
        self.assertFalse(any(c.matches_nominal for c in gamma.copies))

    def test_unreadable_directory(self):
        """Unreadable directories are recorded, not fatal."""
        missing = os.path.join(self.tmpdir, "does-not-exist")
        report = self._analyze(
            [self._entry("alpha"), self._entry("beta")],
            dirs={"dir_a": self.dir_a, "gone": missing},
        )

        self.assertEqual(report.unreadable_directories, ["gone"])
        # "alpha" is still verified from dir_a; "beta" only existed in the
        # unreadable directory, so its attribution stays pending.
        self.assertIs(report.conclusion_for("alpha").status, HandoffStatus.VERIFIED)
        beta = report.conclusion_for("beta")
        self.assertIs(beta.status, HandoffStatus.PENDING)
        self.assertEqual(beta.copies, [])
        self.assertFalse(report.is_complete)

    def test_unreadable_directory_permissions(self):
        """A directory without read permission is treated as unreadable."""
        os.chmod(self.dir_b, 0o000)
        self.addCleanup(os.chmod, self.dir_b, 0o755)
        if os.access(self.dir_b, os.R_OK | os.X_OK):
            self.skipTest("running as a user that ignores permission bits")

        report = self._analyze([self._entry("beta")])
        self.assertEqual(report.unreadable_directories, ["dir_b"])
        self.assertIs(report.conclusion_for("beta").status, HandoffStatus.PENDING)

    def test_overlapping_references(self):
        """Overlapping references are each attributed independently."""
        entries = [
            self._entry("alpha"),
            self._entry("alpha"),  # duplicate reference to the same object
            self._entry("gamma"),  # overlaps with the copy in dir_a only
        ]
        report = self._analyze(entries)

        self.assertTrue(report.is_complete)
        first, second, _ = report.conclusions
        self.assertEqual(first, second)
        self.assertIs(first.status, HandoffStatus.VERIFIED)

    def test_late_arriving_copy_promotes_only_verified(self):
        """A re-uploaded copy promotes only the entries actually verified."""
        entries = [self._entry("beta"), self._entry("delta")]
        first = self._analyze(entries, dirs={"dir_a": self.dir_a})
        self.assertIs(first.conclusion_for("beta").status, HandoffStatus.PENDING)
        self.assertIs(first.conclusion_for("delta").status, HandoffStatus.PENDING)

        # "beta" arrives late via a re-uploaded directory copy.
        second = self._analyze(entries)
        self.assertIs(second.conclusion_for("beta").status, HandoffStatus.VERIFIED)

        merged = reconcile_reports(first, second)
        self.assertIs(merged.conclusion_for("beta").status, HandoffStatus.VERIFIED)
        # "delta" was never verified: its attribution stays pending.
        self.assertIs(merged.conclusion_for("delta").status, HandoffStatus.PENDING)
        self.assertFalse(merged.is_complete)

    def test_report_regeneration_is_deterministic(self):
        """The same directory copy regenerates an equal report."""
        entries = [self._entry("alpha"), self._entry("gamma")]
        first = self._analyze(entries)
        second = self._analyze(entries)
        self.assertEqual(first, second)
        # Reconciling a report with itself is a no-op.
        self.assertEqual(reconcile_reports(first, first), first)

    def test_unauthenticated_envelope_is_not_complete(self):
        """Copies alone do not complete a handoff without authentication."""
        report = self._analyze([self._entry("alpha")], keys=[self.other_key])
        self.assertFalse(report.authenticated)
        self.assertEqual(report.accepted_keyids, [])
        self.assertFalse(report.is_complete)
        # The physical copy is still correlated with provenance.
        self.assertIs(report.conclusion_for("alpha").status, HandoffStatus.VERIFIED)

    def test_invalid_manifest_payload(self):
        envelope = Envelope(
            payload=b"not json",
            payload_type=HANDOFF_PAYLOAD_TYPE,
            signatures={},
        )
        with self.assertRaises(exceptions.FormatError):
            analyze_handoff(envelope, {}, [self.key])

        envelope = Envelope(
            payload=json.dumps({"entries": [{"name": "x"}]}).encode(),
            payload_type=HANDOFF_PAYLOAD_TYPE,
            signatures={},
        )
        with self.assertRaises(exceptions.FormatError):
            analyze_handoff(envelope, {}, [self.key])


if __name__ == "__main__":
    unittest.main()
