"""Unit tests for offline signed-batch reconciliation."""

import json
import os
import tempfile
import unittest
from pathlib import Path

from securesystemslib.dsse import Envelope
from securesystemslib.exceptions import VerificationError
from securesystemslib.receipt import (
    ManifestEntry,
    Observation,
    ReceiptJournal,
    ReceiptManifest,
    digest_bytes,
    reconcile,
    scan_directory,
)
from securesystemslib.signer import CryptoSigner


class TestReceiptManifest(unittest.TestCase):
    def setUp(self):
        self.signer = CryptoSigner.generate_ed25519()
        self.entry = ManifestEntry("alpha.txt", digest_bytes(b"alpha"))
        self.manifest = ReceiptManifest([self.entry], batch_id="batch-1")
        self.manifest.sign(self.signer)

    def test_verify_and_tamper(self):
        accepted = self.manifest.verify(self.signer.public_key)
        self.assertEqual(
            accepted, {self.signer.public_key.keyid: self.signer.public_key}
        )

        self.manifest.entries["alpha.txt"] = ManifestEntry(
            "alpha.txt", digest_bytes(b"tampered")
        )
        with self.assertRaises(VerificationError):
            self.manifest.verify(self.signer.public_key)

    def test_wrong_key_fails(self):
        other = CryptoSigner.generate_ed25519()
        with self.assertRaises(VerificationError):
            self.manifest.verify(other.public_key)

    def test_mapping_and_roundtrip(self):
        serialized = self.manifest.to_dict()
        loaded = ReceiptManifest.from_dict(serialized)
        self.assertEqual(loaded, self.manifest)
        self.assertEqual(
            loaded.verify(self.signer.public_key),
            {self.signer.public_key.keyid: self.signer.public_key},
        )

        from_mapping = ReceiptManifest.from_dict(
            {
                "version": 1,
                "batch_id": "batch-1",
                "entries": {
                    "alpha.txt": {
                        "digest": digest_bytes(b"alpha"),
                    }
                },
                "signatures": serialized["signatures"],
            }
        )
        self.assertEqual(from_mapping, self.manifest)


class TestReconcile(unittest.TestCase):
    def setUp(self):
        self.signer = CryptoSigner.generate_ed25519()
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.data = {
            "alpha.txt": b"alpha\n",
            "beta.txt": b"beta\n",
            "gamma.txt": b"gamma\n",
        }
        entries = []
        for name, data in self.data.items():
            (self.root / name).write_bytes(data)
            entries.append(ManifestEntry(name, digest_bytes(data), len(data)))
        self.manifest = ReceiptManifest(entries, batch_id="batch-1")
        self.manifest.sign(self.signer)

    def tearDown(self):
        self.temp_dir.cleanup()

    def observe(self, name, data, path=None):
        return Observation(
            path or name,
            digest_bytes(data),
            os.path.basename(name),
            len(data),
        )

    def test_rename_duplicate_unknown_and_mismatch(self):
        observations = [
            self.observe("alpha.txt", self.data["alpha.txt"]),
            self.observe("renamed-beta.txt", self.data["beta.txt"]),
            self.observe("gamma.txt", self.data["gamma.txt"]),
            self.observe("gamma.txt", self.data["gamma.txt"], "nested/gamma.txt"),
            self.observe("gamma.txt", b"not gamma\n", "bad/gamma.txt"),
            self.observe("stray.txt", b"stray\n"),
        ]

        report = reconcile(
            self.manifest,
            self.signer.public_key,
            observations,
            root=self.root,
        )

        self.assertEqual(set(report.accepted), set(self.data))
        self.assertEqual(set(report.renamed), {"beta.txt"})
        self.assertEqual(report.renamed["beta.txt"].path, "renamed-beta.txt")
        self.assertEqual([item.name for item in report.unknown], ["stray.txt"])
        self.assertEqual(report.unknown[0].reason, "not_in_manifest")
        self.assertEqual(len(report.mismatches), 1)
        self.assertEqual(report.mismatches[0].name, "gamma.txt")
        self.assertEqual(report.missing, [])
        self.assertTrue(any(item.equivalent for item in report.duplicates))
        self.assertTrue(
            any(item.kind == "equivalent_name" for item in report.duplicates)
        )
        self.assertFalse(report.ok)

    def test_scope_excludes_signed_entry(self):
        report = reconcile(
            self.manifest,
            self.signer.public_key,
            [
                self.observe("alpha.txt", self.data["alpha.txt"]),
                self.observe("gamma.txt", self.data["gamma.txt"]),
            ],
            approved_scope={"alpha.txt"},
            root=self.root,
        )

        self.assertEqual(set(report.accepted), {"alpha.txt"})
        self.assertEqual([item.name for item in report.unknown], ["gamma.txt"])
        self.assertEqual(report.unknown[0].reason, "outside_approved_scope")
        self.assertEqual(report.missing, [])

    def test_scope_pinned_digest_conflict(self):
        report = reconcile(
            self.manifest,
            self.signer.public_key,
            [self.observe("alpha.txt", self.data["alpha.txt"])],
            approved_scope={"alpha.txt": digest_bytes(b"other")},
            root=self.root,
        )
        self.assertEqual(report.accepted, {})
        self.assertEqual(len(report.scope_conflicts), 1)
        self.assertEqual([item.name for item in report.unknown], ["alpha.txt"])
        self.assertEqual(report.unknown[0].reason, "approval_digest_mismatch")

    def test_renames_can_be_disabled(self):
        report = reconcile(
            self.manifest,
            self.signer.public_key,
            [self.observe("renamed-beta.txt", self.data["beta.txt"])],
            approved_scope={"beta.txt"},
            allow_renames=False,
            root=self.root,
        )
        self.assertEqual(report.accepted, {})
        self.assertEqual(report.unknown[0].reason, "renamed_not_allowed")
        self.assertEqual(report.missing, ["beta.txt"])

    def test_dsse_envelope_carries_signed_manifest(self):
        payload = json.dumps(self.manifest.payload_dict()).encode("utf-8")
        envelope = Envelope(payload, "application/vnd.test+json", {})
        envelope.sign(self.signer)

        report = reconcile(
            envelope,
            self.signer.public_key,
            [self.observe("alpha.txt", self.data["alpha.txt"])],
            root=self.root,
        )
        self.assertEqual(set(report.accepted), {"alpha.txt"})

        serialized = envelope.to_dict()
        report = reconcile(
            serialized,
            self.signer.public_key,
            [self.observe("alpha.txt", self.data["alpha.txt"])],
            root=self.root,
        )
        self.assertEqual(set(report.accepted), {"alpha.txt"})

    def test_content_binds_even_under_another_approved_name(self):
        report = reconcile(
            self.manifest,
            self.signer.public_key,
            [
                self.observe("alpha.txt", self.data["beta.txt"]),
                self.observe("gamma.txt", self.data["gamma.txt"]),
            ],
            root=self.root,
        )

        self.assertEqual(set(report.accepted), {"beta.txt", "gamma.txt"})
        self.assertEqual(report.accepted["beta.txt"].path, "alpha.txt")
        self.assertIn("beta.txt", report.renamed)
        self.assertEqual([item.name for item in report.mismatches], ["alpha.txt"])
        self.assertEqual(report.missing, ["alpha.txt"])


class TestReceiptJournal(unittest.TestCase):
    def setUp(self):
        self.signer = CryptoSigner.generate_ed25519()
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.data = {
            "alpha.txt": b"alpha\n",
            "beta.txt": b"beta\n",
            "gamma.txt": b"gamma\n",
        }
        entries = []
        for name, data in self.data.items():
            (self.root / name).write_bytes(data)
            entries.append(ManifestEntry(name, digest_bytes(data), len(data)))
        self.manifest = ReceiptManifest(entries, batch_id="batch-1")
        self.manifest.sign(self.signer)
        self.journal_path = self.root / "receipts.json"

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_resume_keeps_confirmed_receipts_and_rechecks_bytes(self):
        journal = ReceiptJournal(self.journal_path, batch_id="batch-1")

        first = reconcile(
            self.manifest,
            self.signer.public_key,
            [self.root / "alpha.txt"],
            root=self.root,
            journal=journal,
        )
        self.assertEqual(set(first.accepted), {"alpha.txt"})
        self.assertEqual(len(journal.receipts), 1)

        # Simulate a new process after the first confirmation.
        resumed = ReceiptJournal(self.journal_path, batch_id="batch-1")
        second = reconcile(
            self.manifest,
            self.signer.public_key,
            [self.root / "beta.txt", self.root / "gamma.txt"],
            root=self.root,
            journal=resumed,
        )
        self.assertEqual(set(second.accepted), set(self.data))
        self.assertEqual(len(resumed.receipts), 3)

        # A confirmed receipt is retained even when the file disappears, but
        # it is no longer accepted.
        (self.root / "alpha.txt").unlink()
        gone = reconcile(
            self.manifest,
            self.signer.public_key,
            [],
            root=self.root,
            journal=resumed,
        )
        self.assertNotIn("alpha.txt", gone.accepted)
        self.assertEqual([item.name for item in gone.stale], ["alpha.txt"])
        self.assertEqual(gone.stale[0].stale_reason, "missing")
        self.assertIn("alpha.txt", resumed)
        self.assertEqual(len(resumed.receipts), 3)

        # Same name, different bytes: stale as well, still retained.
        (self.root / "alpha.txt").write_bytes(b"replaced\n")
        changed = reconcile(
            self.manifest,
            self.signer.public_key,
            [],
            root=self.root,
            journal=resumed,
        )
        self.assertEqual(changed.stale[0].stale_reason, "bytes_changed")

        # Restoring the original bytes makes the retained receipt valid again.
        (self.root / "alpha.txt").write_bytes(self.data["alpha.txt"])
        restored = reconcile(
            self.manifest,
            self.signer.public_key,
            [],
            root=self.root,
            journal=resumed,
        )
        self.assertIn("alpha.txt", restored.accepted)
        self.assertEqual(restored.stale, [])

    def test_journal_is_atomic_json(self):
        journal = ReceiptJournal(self.journal_path, root=self.root)
        reconcile(
            self.manifest,
            self.signer.public_key,
            [self.root / "alpha.txt"],
            root=self.root,
            journal=journal,
        )
        with open(self.journal_path, encoding="utf-8") as fileobj:
            data = json.load(fileobj)
        self.assertEqual(data["version"], 1)
        self.assertEqual(data["batch_id"], "batch-1")
        self.assertEqual(len(data["receipts"]), 1)
        leftovers = list(self.root.glob(".receipts.json.*.tmp"))
        self.assertEqual(leftovers, [])


class TestScanDirectory(unittest.TestCase):
    def test_scan_skips_symlinks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "regular.txt").write_bytes(b"regular")
            (root / "link.txt").symlink_to(root / "regular.txt")

            observations = scan_directory(root)

            self.assertEqual([item.name for item in observations], ["regular.txt"])


if __name__ == "__main__":
    unittest.main(verbosity=2, buffer=True)
