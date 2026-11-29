"""Tests for the forensic receipt layer (msoffcrypto.forensics).

Two container kinds are compared: a normal on-disk test document (no real
secrets) and an in-memory stand-in.  The receipt must never let a single
"success" line hide a missing output.
"""

import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from os.path import dirname, join

from msoffcrypto.forensics import (
    ForensicError,
    decrypt_with_receipt,
    parse_ranges,
)

DATA_DIR = join(dirname(__file__), "inputs")
OUTPUT_DIR = join(dirname(__file__), "outputs")

PASSWORD = "Password1234_"
INPUT_NAME = "example_password.docx"
EXPECTED_OUTPUT_NAME = "example.docx"

INPUT_PATH = join(DATA_DIR, INPUT_NAME)


def _input_bytes():
    with open(INPUT_PATH, "rb") as f:
        return f.read()


def _expected_plaintext():
    with open(join(OUTPUT_DIR, EXPECTED_OUTPUT_NAME), "rb") as f:
        return f.read()


class ForensicReceiptTest(unittest.TestCase):
    def test_file_container_full_handover(self):
        plaintext, receipt = decrypt_with_receipt(INPUT_PATH, password=PASSWORD, authorized=True)

        self.assertEqual(plaintext, _expected_plaintext())

        d = receipt.to_dict()
        # three-party provenance is preserved
        self.assertEqual(d["container_observation"]["provenance"], "container_observation")
        self.assertEqual(d["authorized_verification"]["provenance"], "authorized_verification")
        self.assertEqual(d["output_delivery"]["provenance"], "output_delivery")

        container = d["container_observation"]
        self.assertEqual(container["kind"], "file")
        self.assertEqual(container["access"], "read-only")
        self.assertEqual(container["sha256"], hashlib.sha256(_input_bytes()).hexdigest())
        self.assertTrue(container["is_encrypted"])

        verification = d["authorized_verification"]
        self.assertTrue(verification["authorized"])
        self.assertTrue(verification["verified"])

        output = d["output_delivery"]
        self.assertTrue(output["complete_copy_delivered"])
        self.assertEqual(output["delivered_ranges"], [[0, len(plaintext)]])
        self.assertEqual(output["missing_ranges"], [])
        self.assertEqual(output["plaintext_sha256"], hashlib.sha256(plaintext).hexdigest())

    def test_memory_container_standin(self):
        standin = io.BytesIO(_input_bytes())
        standin.seek(17)  # prove the observation restores nothing because it never moves
        plaintext, receipt = decrypt_with_receipt(standin, password=PASSWORD, authorized=True)

        self.assertEqual(standin.tell(), 17)  # read-only: position untouched
        self.assertEqual(plaintext, _expected_plaintext())
        self.assertEqual(receipt.container.kind, "memory")
        self.assertTrue(receipt.output.complete_copy_delivered)

    def test_file_and_memory_receipts_agree(self):
        plaintext_file, receipt_file = decrypt_with_receipt(INPUT_PATH, password=PASSWORD, authorized=True)
        plaintext_mem, receipt_mem = decrypt_with_receipt(io.BytesIO(_input_bytes()), password=PASSWORD, authorized=True)

        # the two container kinds differ only in provenance, not in evidence
        self.assertEqual(receipt_file.container.kind, "file")
        self.assertEqual(receipt_mem.container.kind, "memory")
        self.assertEqual(receipt_file.container.sha256, receipt_mem.container.sha256)
        self.assertEqual(plaintext_file, plaintext_mem)
        self.assertEqual(receipt_file.output.plaintext_sha256, receipt_mem.output.plaintext_sha256)
        self.assertEqual(receipt_file.output.total_size, receipt_mem.output.total_size)

    def test_partial_handover_lists_re_examinable_ranges(self):
        total = len(_expected_plaintext())
        _, receipt = decrypt_with_receipt(INPUT_PATH, password=PASSWORD, authorized=True, handover_ranges=[(0, 100)])

        output = receipt.to_dict()["output_delivery"]
        self.assertFalse(output["complete_copy_delivered"])
        self.assertEqual(output["delivered_ranges"], [[0, 100]])
        self.assertEqual(output["missing_ranges"], [[100, total]])
        # the receipt must state what can still be re-examined
        self.assertEqual(output["re_examinable_ranges"], [[100, total]])
        self.assertIn("re-run msoffcrypto-tool decryption", output["re_examination_method"])
        # per-range digests allow re-checking the delivered prefix
        self.assertEqual(
            output["range_hashes"][0]["sha256"],
            hashlib.sha256(_expected_plaintext()[:100]).hexdigest(),
        )

    def test_partial_handover_multiple_ranges(self):
        total = len(_expected_plaintext())
        _, receipt = decrypt_with_receipt(
            INPUT_PATH,
            password=PASSWORD,
            authorized=True,
            handover_ranges=[(20, 30), (0, 10)],
        )

        output = receipt.to_dict()["output_delivery"]
        self.assertEqual(output["delivered_ranges"], [[0, 10], [20, 30]])
        self.assertEqual(output["missing_ranges"], [[10, 20], [30, total]])
        self.assertEqual(output["re_examinable_ranges"], [[10, 20], [30, total]])
        self.assertFalse(output["complete_copy_delivered"])

    def test_no_single_success_line_masks_missing_output(self):
        _, receipt = decrypt_with_receipt(INPUT_PATH, password=PASSWORD, authorized=True, handover_ranges=[(0, 64)])

        d = json.loads(receipt.to_json())  # must survive JSON round-trip
        # there is no top-level status flag at all, let alone "success"
        self.assertNotIn("status", d)
        self.assertNotEqual(d.get("result"), "success")
        # and no findings entry collapses the run into a bare success line
        self.assertFalse(any(note.strip().lower() == "success" for note in d["findings"]))
        self.assertTrue(any("INCOMPLETE HANDOVER" in note for note in d["findings"]))
        self.assertFalse(d["output_delivery"]["complete_copy_delivered"])

    def test_unauthorized_decryption_rejected(self):
        with self.assertRaises(ForensicError):
            decrypt_with_receipt(INPUT_PATH, password=PASSWORD, authorized=False)

    def test_wrong_password_is_recorded_not_hidden(self):
        plaintext, receipt = decrypt_with_receipt(INPUT_PATH, password="wrong-password", authorized=True)

        self.assertIsNone(plaintext)
        d = receipt.to_dict()
        self.assertFalse(d["authorized_verification"]["verified"])
        self.assertIsNone(d["output_delivery"])
        self.assertTrue(any("VERIFICATION FAILED" in note for note in d["findings"]))

    def test_invalid_handover_range_rejected(self):
        total = len(_expected_plaintext())
        for bad in [[(0, total + 1)], [(-1, 10)], [(50, 50)], [(60, 50)]]:
            with self.subTest(bad=bad), self.assertRaises(ForensicError):
                decrypt_with_receipt(INPUT_PATH, password=PASSWORD, authorized=True, handover_ranges=bad)

    def test_parse_ranges(self):
        self.assertEqual(parse_ranges("0:1024, 4096:8192"), [(0, 1024), (4096, 8192)])
        with self.assertRaises(ForensicError):
            parse_ranges("not-a-range")
        with self.assertRaises(ForensicError):
            parse_ranges("")


class ForensicReceiptCLITest(unittest.TestCase):
    def test_cli_receipt_full_and_partial(self):
        repo_root = dirname(dirname(__file__))
        tmpdir = tempfile.mkdtemp()

        # full handover: receipt agrees with the known plaintext
        receipt_path = join(tmpdir, "receipt_full.json")
        out_path = join(tmpdir, "out_full.docx")
        rc = subprocess.call(
            [sys.executable, "-m", "msoffcrypto", "-p", PASSWORD, "--receipt", receipt_path, INPUT_PATH, out_path],
            cwd=repo_root,
        )
        self.assertEqual(rc, 0)
        with open(receipt_path) as f:
            receipt = json.load(f)
        self.assertTrue(receipt["output_delivery"]["complete_copy_delivered"])
        with open(out_path, "rb") as f:
            self.assertEqual(f.read(), _expected_plaintext())

        # partial handover: only the handed-over range is written and the
        # receipt records the missing remainder as re-examinable
        receipt_path = join(tmpdir, "receipt_partial.json")
        out_path = join(tmpdir, "out_partial.docx")
        rc = subprocess.call(
            [
                sys.executable,
                "-m",
                "msoffcrypto",
                "-p",
                PASSWORD,
                "--receipt",
                receipt_path,
                "--handover",
                "0:64",
                INPUT_PATH,
                out_path,
            ],
            cwd=repo_root,
        )
        self.assertEqual(rc, 0)
        with open(receipt_path) as f:
            receipt = json.load(f)
        output = receipt["output_delivery"]
        self.assertFalse(output["complete_copy_delivered"])
        self.assertEqual(output["delivered_ranges"], [[0, 64]])
        self.assertEqual(output["missing_ranges"], [[64, len(_expected_plaintext())]])
        self.assertEqual(output["re_examinable_ranges"], output["missing_ranges"])
        with open(out_path, "rb") as f:
            self.assertEqual(f.read(), _expected_plaintext()[:64])


if __name__ == "__main__":
    unittest.main()
