import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from msoffcrypto.custody_audit import Receipt, audit_custody_chain, load_receipts


REPO_ROOT = Path(__file__).resolve().parents[1]
INPUT_DIR = REPO_ROOT / "tests" / "inputs"


def receipt(version, previous, next_version, document, action="authorized_reseal"):
    return {
        "version": version,
        "previous_version": previous,
        "next_version": next_version,
        "action": action,
        "authorization": "case-owner-authorized",
        "document_path": document,
        "review_scope": ["."],
        "digest": {"type": "synthetic", "value": "fictional-reference-digest-{}".format(version)},
        "password_reference": "Password1234_",
    }


class CustodyAuditTest(unittest.TestCase):
    def test_three_receipt_chain_connects_to_current_sample(self):
        receipts = [
            receipt("v1", None, "v2", "example_password.docx", "authorized_open"),
            receipt("v2", "v1", "v3", "example_password.xlsx"),
            receipt("v3", "v2", None, "ecma376standard_password.docx"),
        ]

        with tempfile.TemporaryDirectory() as temp_dir:
            receipt_path = Path(temp_dir) / "receipts.json"
            receipt_path.write_text(json.dumps({"receipts": receipts}), encoding="utf-8")

            result = audit_custody_chain(load_receipts(receipt_path), INPUT_DIR, "ecma376standard_password.docx")

        self.assertTrue(result.ok, result.as_text())
        self.assertEqual([item.version for item in result.chain], ["v1", "v2", "v3"])
        self.assertEqual(result.breaks, [])

    def test_real_sha256_digest_is_verified_without_decryption(self):
        document = INPUT_DIR / "example_password.docx"
        valid = receipt("v1", None, None, "example_password.docx", "authorized_open")
        valid["digest"] = {"type": "sha256", "value": hashlib.sha256(document.read_bytes()).hexdigest()}

        result = audit_custody_chain([valid], INPUT_DIR, "example_password.docx")

        self.assertTrue(result.ok, result.as_text())

    def test_invalid_sha256_digest_is_rejected(self):
        bad_receipt = receipt("v1", None, None, "example_password.docx", "authorized_open")
        bad_receipt["digest"] = {"type": "sha256", "value": "not-a-digest"}

        with self.assertRaisesRegex(ValueError, "64 hexadecimal"):
            audit_custody_chain([bad_receipt], INPUT_DIR, "example_password.docx")

    def test_current_sample_must_be_terminal_receipt(self):
        receipts = [
            receipt("v1", None, "v2", "example_password.docx", "authorized_open"),
            receipt("v2", "v1", None, "example_password.xlsx"),
        ]

        result = audit_custody_chain(receipts, INPUT_DIR, "example_password.docx")

        self.assertFalse(result.ok)
        self.assertIn("current sample does not match terminal receipt v2", result.errors)

    def test_first_break_and_two_candidate_successors_are_reported(self):
        receipts = [
            receipt("v1", None, "v2", "example_password.docx", "authorized_open"),
            receipt("v2", "v1", "v3", "example_password.xlsx"),
            receipt("v2-alt", "v1", None, "ecma376standard_password.docx"),
            receipt("v3", "v2", None, "rc4cryptoapi_password.doc"),
        ]

        result = audit_custody_chain(receipts, INPUT_DIR, "rc4cryptoapi_password.doc")

        self.assertFalse(result.ok)
        self.assertEqual(len(result.breaks), 1)
        self.assertEqual(result.breaks[0].previous_version, "v1")
        self.assertEqual(result.breaks[0].expected_next_version, "v2")
        self.assertEqual([item.version for item in result.breaks[0].candidates], ["v2", "v2-alt"])
        report = result.as_text()
        self.assertIn("First break: ambiguous successor after v1", report)
        self.assertIn("Candidate successor: v2", report)
        self.assertIn("Candidate successor: v2-alt", report)

    def test_missing_declared_successor_is_reported_as_first_break(self):
        receipts = [
            receipt("v1", None, "v2", "example_password.docx", "authorized_open"),
            receipt("v3", "v2", None, "rc4cryptoapi_password.doc"),
        ]

        result = audit_custody_chain(receipts, INPUT_DIR, "rc4cryptoapi_password.doc")

        self.assertFalse(result.ok)
        self.assertEqual(result.breaks[0].previous_version, "v1")
        self.assertEqual(result.breaks[0].expected_next_version, "v2")
        self.assertEqual(result.breaks[0].candidates, [])
        self.assertIn("missing successor v2", result.as_text())

    def test_cli_audit_is_offline_and_returns_break_status(self):
        receipts = [
            receipt("v1", None, "v2", "example_password.docx", "authorized_open"),
            receipt("v2", "v1", "v3", "example_password.xlsx"),
            receipt("v2-alt", "v1", None, "ecma376standard_password.docx"),
            receipt("v3", "v2", None, "rc4cryptoapi_password.doc"),
        ]

        with tempfile.TemporaryDirectory() as temp_dir:
            receipt_path = Path(temp_dir) / "receipts.json"
            receipt_path.write_text(json.dumps(receipts), encoding="utf-8")
            completed = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "msoffcrypto",
                    "--audit-chain",
                    str(receipt_path),
                    "--library",
                    str(INPUT_DIR),
                    "--current-sample",
                    "rc4cryptoapi_password.doc",
                ],
                cwd=REPO_ROOT,
                text=True,
                capture_output=True,
                check=False,
            )

        self.assertEqual(completed.returncode, 2)
        self.assertIn("First break: ambiguous successor after v1", completed.stdout)
        self.assertIn("Candidate successor: v2-alt", completed.stdout)
        self.assertNotIn("Password:", completed.stdout)

    def test_review_scope_cannot_escape_test_library(self):
        bad_receipt = receipt("v1", None, None, "example_password.docx", "authorized_open")
        bad_receipt["review_scope"] = ["../../outside"]

        result = audit_custody_chain([Receipt(**bad_receipt)], INPUT_DIR, "example_password.docx")

        self.assertFalse(result.ok)
        self.assertTrue(any("review scope is invalid" in error for error in result.errors))

    def test_only_authorized_open_and_reseal_actions_are_accepted(self):
        bad_receipt = receipt("v1", None, None, "example_password.docx", "unsealed_copy")

        result = audit_custody_chain([bad_receipt], INPUT_DIR, "example_password.docx")

        self.assertFalse(result.ok)
        self.assertIn("v1: unsupported action unsealed_copy", result.errors)


if __name__ == "__main__":
    unittest.main()
