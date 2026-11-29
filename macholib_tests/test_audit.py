import contextlib
import os
import struct
import tempfile
import unittest

from macholib import MachO, audit

ARTIFACT_ID = "signed-artifact"
ARM64 = audit.Architecture(0x0100000C, 0)
X86_64 = audit.Architecture(0x01000007, 3)
ARM_RECIPIENT = "arm64-signoff"
X86_RECIPIENT = "x86_64-signoff"
SLICE_OFFSET = 4096
SLICE_STRIDE = 4096
MACH_HEADER_SIZE = 32


def mach_header(arch):
    return struct.pack(
        ">IIIIIIII",
        0xFEEDFACF,
        arch.cpu_type,
        arch.cpu_subtype,
        0x2,
        0,
        0,
        0,
        0,
    )


def fat_arch(arch, index):
    return struct.pack(
        ">IIIII",
        arch.cpu_type,
        arch.cpu_subtype,
        SLICE_OFFSET + index * SLICE_STRIDE,
        MACH_HEADER_SIZE,
        12,
    )


@contextlib.contextmanager
def temporary_fat_file(archs):
    data = struct.pack(">II", 0xCAFEBABE, len(archs))
    for index, arch in enumerate(archs):
        data += fat_arch(arch, index)

    for index, arch in enumerate(archs):
        data += b"\x00" * (
            SLICE_OFFSET + index * SLICE_STRIDE - len(data)
        )
        data += mach_header(arch)

    temporary = tempfile.NamedTemporaryFile(delete=False)
    try:
        temporary.write(data)
        temporary.close()
        yield temporary.name
    finally:
        os.unlink(temporary.name)


def receipt(arch, recipient, reviewed=True):
    return {
        "artifact_id": ARTIFACT_ID,
        "architecture": arch,
        "recipient": recipient,
        "reviewed": reviewed,
    }


def expected_slices():
    return [
        (ARM64, ARM_RECIPIENT),
        (X86_64, X86_RECIPIENT),
    ]


def issue(result, status, architecture):
    matches = [
        item
        for item in result.issues
        if item.status == status and item.architecture == architecture
    ]
    assert len(matches) == 1
    return matches[0]


class TestAuditArtifact(unittest.TestCase):
    def test_complete_reviewed_artifact_has_no_issues(self):
        with temporary_fat_file([ARM64, X86_64]) as filename:
            result = audit.audit_artifact(
                MachO.MachO(filename),
                ARTIFACT_ID,
                expected_slices(),
                [
                    receipt(ARM64, ARM_RECIPIENT),
                    receipt(X86_64, X86_RECIPIENT),
                ],
            )

        self.assertTrue(result.ok)
        self.assertEqual(result.issues, [])

    def test_delivered_not_reviewed_keeps_receipt_and_points_to_recipient(self):
        with temporary_fat_file([ARM64, X86_64]) as filename:
            result = audit.audit_artifact(
                MachO.MachO(filename),
                ARTIFACT_ID,
                expected_slices(),
                [
                    receipt(ARM64, ARM_RECIPIENT),
                    receipt(X86_64, X86_RECIPIENT, reviewed=False),
                ],
            )

        self.assertFalse(result.ok)
        self.assertEqual(len(result.issues), 1)
        self.assertEqual(
            result.issues[0].status, audit.DELIVERED_NOT_REVIEWED
        )
        self.assertEqual(result.issues[0].architecture, X86_64)
        self.assertEqual(result.issues[0].recipient, X86_RECIPIENT)
        self.assertEqual(len(result.receipts), 2)

    def test_missing_actual_slice_points_to_expected_signoff_party(self):
        with temporary_fat_file([ARM64]) as filename:
            result = audit.audit_artifact(
                MachO.MachO(filename),
                ARTIFACT_ID,
                expected_slices(),
                [receipt(ARM64, ARM_RECIPIENT)],
            )

        missing = issue(result, audit.MISSING_SLICE, X86_64)
        self.assertEqual(missing.recipient, X86_RECIPIENT)
        self.assertEqual(
            [item.architecture for item in result.actual_slices], [ARM64]
        )
        self.assertEqual(
            [item.architecture for item in result.declared_slices], [ARM64]
        )

    def test_duplicate_receipts_do_not_satisfy_other_architecture(self):
        with temporary_fat_file([ARM64]) as filename:
            result = audit.audit_artifact(
                MachO.MachO(filename),
                ARTIFACT_ID,
                expected_slices(),
                [
                    receipt(ARM64, ARM_RECIPIENT),
                    receipt(ARM64, "arm64-duplicate-recipient"),
                ],
            )

        duplicate = issue(result, audit.DUPLICATE_RECEIPT, ARM64)
        missing = issue(result, audit.MISSING_SLICE, X86_64)
        self.assertEqual(duplicate.recipient, "arm64-duplicate-recipient")
        self.assertEqual(len(duplicate.receipts), 2)
        self.assertEqual(missing.recipient, X86_RECIPIENT)
        self.assertEqual(len(result.receipts), 2)

    def test_receipt_for_another_artifact_reports_identity_mismatch(self):
        with temporary_fat_file([ARM64, X86_64]) as filename:
            result = audit.audit_artifact(
                MachO.MachO(filename),
                ARTIFACT_ID,
                expected_slices(),
                [
                    receipt(ARM64, ARM_RECIPIENT),
                    {
                        "artifact_id": "other-artifact",
                        "architecture": X86_64,
                        "recipient": X86_RECIPIENT,
                        "reviewed": True,
                    },
                ],
            )

        mismatch = issue(result, audit.ARTIFACT_MISMATCH, X86_64)
        self.assertEqual(len(result.issues), 1)
        self.assertEqual(mismatch.artifact_id, "other-artifact")
        self.assertEqual(mismatch.recipient, X86_RECIPIENT)


if __name__ == "__main__":
    unittest.main()
