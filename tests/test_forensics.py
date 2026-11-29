# ruff: noqa: PT009

import struct
import unittest

import LnkParse3
from LnkParse3.forensics import FieldLocator
from LnkParse3.forensics import forensic_export
from LnkParse3.forensics import format_receipt


LINK_CLSID = bytes.fromhex("0114020000000000c000000000000046")
HAS_NAME = 0x00000004
HAS_RELATIVE_PATH = 0x00000008
HAS_WORKING_DIR = 0x00000010
IS_UNICODE = 0x00000080


def header(link_flags):
    return (
        struct.pack("<I", 0x4C)
        + LINK_CLSID
        + struct.pack("<I", link_flags)
        + struct.pack("<I", 0x20)
        + b"\x00" * (8 * 3)
        + struct.pack("<I", 0)
        + struct.pack("<i", 0)
        + struct.pack("<I", 1)
        + b"\x00" * 12
    )


def unicode_string(value):
    return struct.pack("<H", len(value)) + value.encode("utf-16le")


def build_lnk(description, relative_path, working_directory=None):
    flags = HAS_NAME | HAS_RELATIVE_PATH | IS_UNICODE
    string_data = unicode_string(description) + unicode_string(relative_path)
    if working_directory is not None:
        flags |= HAS_WORKING_DIR
        string_data += unicode_string(working_directory)
    return header(flags) + string_data + b"\x00\x00\x00\x00"


class TestForensicExport(unittest.TestCase):
    def setUp(self):
        self.clear_lnk = LnkParse3.lnk_file(
            indata=build_lnk("quarterly report", "..\\reports\\q3.docx", "C:\\work")
        )
        self.ambiguous_lnk = LnkParse3.lnk_file(
            indata=build_lnk("invoice.pdf", "..\\incoming\\invoice.pdf")
        )

    def test_field_locator_binds_real_field_and_byte_fragment(self):
        fields = FieldLocator(self.clear_lnk).fields()

        self.assertEqual(set(fields), {"description", "relative_path", "working_directory"})

        description = fields["description"]
        self.assertEqual(description["source_number"], 1)
        self.assertEqual(description["role"], "display")
        self.assertEqual(description["value"], "quarterly report")
        self.assertEqual(description["encoding"], "utf-16le")

        fragment = self.clear_lnk.indata[
            description["offset"] : description["offset"] + description["size"]
        ]
        self.assertEqual(fragment, description["bytes"])
        self.assertEqual(bytes.fromhex(description["hex"]), fragment)
        value_bytes = self.clear_lnk.indata[
            description["value_offset"] : description["value_offset"] + description["value_size"]
        ]
        self.assertEqual(value_bytes, "quarterly report".encode("utf-16le"))

        relative_path = fields["relative_path"]
        self.assertEqual(relative_path["source_number"], 2)
        self.assertEqual(relative_path["role"], "reference")
        self.assertGreater(relative_path["offset"], description["offset"])

    def test_sourced_annotation_confirms_display_not_reference(self):
        export = forensic_export(
            self.ambiguous_lnk,
            [{"text": "this name is verified", "source": 1}],
            note_values={0: "invoice.pdf"},
        )

        receipt = export["annotation_receipts"][0]
        self.assertEqual(receipt["status"], "confirmed")
        self.assertEqual(receipt["confirmation"], "display")
        self.assertEqual(len(receipt["candidates"]), 1)

        candidate = receipt["candidates"][0]
        self.assertEqual(candidate["field"], "description")
        self.assertEqual(candidate["source_number"], 1)
        self.assertEqual(candidate["role"], "display")
        self.assertEqual(candidate["match"], "exact")
        self.assertIn("confirmation=display", format_receipt(receipt))

    def test_sourced_annotation_can_confirm_reference_target(self):
        export = forensic_export(
            self.ambiguous_lnk,
            ["this name is verified [2]"],
            note_values={0: "invoice.pdf"},
        )

        receipt = export["annotation_receipts"][0]
        self.assertEqual(receipt["status"], "confirmed")
        self.assertEqual(receipt["confirmation"], "reference")
        candidate = receipt["candidates"][0]
        self.assertEqual(candidate["field"], "relative_path")
        self.assertEqual(candidate["match"], "path_basename")
        self.assertIn("confirmation=reference", format_receipt(receipt))

    def test_unsourced_annotation_with_duplicate_values_is_pending(self):
        export = forensic_export(
            self.ambiguous_lnk,
            ["this name is verified"],
            note_values={0: "invoice.pdf"},
        )

        receipt = export["annotation_receipts"][0]
        self.assertIsNone(receipt["source_number"])
        self.assertEqual(receipt["status"], "pending_verification")
        self.assertEqual(receipt["confirmation"], "ambiguous")

        candidates = receipt["candidates"]
        self.assertEqual(len(candidates), 2)
        self.assertEqual(
            {(candidate["field"], candidate["role"]) for candidate in candidates},
            {("description", "display"), ("relative_path", "reference")},
        )
        for candidate in candidates:
            fragment = bytes.fromhex(candidate["hex"])
            self.assertEqual(
                self.ambiguous_lnk.indata[
                    candidate["offset"] : candidate["offset"] + candidate["size"]
                ],
                fragment,
            )

    def test_unsourced_unique_value_stays_confirmed(self):
        export = forensic_export(
            self.clear_lnk,
            ["this name is verified"],
            note_values={0: "quarterly report"},
        )

        receipt = export["annotation_receipts"][0]
        self.assertEqual(receipt["status"], "confirmed")
        self.assertEqual(receipt["confirmation"], "display")
        self.assertEqual(receipt["candidates"][0]["field"], "description")

    def test_sourced_annotation_to_absent_field_is_unconfirmed(self):
        export = forensic_export(
            self.ambiguous_lnk,
            [{"text": "working dir checked", "source": 3}],
        )

        receipt = export["annotation_receipts"][0]
        self.assertEqual(receipt["status"], "source_field_absent")
        self.assertEqual(receipt["confirmation"], "unconfirmed")
        self.assertEqual(receipt["candidates"], [])


if __name__ == "__main__":
    unittest.main()
