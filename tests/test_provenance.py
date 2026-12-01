# ruff: noqa: PT009, PT027, PTH118, PTH120, PTH208
import base64
import json
import os
import struct
import unittest
import warnings

import LnkParse3
from LnkParse3.provenance import AmbiguousFieldError


SAMPLE_DIR = os.path.join(os.path.dirname(__file__), "samples")


def load_sample(name):
    with open(os.path.join(SAMPLE_DIR, name), "rb") as handle:
        return base64.b64decode(handle.read())


def build_string_data_lnk(*values):
    """Build a normal LNK whose StringData holds the same name twice."""
    flags = 0x00000004 | 0x00000008 | 0x00000080  # HasName | HasRelativePath | IsUnicode
    header = b"".join(
        [
            struct.pack("<I", 0x4C),
            bytes.fromhex("0114020000000000C000000000000046"),
            struct.pack("<I", flags),
            struct.pack("<I", 0x20),
            b"\x00" * 8,
            b"\x00" * 8,
            b"\x00" * 8,
            struct.pack("<I", 0),
            struct.pack("<i", 0),
            struct.pack("<I", 1),
            struct.pack("<H", 0),
            struct.pack("<H", 0),
            struct.pack("<I", 0),
            struct.pack("<I", 0),
        ]
    )
    body = b""
    for value in values:
        payload = value.encode("utf-16le") + b"\x00\x00"
        body += struct.pack("<H", len(value) + 1) + payload
    return header + body + b"\x00\x00\x00\x00"


def build_link_info_lnk(path):
    """Build a normal LNK whose LinkInfo stores the same path as ANSI and UTF-16."""
    volume = struct.pack("<IIII", 18, 3, 0x12345678, 16) + b"V\x00"
    ansi_path = path.encode("cp1252") + b"\x00"
    ansi_suffix = b"\x00"
    unicode_path = path.encode("utf-16le") + b"\x00\x00"
    unicode_suffix = b"\x00\x00"

    volume_offset = 36
    ansi_offset = volume_offset + len(volume)
    suffix_offset = ansi_offset + len(ansi_path)
    unicode_offset = suffix_offset + len(ansi_suffix)
    unicode_suffix_offset = unicode_offset + len(unicode_path)
    total = unicode_suffix_offset + 4 + len(unicode_suffix)

    link_info = b"".join(
        [
            struct.pack("<I", total),
            struct.pack("<I", 0x24),
            struct.pack("<I", 1),
            struct.pack("<I", volume_offset),
            struct.pack("<I", ansi_offset),
            struct.pack("<I", 0),
            struct.pack("<I", suffix_offset),
            struct.pack("<I", unicode_offset),
            struct.pack("<I", unicode_suffix_offset),
            volume,
            ansi_path,
            ansi_suffix,
            unicode_path,
            b"\x00" * 4,
            unicode_suffix,
        ]
    )

    flags = 0x00000002  # HasLinkInfo
    header = b"".join(
        [
            struct.pack("<I", 0x4C),
            bytes.fromhex("0114020000000000C000000000000046"),
            struct.pack("<I", flags),
            struct.pack("<I", 0x20),
            b"\x00" * 8,
            b"\x00" * 8,
            b"\x00" * 8,
            struct.pack("<I", 0),
            struct.pack("<i", 0),
            struct.pack("<I", 1),
            struct.pack("<H", 0),
            struct.pack("<H", 0),
            struct.pack("<I", 0),
            struct.pack("<I", 0),
        ]
    )
    return header + link_info + b"\x00\x00\x00\x00"


class TestFieldProvenance(unittest.TestCase):
    def setUp(self):
        warnings.simplefilter("ignore", category=UserWarning)

    def test_source_bytes_point_back_into_every_file(self):
        for name in sorted(os.listdir(SAMPLE_DIR)):
            with self.subTest(sample=name):
                data = load_sample(name)
                lnk = LnkParse3.lnk_file(indata=data)
                fields = lnk.field_sources()
                self.assertTrue(fields, "every valid sample should expose string fields")

                for field in fields:
                    self.assertEqual(field.length, len(field.raw))
                    self.assertEqual(data[field.offset : field.offset + field.length], field.raw)
                    self.assertEqual(field.raw, field.source_bytes)
                    self.assertTrue(field.encoding)
                    self.assertTrue(field.reason)

                # Export must remain JSON serialisable while keeping offsets.
                exported = lnk.export_fields()
                json.dumps(exported)
                for item in exported["fields"]:
                    raw = bytes.fromhex(item["raw_hex"])
                    self.assertEqual(data[item["offset"] : item["offset"] + item["length"]], raw)

    def test_same_name_fields_keep_their_own_role_and_bytes(self):
        data = load_sample("sample13")
        lnk = LnkParse3.lnk_file(indata=data)

        ansi = lnk.field_source("extra.ENVIRONMENTAL_VARIABLES_LOCATION_BLOCK.target_ansi")
        unicode = lnk.field_source("extra.ENVIRONMENTAL_VARIABLES_LOCATION_BLOCK.target_unicode")

        # The two names are exactly the same in this normal file.
        self.assertEqual(ansi.text, unicode.text)
        self.assertEqual(ansi.text, "%windir%\\system32\\cmd.exe")

        # ...but they remain two fields with two encodings and two locations.
        self.assertNotEqual(ansi.path, unicode.path)
        self.assertNotEqual(ansi.offset, unicode.offset)
        self.assertNotEqual(ansi.raw, unicode.raw)
        self.assertEqual(ansi.encoding, "cp1252")
        self.assertEqual(unicode.encoding, "utf-16le")
        self.assertEqual(data[ansi.offset : ansi.offset + ansi.length], ansi.raw)
        self.assertEqual(data[unicode.offset : unicode.offset + unicode.length], unicode.raw)

        # The identical visible name is ambiguous when used as a selector...
        with self.assertRaises(AmbiguousFieldError) as raised:
            lnk.field_source(ansi.text)
        self.assertEqual(
            set(raised.exception.candidates),
            {
                "extra.ENVIRONMENTAL_VARIABLES_LOCATION_BLOCK.target_ansi",
                "extra.ENVIRONMENTAL_VARIABLES_LOCATION_BLOCK.target_unicode",
            },
        )

        self.assertEqual(len(lnk.field_sources(ansi.text)), 2)

    def test_reexport_still_resolves_each_duplicate_name(self):
        data = load_sample("sample13")
        lnk = LnkParse3.lnk_file(indata=data)
        exported = {item["path"]: item for item in lnk.export_fields()["fields"]}

        paths = [
            "extra.ENVIRONMENTAL_VARIABLES_LOCATION_BLOCK.target_ansi",
            "extra.ENVIRONMENTAL_VARIABLES_LOCATION_BLOCK.target_unicode",
        ]
        offsets = set()
        for path in paths:
            item = exported[path]
            offsets.add(item["offset"])
            raw = bytes.fromhex(item["raw_hex"])
            self.assertEqual(data[item["offset"] : item["offset"] + item["length"]], raw)

            if item["encoding"] == "utf-16le":
                value = raw[:-2].decode("utf-16le")
            else:
                value = (
                    raw[:-1].decode(item["encoding"])
                    if raw.endswith(b"\x00")
                    else raw.decode(item["encoding"])
                )
            self.assertEqual(value, item["text"])

        self.assertEqual(len(offsets), 2)

    def test_normal_file_with_same_name_in_two_fields(self):
        data = build_string_data_lnk("Same Name", "Same Name")
        lnk = LnkParse3.lnk_file(indata=data)
        self.assertEqual(lnk.size, len(data))

        description = lnk.field_source("data.description")
        relative_path = lnk.field_source("data.relative_path")
        self.assertEqual(description.text, relative_path.text)
        self.assertNotEqual(description.offset, relative_path.offset)
        self.assertEqual(
            data[description.offset : description.offset + description.length], description.raw
        )
        self.assertEqual(
            data[relative_path.offset : relative_path.offset + relative_path.length],
            relative_path.raw,
        )

        exported = {item["path"]: item for item in lnk.export_fields()["fields"]}
        self.assertEqual(exported["data.description"]["offset"], description.offset)
        self.assertEqual(exported["data.relative_path"]["offset"], relative_path.offset)

    def test_link_info_ansi_and_unicode_name_keep_separate_positions(self):
        path = "C:\\Same\\name.txt"
        data = build_link_info_lnk(path)
        lnk = LnkParse3.lnk_file(indata=data)
        self.assertEqual(lnk.size, len(data))

        ansi = lnk.field_source("link_info.local_base_path")
        unicode = lnk.field_source("link_info.local_base_path_unicode")
        self.assertEqual(ansi.text, path)
        self.assertEqual(unicode.text, path)
        self.assertNotEqual(ansi.offset, unicode.offset)
        self.assertEqual(ansi.encoding, "cp1252")
        self.assertEqual(unicode.encoding, "utf-16le")
        self.assertEqual(data[ansi.offset : ansi.offset + ansi.length], ansi.raw)
        self.assertEqual(data[unicode.offset : unicode.offset + unicode.length], unicode.raw)

        with self.assertRaises(AmbiguousFieldError) as raised:
            lnk.field_source(path)
        self.assertEqual(
            set(raised.exception.candidates),
            {"link_info.local_base_path", "link_info.local_base_path_unicode"},
        )

        exported = {item["path"]: item for item in lnk.export_fields()["fields"]}
        self.assertNotEqual(
            exported["link_info.local_base_path"]["offset"],
            exported["link_info.local_base_path_unicode"]["offset"],
        )

    def test_caller_can_supply_explicit_encoding_evidence(self):
        data = load_sample("sample13")
        lnk = LnkParse3.lnk_file(
            indata=data,
            encoding_evidence={"link_info.local_base_path": "utf-8"},
        )

        field = lnk.field_source("link_info.local_base_path")
        self.assertEqual(field.encoding, "utf-8")
        self.assertEqual(field.evidence, "caller")
        self.assertIn("caller-provided encoding evidence", field.reason)
        self.assertEqual(field.text, "C:\\Windows\\System32\\cmd.exe")

        # A leaf name applies to the role, not to unrelated fields.
        lnk = LnkParse3.lnk_file(
            indata=data,
            encoding_evidence={"target_ansi": "utf-8"},
        )
        ansi = lnk.field_source("extra.ENVIRONMENTAL_VARIABLES_LOCATION_BLOCK.target_ansi")
        unicode = lnk.field_source("extra.ENVIRONMENTAL_VARIABLES_LOCATION_BLOCK.target_unicode")
        self.assertEqual(ansi.encoding, "utf-8")
        self.assertEqual(ansi.evidence, "caller")
        self.assertEqual(unicode.encoding, "utf-16le")
        self.assertEqual(unicode.evidence, "spec")

    def test_identical_text_in_different_structures_keeps_both_roles(self):
        data = load_sample("sample")
        lnk = LnkParse3.lnk_file(
            indata=data,
            encoding_evidence={"link_info.local_base_path": "utf-8"},
        )
        text = "C:\\Users\\Jonathan\\AppData\\Roaming\\.minecraft"
        matches = lnk.field_sources(text)
        self.assertGreaterEqual(len(matches), 2)

        local = lnk.field_source("link_info.local_base_path")
        metadata = next(
            item for item in matches if item.path.startswith("extra.METADATA_PROPERTIES_BLOCK")
        )
        self.assertEqual(local.text, metadata.text)
        self.assertNotEqual(local.offset, metadata.offset)
        self.assertEqual(local.evidence, "caller")
        self.assertEqual(metadata.evidence, "spec")
        self.assertEqual(data[metadata.offset : metadata.offset + metadata.length], metadata.raw)

    def test_get_json_can_include_field_sources(self):
        data = load_sample("sample13")
        lnk = LnkParse3.lnk_file(indata=data)
        result = lnk.get_json(include_field_sources=True)
        self.assertIn("field_sources", result)
        self.assertTrue(result["field_sources"])
        json.dumps(result["field_sources"])


if __name__ == "__main__":
    unittest.main()
