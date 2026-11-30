import struct
import unittest
import warnings

import LnkParse3
from LnkParse3.text_processor import TextProcessor


try:
    from hypothesis import given
    from hypothesis import settings
    from hypothesis import strategies as st
except ImportError:  # pragma: no cover - exercised only without the test dependency
    given = None
    settings = None
    st = None

HYPOTHESIS_AVAILABLE = st is not None


HEADER_SIZE = 0x4C
LINK_CLSID = bytes.fromhex("0114020000000000c000000000000046")
IS_UNICODE = 0x80
TERMINAL_BLOCK = b"\x00\x00\x00\x00"
REPLACEMENT_CHAR = "\ufffd"

# StringData fields in the exact order in which StringData.read consumes them.
FIELD_FLAGS = {
    "description": 0x04,
    "relative_path": 0x08,
    "working_directory": 0x10,
    "command_line_arguments": 0x20,
    "icon_location": 0x40,
}


def _encodable(codepoint):
    try:
        chr(codepoint).encode("cp1252")
    except UnicodeEncodeError:
        return False
    return chr(codepoint) not in '<>:"|?*'


def _decodable_byte(value):
    try:
        bytes([value]).decode("cp1252")
    except UnicodeDecodeError:
        return False
    return True


_CP1252_DECODABLE_BYTES = [value for value in range(0x80, 0x100) if _decodable_byte(value)]


# The ANSI alphabet is restricted to characters that cp1252 can encode, while
# non-ASCII samples cover bytes that look different once interpreted as UTF-16.
ANSI_CHARACTERS = st.sampled_from(
    [chr(codepoint) for codepoint in range(0x20, 0x100) if _encodable(codepoint)]
)
NON_ASCII_ANSI_CHARACTERS = st.sampled_from(
    [chr(codepoint) for codepoint in range(0x80, 0x100) if _encodable(codepoint)]
)


def build_header(link_flags):
    header = struct.pack("<I", HEADER_SIZE)
    header += LINK_CLSID
    header += struct.pack("<I", link_flags)
    return header.ljust(HEADER_SIZE, b"\x00")


def encode_string_field(raw, is_unicode):
    character_count = len(raw) // 2 if is_unicode else len(raw)
    return struct.pack("<H", character_count) + raw


def build_synthetic_lnk(records, is_unicode, cp=None):
    """Build a complete in-memory LNK blob and return (LnkFile, provenance).

    `records` maps a StringData field name to the raw bytes of one field.
    Nothing here touches the file system: every "path" is only bytes that the
    parser decodes, never an opened or resolved location.
    """
    link_flags = sum(FIELD_FLAGS[name] for name in records)
    if is_unicode:
        link_flags |= IS_UNICODE

    string_data = b"".join(encode_string_field(raw, is_unicode) for raw in records.values())
    blob = build_header(link_flags) + string_data + TERMINAL_BLOCK

    provenance = []
    offset = HEADER_SIZE
    for name, raw in records.items():
        encoded_field = encode_string_field(raw, is_unicode)
        field_size = len(encoded_field)
        provenance.append(
            {
                "field": name,
                "encoding": "utf-16le" if is_unicode else cp or "cp1252",
                "raw_hex": raw.hex(),
                "blob_offset": offset,
                "data_offset": offset + 2,
                "field_size": field_size,
            }
        )
        offset += field_size

    return LnkParse3.lnk_file(indata=blob, cp=cp), provenance


def raw_prefix_until_nul(raw, is_unicode):
    terminator = b"\x00\x00" if is_unicode else b"\x00"
    position = raw.find(terminator)
    return raw if position == -1 else raw[:position]


def expected_text(raw, is_unicode, cp):
    """Independent reference decoder mirroring the TextProcessor contract."""
    payload = raw_prefix_until_nul(raw, is_unicode)
    if is_unicode:
        return payload.decode("utf-16le", errors="replace")
    try:
        return payload.decode(cp)
    except UnicodeDecodeError:
        try:
            return payload.decode("utf-8")
        except UnicodeDecodeError:
            return payload.decode(cp, errors="replace")


@unittest.skipUnless(HYPOTHESIS_AVAILABLE, "hypothesis is required for bounded generation tests")
class StringEncodingProperties(unittest.TestCase):
    def setUp(self):
        self.maxDiff = None

    @given(
        path=st.text(alphabet=ANSI_CHARACTERS, min_size=1, max_size=64),
        is_unicode=st.booleans(),
    )
    @settings(max_examples=50)
    def test_legal_path_round_trips_in_either_allowed_encoding(self, path, is_unicode):
        raw = path.encode("utf-16le") if is_unicode else path.encode("cp1252")
        lnk, provenance = build_synthetic_lnk({"relative_path": raw}, is_unicode)

        self.assertEqual(lnk.size, HEADER_SIZE + len(encode_string_field(raw, is_unicode)) + 4)
        self.assertEqual(lnk.string_data.relative_path(), path)
        self.assertEqual(provenance[0]["raw_hex"], raw.hex())
        self.assertEqual(provenance[0]["encoding"], "utf-16le" if is_unicode else "cp1252")

    @given(
        paths=st.lists(
            st.text(alphabet=ANSI_CHARACTERS, min_size=1, max_size=40),
            min_size=5,
            max_size=5,
        ),
        is_unicode=st.booleans(),
    )
    @settings(max_examples=40)
    def test_all_five_string_fields_keep_their_own_source_bytes(self, paths, is_unicode):
        records = {
            name: (path.encode("utf-16le") if is_unicode else path.encode("cp1252"))
            for name, path in zip(FIELD_FLAGS, paths, strict=True)
        }
        lnk, provenance = build_synthetic_lnk(records, is_unicode)

        decoded = lnk.string_data.as_dict()
        for entry, (name, raw) in zip(provenance, records.items(), strict=True):
            self.assertEqual(entry["field"], name)
            self.assertEqual(decoded[name], expected_text(raw, is_unicode, "cp1252"))
            self.assertEqual(entry["raw_hex"], raw.hex())
            self.assertEqual(lnk.indata[entry["data_offset"] :][: len(raw)], raw)

    @given(character=NON_ASCII_ANSI_CHARACTERS)
    @settings(max_examples=40)
    def test_is_unicode_flag_selects_the_decoder_for_identical_payload(self, character):
        text = f"x{character}y"
        wide_raw = text.encode("utf-16le")
        wide_lnk, _ = build_synthetic_lnk({"relative_path": wide_raw}, is_unicode=True)
        ansi_lnk, _ = build_synthetic_lnk({"relative_path": wide_raw}, is_unicode=False)

        self.assertEqual(wide_lnk.string_data.relative_path(), text)
        # Every UTF-16 code unit contains a NUL byte. The ANSI field therefore
        # stops at the first code unit's NUL and only keeps its leading byte.
        ansi_prefix = wide_raw[: wide_raw.find(b"\x00")]
        self.assertEqual(ansi_lnk.string_data.relative_path(), ansi_prefix.decode("cp1252"))
        self.assertEqual(
            ansi_lnk.string_data.relative_path(),
            expected_text(wide_raw, is_unicode=False, cp="cp1252"),
        )
        self.assertNotEqual(
            wide_lnk.string_data.relative_path(),
            ansi_lnk.string_data.relative_path(),
        )

    @given(payload=st.binary(min_size=1, max_size=48).filter(lambda b: b"\x00" not in b))
    @settings(max_examples=60)
    def test_ansi_replacement_matches_reference_and_warns(self, payload):
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            lnk, provenance = build_synthetic_lnk(
                {"relative_path": payload}, is_unicode=False, cp="cp874"
            )
            decoded = lnk.string_data.relative_path()

        reference = expected_text(payload, is_unicode=False, cp="cp874")
        self.assertEqual(decoded, reference)
        self.assertEqual(decoded.count(REPLACEMENT_CHAR), reference.count(REPLACEMENT_CHAR))
        self.assertEqual(provenance[0]["raw_hex"], payload.hex())
        if REPLACEMENT_CHAR in decoded:
            self.assertTrue(any(issubclass(w.category, UserWarning) for w in caught))

    @given(
        payload=st.binary(min_size=2, max_size=48).filter(
            lambda b: len(b) % 2 == 0 and b"\x00\x00" not in b
        )
    )
    @settings(max_examples=60)
    def test_utf16_replacement_and_odd_byte_provenance(self, payload):
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            lnk, provenance = build_synthetic_lnk({"relative_path": payload}, is_unicode=True)
            decoded = lnk.string_data.relative_path()

        self.assertEqual(decoded, expected_text(payload, is_unicode=True, cp="cp1252"))
        self.assertEqual(provenance[0]["encoding"], "utf-16le")
        self.assertEqual(provenance[0]["raw_hex"], payload.hex())
        if REPLACEMENT_CHAR in decoded:
            self.assertTrue(any(issubclass(w.category, UserWarning) for w in caught))

    def test_utf16_odd_trailing_byte_is_replaced(self):
        raw = "AB".encode("utf-16le") + b"\x41"
        text_processor = TextProcessor()
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            lnk, provenance = build_synthetic_lnk({"relative_path": raw}, is_unicode=True)
            decoded = lnk.string_data.relative_path()
            direct_decoded = text_processor.read_unicode_string(raw)

        # StringData honours the declared even character count and drops the
        # dangling byte; the lower-level decoder replaces it with U+FFFD.
        self.assertEqual(decoded, "AB")
        self.assertEqual(direct_decoded, "AB" + REPLACEMENT_CHAR)
        self.assertEqual(provenance[0]["raw_hex"], raw.hex())
        self.assertTrue(any(issubclass(w.category, UserWarning) for w in caught))

    def test_codepage_has_priority_over_utf8_fallback(self):
        # Valid in both encodings: the selected code page wins over UTF-8.
        raw = b"p\xc3\xa9"
        lnk, _ = build_synthetic_lnk({"relative_path": raw}, is_unicode=False, cp="cp1252")
        self.assertEqual(lnk.string_data.relative_path(), raw.decode("cp1252"))

        # When the code page rejects the bytes, the UTF-8 fallback is used.
        # Undefined in cp874, while the full sequence is valid UTF-8.
        fallback_raw = b"p\xc2\x81q"
        fallback_lnk, _ = build_synthetic_lnk(
            {"relative_path": fallback_raw}, is_unicode=False, cp="cp874"
        )
        self.assertEqual(fallback_lnk.string_data.relative_path(), fallback_raw.decode("utf-8"))

    def test_nul_terminates_and_trailing_bytes_are_not_used(self):
        ansi_raw = b"C:\\trusted\\a.txt\x00IGNORED"
        ansi_lnk, ansi_provenance = build_synthetic_lnk(
            {"relative_path": ansi_raw}, is_unicode=False
        )
        self.assertEqual(ansi_lnk.string_data.relative_path(), "C:\\trusted\\a.txt")
        self.assertEqual(ansi_provenance[0]["raw_hex"], ansi_raw.hex())

        wide_raw = "C:\\trusted\\a.txt".encode("utf-16le") + b"\x00\x00" + b"\x41\x00"
        wide_lnk, wide_provenance = build_synthetic_lnk(
            {"relative_path": wide_raw}, is_unicode=True
        )
        self.assertEqual(wide_lnk.string_data.relative_path(), "C:\\trusted\\a.txt")
        self.assertEqual(wide_provenance[0]["raw_hex"], wide_raw.hex())

    def test_bounded_fields_are_capped_at_260_displayed_characters(self):
        raw = b"A" * 260
        # Declare 300 characters while only 260 fit in the blob. The parser
        # defensively caps description/relative path/working dir at 260 chars.
        string_field = struct.pack("<H", 300) + raw
        blob = build_header(FIELD_FLAGS["relative_path"]) + string_field + TERMINAL_BLOCK
        lnk = LnkParse3.lnk_file(indata=blob)

        self.assertEqual(len(lnk.string_data.relative_path()), 260)
        self.assertEqual(lnk.size, len(blob))

    def test_homographic_records_remain_distinguishable_by_provenance(self):
        # Both records decode to the same Euro sign, but from different sources.
        ansi_raw = b"\x80"
        wide_raw = "\u20ac".encode("utf-16le")

        ansi_lnk, ansi_provenance = build_synthetic_lnk(
            {"relative_path": ansi_raw}, is_unicode=False, cp="cp1252"
        )
        wide_lnk, wide_provenance = build_synthetic_lnk(
            {"relative_path": wide_raw}, is_unicode=True
        )

        ansi_text = ansi_lnk.string_data.relative_path()
        wide_text = wide_lnk.string_data.relative_path()
        self.assertEqual(ansi_text, wide_text)
        self.assertEqual(ansi_text, "\u20ac")

        self.assertEqual(ansi_provenance[0]["encoding"], "cp1252")
        self.assertEqual(ansi_provenance[0]["raw_hex"], "80")
        self.assertEqual(wide_provenance[0]["encoding"], "utf-16le")
        self.assertEqual(wide_provenance[0]["raw_hex"], "ac20")
        self.assertNotEqual(ansi_provenance[0]["raw_hex"], wide_provenance[0]["raw_hex"])

    @given(byte_value=st.sampled_from(sorted(_CP1252_DECODABLE_BYTES)))
    @settings(max_examples=40)
    def test_homograph_search_keeps_separate_byte_origin(self, byte_value):
        ansi_raw = bytes([byte_value])
        ansi_text = ansi_raw.decode("cp1252")
        wide_raw = ansi_text.encode("utf-16le")

        ansi_lnk, ansi_provenance = build_synthetic_lnk(
            {"relative_path": ansi_raw}, is_unicode=False
        )
        wide_lnk, wide_provenance = build_synthetic_lnk(
            {"relative_path": wide_raw}, is_unicode=True
        )

        self.assertEqual(
            ansi_lnk.string_data.relative_path(),
            wide_lnk.string_data.relative_path(),
        )
        self.assertEqual(ansi_provenance[0]["raw_hex"], ansi_raw.hex())
        self.assertEqual(wide_provenance[0]["raw_hex"], wide_raw.hex())
        self.assertNotEqual(ansi_provenance[0]["encoding"], wide_provenance[0]["encoding"])


if __name__ == "__main__":
    unittest.main()
