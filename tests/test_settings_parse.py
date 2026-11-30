#!/usr/bin/python
# -*- coding: utf-8 -*-
import struct
import unittest

from Registry.SettingsParse import (
    ParseAppDataCompositeStream,
    RegBytesArray,
    RegCompositeValue,
    RegUint8,
    RegUnicodeString,
)


def make_entry(name, item_type, data):
    name_bytes = name.encode("utf-16le") + b"\x00\x00"
    item_length = 12 + len(name_bytes) + len(data)
    item = struct.pack("<III", item_length, item_type, len(name))
    item += name_bytes
    item += data
    item += b"\x00" * ((-len(item)) % 8)
    return item


class TestSettingsParse(unittest.TestCase):
    def test_value_types_and_utf16le_names(self):
        name = u"\u00e9"
        stream = make_entry(name, RegUnicodeString, b"a\x00")
        stream += make_entry(u"count", RegUint8, b"\x07")

        parsed = ParseAppDataCompositeStream(stream)

        self.assertEqual(parsed.names(), [name, u"count"])
        self.assertEqual(parsed.values(), [u"a", 7])
        self.assertIsInstance(parsed.entries()[0].value, type(u""))
        self.assertIsInstance(parsed.entries()[1].value, int)
        self.assertIn(name.encode("utf-16le"), stream)

    def test_zero_length_values(self):
        stream = make_entry(u"empty-text", RegUnicodeString, b"")
        stream += make_entry(u"empty-bytes", RegBytesArray, b"")
        stream += make_entry(u"empty-map", RegCompositeValue, b"")

        parsed = ParseAppDataCompositeStream(stream)

        self.assertEqual(parsed.names(), [u"empty-text", u"empty-bytes", u"empty-map"])
        self.assertEqual(parsed.values(), [u"", (), parsed.entries()[2].value])
        self.assertEqual(len(parsed.entries()[2].value), 0)

    def test_original_offsets_and_order_are_preserved(self):
        first = make_entry(u"k", RegUint8, b"\x00")
        second = make_entry(u"k", RegUint8, b"\x01")

        parsed = ParseAppDataCompositeStream(first + second)

        self.assertEqual([entry.offset for entry in parsed.entries()], [0, len(first)])
        self.assertEqual(parsed.names(), [u"k", u"k"])
        self.assertEqual(parsed.values(), [0, 1])

    def test_duplicate_names_are_not_merged(self):
        stream = make_entry(u"k", RegUint8, b"\x00")
        stream += make_entry(u"k", RegUint8, b"\x01")

        parsed = ParseAppDataCompositeStream(stream)

        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed.items(), [(u"k", 0), (u"k", 1)])
        self.assertEqual(parsed[u"k"], 1)
        self.assertNotIn(u"missing", parsed)
        with self.assertRaises(KeyError):
            parsed[u"missing"]

    def test_display_keeps_duplicate_entries_distinct(self):
        stream = make_entry(u"k", RegUint8, b"\x00")
        stream += make_entry(u"k", RegUint8, b"\x01")

        parsed = ParseAppDataCompositeStream(stream)
        display = str(parsed)

        self.assertTrue(display.startswith("CompositeValue("))
        self.assertEqual(display.count("'k'"), 2)
        self.assertIn("value=0", display)
        self.assertIn("value=1", display)

    def test_minimal_legal_pair_only_becomes_equal_after_flattening(self):
        duplicate_entries = make_entry(u"k", RegUint8, b"\x00")
        duplicate_entries += make_entry(u"k", RegUint8, b"\x01")
        single_entry = make_entry(u"k", RegUint8, b"\x01")

        duplicate_values = ParseAppDataCompositeStream(duplicate_entries)
        single_values = ParseAppDataCompositeStream(single_entry)

        self.assertNotEqual(duplicate_values, single_values)
        self.assertNotEqual(str(duplicate_values), str(single_values))
        self.assertEqual(dict(duplicate_values.items()), dict(single_values.items()))
        self.assertEqual(dict(single_values.items()), {u"k": 1})


if __name__ == "__main__":
    unittest.main(verbosity=2)
