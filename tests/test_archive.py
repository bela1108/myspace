import io
import struct
import unittest

from defusedxml import archive


def frame(text, header_size=4, byteorder="big"):
    body = text.encode("utf-8") if isinstance(text, str) else text
    return len(body).to_bytes(header_size, byteorder) + body


class ShortReadStream(io.BytesIO):
    def __init__(self, data, maximum=2):
        super().__init__(data)
        self.maximum = maximum

    def read(self, size=-1):
        if size is None or size < 0:
            size = self.maximum
        return super().read(min(size, self.maximum))


class ArchiveBatchTests(unittest.TestCase):
    def test_short_read_second_parse_failure_keeps_first_and_third(self):
        wire = b"".join(
            [
                frame('<first id="one"><value>1</value></first>'),
                frame("<second><unclosed></second>"),
                frame('<third id="three"><value>3</value></third>'),
            ]
        )
        result = archive.parse_batch(
            ShortReadStream(wire), identities=["alpha", "beta", "gamma"]
        )

        self.assertEqual([item.identity for item in result], ["alpha", "beta", "gamma"])
        self.assertTrue(result["alpha"].committed)
        self.assertEqual(result["alpha"].root.attrib["id"], "one")
        self.assertTrue(result["beta"].rejected)
        self.assertTrue(result["gamma"].committed)
        self.assertEqual(result.documents["gamma"].attrib["id"], "three")

    def test_events_from_rejected_long_frame_are_only_partial(self):
        wire = b"".join(
            [
                frame("<first/>"),
                frame("<long>" + "<child/>" * 20 + "</wrong>"),
                frame("<third/>"),
            ]
        )
        result = archive.parse_batch(
            io.BytesIO(wire), mode="events", events=("start", "end")
        )

        self.assertTrue(result[0].committed)
        self.assertTrue(result[1].rejected)
        self.assertGreater(len(result[1].events), 0)
        self.assertEqual(result[1].partial_events, result[1].events)
        self.assertFalse(result[1].committed)
        self.assertTrue(result[2].committed)

    def test_truncated_material_does_not_consume_or_charge_third(self):
        first = frame('<first id="one"/>')
        third = frame('<third id="three"/>')
        materials = [
            ("one", first),
            ("two", ShortReadStream(struct.pack(">I", 100) + b"<two/>")),
            ("three", third),
        ]
        result = archive.parse_batch(materials=materials)

        self.assertTrue(result["one"].committed)
        self.assertEqual(result["one"].root.attrib["id"], "one")
        self.assertTrue(result["two"].incomplete)
        self.assertEqual(result["two"].received, len(b"<two/>"))
        self.assertTrue(result["three"].committed)
        self.assertEqual(result["three"].root.attrib["id"], "three")
        self.assertEqual(result["three"].consumed, len(b'<third id="three"/>'))
        self.assertEqual(result["three"].skipped, 0)
        self.assertIsNot(result["one"].budget, result["three"].budget)

    def test_caller_cancellation_is_not_commit(self):
        wire = frame("<long>" + "<child/>" * 10 + "</long>") + frame("<next/>")
        iterator = archive.iterparse_batch(io.BytesIO(wire), events=("start", "end"))
        first = next(iterator)
        second = next(iterator)
        self.assertEqual(first.identity, 0)
        self.assertEqual(second.identity, 0)
        iterator.close()

        item = iterator.results[0]
        self.assertTrue(item.cancelled)
        self.assertFalse(item.committed)
        self.assertEqual(len(item.events), 2)
        self.assertEqual(len(iterator.results), 1)

    def test_truncated_long_frame_keeps_events_but_is_not_complete(self):
        wire = struct.pack(">I", 100) + b"<long><a/><b/>"
        result = archive.parse_batch(
            io.BytesIO(wire), mode="events", events=("start", "end")
        )
        item = result[0]
        self.assertTrue(item.incomplete)
        self.assertFalse(item.committed)
        self.assertGreater(len(item.events), 0)
        self.assertEqual(item.declared_length, 100)
        self.assertEqual(item.received, len(b"<long><a/><b/>"))

    def test_oversized_middle_frame_keeps_third_frame_aligned(self):
        middle_body = "<middle>" + "x" * 100 + "</middle>"
        wire = b"".join(
            [frame("<first/>"), frame(middle_body), frame("<third/>")]
        )
        result = archive.parse_batch(io.BytesIO(wire), budget={"max_bytes": 20})

        self.assertTrue(result[0].committed)
        self.assertTrue(result[1].rejected)
        self.assertTrue(result[1].budget_exceeded)
        self.assertEqual(result[1].skipped, len(middle_body.encode("utf-8")))
        self.assertTrue(result[2].committed)
        self.assertEqual(result[2].consumed, len(b"<third/>"))

    def test_eight_byte_length_field(self):
        wire = frame("<first/>", header_size=8) + frame("<second/>", header_size=8)
        result = archive.parse_batch(io.BytesIO(wire), header_size=8)
        self.assertEqual([item.root.tag for item in result], ["first", "second"])

    def test_materials_accept_raw_xml(self):
        result = archive.parse_batch(
            materials=[("one", "<one/>"), ("two", io.BytesIO(b"<two/>"))]
        )
        self.assertEqual(result["one"].root.tag, "one")
        self.assertEqual(result["two"].root.tag, "two")


if __name__ == "__main__":
    unittest.main()
