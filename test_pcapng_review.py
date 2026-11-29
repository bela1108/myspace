import unittest

from pcapng_review import (
    Decision,
    InterfaceKey,
    build_epb,
    build_idb,
    build_sample,
    build_shb,
    parse_pcapng,
    review_capture,
)


class ParseTests(unittest.TestCase):
    def test_same_structure_registered_per_section(self):
        capture = parse_pcapng(build_sample())
        self.assertEqual(len(capture.sections), 2)
        key0 = InterfaceKey(0, 0)
        key1 = InterfaceKey(1, 0)
        first = capture.interface_description(key0)
        second = capture.interface_description(key1)
        self.assertIsNot(first, second)
        self.assertEqual((first.linktype, first.snaplen), (second.linktype, second.snaplen))
        self.assertEqual(first.key, key0)
        self.assertEqual(second.key, key1)

    def test_big_endian_section(self):
        data = build_shb(">") + build_idb(1, 65535, ">") + build_epb(0, b"\x01" * 4, ">")
        capture = parse_pcapng(data)
        description = capture.interface_description(InterfaceKey(0, 0))
        self.assertEqual(description.linktype, 1)
        self.assertEqual(capture.sections[0].packets[0].data, b"\x01" * 4)


class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.capture = parse_pcapng(build_sample())
        self.verdicts = review_capture(self.capture, {InterfaceKey(1, 0)})

    def test_only_approved_scope_passes(self):
        by_key = {}
        for verdict in self.verdicts:
            by_key.setdefault(verdict.packet.key, []).append(verdict.decision)
        self.assertEqual(by_key[InterfaceKey(0, 0)], [Decision.REJECTED])
        self.assertEqual(by_key[InterfaceKey(1, 0)], [Decision.APPROVED])

    def test_missing_interface_description_stays_pending(self):
        pending = [v for v in self.verdicts if v.decision is Decision.PENDING]
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0].packet.key, InterfaceKey(0, 1))
        self.assertIsNone(pending[0].interface)

    def test_approved_packet_traces_back_to_own_section(self):
        approved = [v for v in self.verdicts if v.decision is Decision.APPROVED]
        self.assertEqual(len(approved), 1)
        description = self.capture.interface_description(approved[0].packet.key)
        self.assertIs(description, approved[0].interface)
        self.assertEqual(description.key, InterfaceKey(1, 0))
        self.assertIsNot(description, self.capture.interface_description(InterfaceKey(0, 0)))

    def test_empty_scope_approves_nothing(self):
        verdicts = review_capture(self.capture, set())
        self.assertFalse(any(v.decision is Decision.APPROVED for v in verdicts))


if __name__ == "__main__":
    unittest.main()
