from __future__ import print_function

import io
import json
import os
import unittest

from defusedxml import ElementTree
from defusedxml.common import EntitiesForbidden
from defusedxml.migration import ProtectionPolicy, compare, compare_file, compare_string

HERE = os.path.dirname(os.path.abspath(__file__))
SIMPLE = os.path.join(HERE, "xmltestdata", "simple.xml")


class TestParserMigration(unittest.TestCase):
    def test_success_paths_are_comparable(self):
        result = compare_file(SIMPLE)

        self.assertTrue(result.comparable)
        self.assertTrue(result.equivalent)
        self.assertTrue(result.output_matches)
        self.assertTrue(result.events_match)
        self.assertEqual(result.selected, "legacy")
        self.assertEqual(result.policy_source, "default")
        self.assertEqual(result.output, result.event.output)
        self.assertEqual(result.events, result.event.events)
        self.assertIsNotNone(result.tree)

    def test_literal_xml_and_elementtree_alias(self):
        xml = '<root><item id="1">one</item></root>'
        result = ElementTree.compare(xml)

        self.assertTrue(result.equivalent)
        self.assertEqual(result.output, b'<root><item id="1">one</item></root>')
        self.assertEqual(result.legacy.events, result.event.events)

    def test_compare_does_not_consume_caller_stream(self):
        stream = io.BytesIO(b"<root><item>one</item></root>")
        stream.seek(5)

        result = compare(stream)

        self.assertTrue(result.equivalent)
        self.assertEqual(stream.tell(), 5)
        self.assertEqual(stream.read(), b"><item>one</item></root>")

    def test_policy_source_is_shared_by_both_entries(self):
        policy = ProtectionPolicy(source="review-2026-42")
        result = compare_string("<root><item>one</item></root>", policy=policy)

        self.assertTrue(result.equivalent)
        self.assertEqual(result.policy_source, "review-2026-42")
        self.assertEqual(result.legacy.policy_source, "review-2026-42")
        self.assertEqual(result.event.policy_source, "review-2026-42")

    def test_explicit_flags_report_caller_policy(self):
        result = compare_string("<root />", forbid_dtd=True)

        self.assertTrue(result.equivalent)
        self.assertEqual(result.policy_source, "caller")

    def test_simulated_protection_rejection_matches(self):
        def deny(event, tag):
            if event == "start" and tag == "item":
                raise EntitiesForbidden("a", "value", None, None, None, None)

        policy = ProtectionPolicy(source="review-2026-43", deny=deny)
        result = compare_string("<root><item>one</item></root>", policy=policy)

        self.assertTrue(result.rejected)
        self.assertTrue(result.rejection_matches)
        self.assertTrue(result.equivalent)
        self.assertFalse(result.comparable)
        self.assertIsNone(result.output)
        self.assertIsNone(result.legacy.output)
        self.assertIsNone(result.event.output)
        self.assertEqual(result.legacy.error_type, "EntitiesForbidden")
        self.assertEqual(result.legacy.error_type, result.event.error_type)
        self.assertEqual(result.legacy.error_message, result.event.error_message)
        self.assertEqual(
            result.legacy.error_repr,
            "EntitiesForbidden(name='a', system_id=None, public_id=None)",
        )
        self.assertEqual(result.policy_source, "review-2026-43")

    def test_event_filter_keeps_corresponding_events(self):
        result = compare_string("<root><item>one</item></root>", events=("end",))

        self.assertTrue(result.equivalent)
        self.assertEqual(result.legacy.events, (("end", "item"), ("end", "root")))
        self.assertEqual(result.legacy.events, result.event.events)

    def test_json_report_keeps_policy_source_output_and_events(self):
        result = compare_string("<root><item>one</item></root>", policy_source="review-2026-44")
        report = json.loads(result.to_json())

        self.assertEqual(report["selected"], "legacy")
        self.assertEqual(report["policy_source"], "review-2026-44")
        self.assertEqual(report["legacy"]["output"], "<root><item>one</item></root>")
        self.assertEqual(
            report["event"]["events"],
            [
                ["start", "root"],
                ["start", "item"],
                ["end", "item"],
                ["end", "root"],
            ],
        )


if __name__ == "__main__":
    unittest.main()
