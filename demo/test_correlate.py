#!/usr/bin/env python3
"""Regression tests for the controlled two-source correlation demo."""

import os
import unittest

from demo.correlate import (
    CONFIRM_LINK,
    CONFIRM_UPPER,
    UNCONFIRMED,
    run,
)
from demo.make_demo_pcaps import main as build_pcaps


HERE = os.path.dirname(__file__)
ETH_PATH = os.path.join(HERE, "captures", "physical_eth.pcap")
SLL_PATH = os.path.join(HERE, "captures", "virtual_ap_sll.pcap")


class CorrelationTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        build_pcaps()
        cls.results = run(ETH_PATH, SLL_PATH)

    def test_three_pairs_and_two_independent_provenance_records(self):
        self.assertEqual(3, len(self.results))
        for result in self.results:
            sources = [item["source"] for item in result["provenance"]]
            self.assertEqual(
                ["physical_eth.pcap", "virtual_ap_sll.pcap"], sources)

    def test_pair_zero_is_link_layer_only_weak_confirmation(self):
        result = self.results[0]
        self.assertEqual(CONFIRM_LINK, result["verdict"])
        self.assertIn("link-source-address",
                      "".join(result["matched_visible_fields"]))
        sll = result["provenance"][1]
        self.assertIsNone(sll["upper_view"])
        self.assertTrue(sll["protocol_decode_error"])

    def test_pair_one_is_strong_upper_layer_confirmation(self):
        result = self.results[1]
        self.assertEqual(CONFIRM_UPPER, result["verdict"])
        self.assertEqual(result["provenance"][0]["upper_view"],
                         result["provenance"][1]["upper_view"])
        decoders = {item["source"]: item["upper_decoder"]
                    for item in result["provenance"]}
        self.assertEqual("pypcapfile protocol layer",
                         decoders["physical_eth.pcap"])
        self.assertIn("controlled SLL payload handoff",
                      decoders["virtual_ap_sll.pcap"])

    def test_pair_two_remains_separate_with_explicit_reasons(self):
        result = self.results[2]
        self.assertEqual(UNCONFIRMED, result["verdict"])
        self.assertTrue(result["blocking_reasons"])
        self.assertIn("disagree", "".join(result["blocking_reasons"]))

    def test_timestamps_are_preserved_but_not_used_as_match_fields(self):
        for result in self.results:
            timestamps = [item["timestamp"] for item in result["provenance"]]
            self.assertEqual(2, len(set(timestamps)))
            for field in result["matched_visible_fields"]:
                self.assertNotIn("timestamp", field)


if __name__ == "__main__":
    unittest.main()
