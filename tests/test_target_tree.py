# ruff: noqa: PT009, PTH118, PTH120, SLF001

import base64
import json
import os
import struct
import unittest
import warnings

import LnkParse3
from LnkParse3.hypotheses import HypothesisStore
from LnkParse3.lnk_targets import LnkTargets
from LnkParse3.report import Report
from LnkParse3.target_tree import TargetTree


TARGET_DIR = os.path.join(os.path.dirname(__file__), "samples")


def _root_folder():
    return struct.pack("<H", 20) + bytes([0x1F, 0x50]) + bytes(range(16))


def _volume_item():
    return struct.pack("<H", 20) + bytes([0x20, 0x00]) + bytes(range(16))


def _unknown_item():
    payload = b"HAX!"
    return struct.pack("<H", 2 + 1 + len(payload)) + bytes([0x99]) + payload


def _file_entry():
    name = b"a.txt\x00"
    data = bytes([0x32, 0x00]) + struct.pack("<I", 3) + bytes(4) + struct.pack("<H", 0x20) + name
    return struct.pack("<H", 2 + len(data)) + data


def _id_list():
    items = _root_folder() + _volume_item() + _unknown_item() + _file_entry() + b"\x00\x00"
    return struct.pack("<H", len(items)) + items


def _open_sample(name):
    with open(os.path.join(TARGET_DIR, name), "rb") as handle:
        return base64.b64decode(handle.read())


class TestTargetTree(unittest.TestCase):
    def setUp(self):
        warnings.simplefilter("ignore", category=UserWarning)

    def test_stable_indexes_include_unknown_placeholder(self):
        tree = TargetTree.from_id_list(_id_list())

        self.assertEqual([node.index for node in tree], [0, 1, 2, 3])
        self.assertEqual([node.item_index for node in tree], [0, 1, 2, 3])
        self.assertEqual([node.item_type for node in tree], [0x1F, 0x20, 0x99, 0x32])

        unknown = tree.get_node(2)
        self.assertEqual(unknown.class_name, "Unknown")
        self.assertFalse(unknown.known)
        self.assertEqual(unknown.raw, _unknown_item())
        self.assertEqual(unknown.offset, 2 + len(_root_folder()) + len(_volume_item()))
        self.assertEqual(tree.get_node(3).index, 3)

    def test_original_entry_can_be_traced_from_index(self):
        raw = _id_list()
        tree = TargetTree.from_id_list(raw)

        for node in tree:
            start = node.offset
            self.assertEqual(raw[start : start + node.size], node.raw)
            self.assertEqual(tree.original_bytes(node.index), node.raw)
            self.assertEqual(tree.trace(node.index)["raw_sha256"], node.raw_sha256)

    def test_unknown_target_list_keeps_placeholder_without_error(self):
        items = _root_folder() + _unknown_item() + b"\x00\x00"
        targets = LnkTargets(indata=struct.pack("<H", len(items)) + items)

        parsed = targets.as_list()
        self.assertEqual(parsed[1]["class"], "Unknown")
        self.assertEqual(parsed[1]["item_type"], 0x99)
        self.assertEqual(targets.as_indexed_list()[1]["index"], 1)

    def test_tree_roundtrip_needs_only_ordinary_nodes_and_unknown(self):
        tree = TargetTree.from_id_list(_id_list())
        exported = tree.to_list()

        restored = TargetTree.from_dict(exported)
        self.assertEqual(restored.to_list(), exported)
        self.assertEqual(restored.get_node(2).class_name, "Unknown")
        self.assertEqual(restored.get_node(2).raw, _unknown_item())

    def test_lnk_file_exposes_tree_without_changing_default_json(self):
        lnk = LnkParse3.lnk_file(indata=_open_sample("microsoft_example"))

        tree = lnk.target_tree
        self.assertEqual(len(tree), 4)
        self.assertEqual(tree.get_node(0).offset, lnk._target_index)

        default = lnk.get_json(True)
        self.assertNotIn("target_tree", default)
        self.assertNotIn("hypotheses", default)

        extended = lnk.get_json(True, include_target_tree=True, include_hypotheses=True)
        self.assertEqual(len(extended["target_tree"]), 4)
        self.assertEqual(extended["hypotheses"], [])

    def test_hypotheses_are_separate_deletable_and_reimportable(self):
        tree = TargetTree.from_id_list(_id_list())
        report = Report(target_tree=tree)
        original = {
            "id": "hyp-manual-1",
            "node_index": 2,
            "attribution": "USB volume from evidence bag B",
            "author": "investigator",
        }
        report.import_hypotheses([original])

        self.assertEqual(len(report["hypotheses"]), 1)
        self.assertEqual(len(report["target"]["tree"]), 4)
        self.assertNotIn("hypotheses", report["target"]["tree"][2])

        self.assertTrue(report.remove_hypothesis("hyp-manual-1"))
        self.assertEqual(report["hypotheses"], [])

        report.import_hypotheses(json.loads(json.dumps([original])))
        self.assertEqual(report["hypotheses"], [original])

    def test_store_reimport_does_not_duplicate_deleted_hypothesis(self):
        store = HypothesisStore()
        hypothesis_id = store.add(node_index=1, attribution="finance workstation")
        saved = store.as_list()

        self.assertTrue(store.remove(hypothesis_id))
        self.assertEqual(len(store), 0)

        store.import_(saved)
        store.import_(saved)
        self.assertEqual(len(store), 1)
        self.assertEqual(store[0].node_index, 1)

    def test_nested_report_roundtrip_and_legacy_items(self):
        lnk = LnkParse3.lnk_file(indata=_open_sample("sample"))
        self.assertEqual(lnk.target_tree.get_node(1).class_name, "Users files folder")
        self.assertEqual(len(lnk.target_tree.get_node(1).children), 1)

        lnk.add_hypothesis(node_index=2, attribution="delegated profile")
        report = lnk.export_report()
        restored = Report.from_json(report.to_json())
        self.assertEqual(restored.to_dict(), report.to_dict())
        self.assertEqual(len(restored["target"]["tree"][1]["children"]), 1)

        legacy = Report.from_dict(
            {
                "target": {
                    "items": [
                        {"class": "Root Folder", "sort_index": "My Computer"},
                        {"class": "Unknown", "size": 7, "item_type": 0x99},
                    ]
                },
                "manual_hypotheses": [{"id": "legacy-1", "node_index": 1, "attribution": "USB"}],
            }
        )
        self.assertEqual([node.index for node in legacy.nodes], [0, 1])
        self.assertEqual(legacy["target"]["tree"][0]["data"]["sort_index"], "My Computer")
        self.assertEqual(legacy["hypotheses"][0]["id"], "legacy-1")


if __name__ == "__main__":
    unittest.main()
