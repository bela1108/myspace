import base64
import copy
import os
import unittest
import warnings

import LnkParse3
from LnkParse3.share_report import audit_lnks
from LnkParse3.share_report import build_share_report


SAMPLE_DIR = os.path.join(os.path.dirname(__file__), "samples")


def load_document(name):
    with open(os.path.join(SAMPLE_DIR, name), "rb") as handle:
        indata = base64.b64decode(handle.read())
    lnk = LnkParse3.lnk_file(indata=indata)
    return lnk.get_json(True)


class TestShareReport(unittest.TestCase):
    def setUp(self):
        warnings.simplefilter("ignore", category=UserWarning)

    def test_network_sample_confirms_share_name_and_suffix_by_field(self):
        document = load_document("network_info")
        report = build_share_report(document)

        self.assertEqual(len(report["share_names"]), 1)
        share = report["share_names"][0]
        self.assertEqual(share["share_name"], r"\\10.0.0.150\LMmetal")
        self.assertEqual(
            [entry["field"] for entry in share["evidence"]],
            ["link_info.location_info.net_name"],
        )

        suffix_fields = [entry["field"] for entry in report["relative_segments"]]
        self.assertIn("link_info.common_path_suffix", suffix_fields)
        suffix = next(
            entry
            for entry in report["relative_segments"]
            if entry["field"] == "link_info.common_path_suffix"
        )
        self.assertTrue(suffix["value"].startswith("A - LM METAL LIFT"))

    def test_server_name_in_tracker_of_local_link_is_not_evidence(self):
        document = load_document("sample16")
        report = build_share_report(document)

        self.assertEqual(report["share_names"], [])
        self.assertEqual(report["relative_segments"], [])
        self.assertEqual(report["unconfirmed"], [])

    def test_obfuscated_command_line_arguments_are_not_evidence(self):
        document = load_document("padded_cli_arguments")
        report = build_share_report(document)

        self.assertEqual(report["share_names"], [])
        self.assertEqual(report["unconfirmed"], [])

    def test_same_share_fragment_keeps_two_field_locations(self):
        document = load_document("network_info")
        fragment = r"\\10.0.0.150\LMmetal"
        document.setdefault("target", {})["items"] = [
            {
                "class": "Network location",
                "location": fragment,
            }
        ]

        report = build_share_report(document)
        share = next(item for item in report["share_names"] if item["share_name"] == fragment)
        fields = [entry["field"] for entry in share["evidence"]]
        self.assertEqual(
            fields,
            [
                "link_info.location_info.net_name",
                "target.items[0].location",
            ],
        )
        for entry in share["evidence"]:
            self.assertEqual(entry["value"], fragment)

    def test_server_like_text_is_unconfirmed_with_field_location(self):
        document = load_document("network_info")
        document["data"] = {
            "command_line_arguments": r"echo \\10.0.0.150\share-notes > nul",
        }

        report = build_share_report(document)
        self.assertEqual(len(report["unconfirmed"]), 1)
        finding = report["unconfirmed"][0]
        self.assertEqual(finding["token"], r"\\10.0.0.150")
        self.assertEqual(finding["field"], "data.command_line_arguments")
        # The structured net_name stays the only confirmed source.
        confirmed = report["share_names"][0]["evidence"]
        self.assertEqual(
            [entry["field"] for entry in confirmed],
            ["link_info.location_info.net_name"],
        )

    def test_unrelated_server_name_in_text_is_ignored(self):
        document = load_document("network_info")
        document["data"] = {
            "command_line_arguments": r"echo \\other-host\share > nul",
        }

        report = build_share_report(document)
        self.assertEqual(report["unconfirmed"], [])

    def test_long_unc_share_name_is_confirmed(self):
        document = {
            "link_info": {
                "location": "Network",
                "location_info": {"net_name": r"\\?\UNC\fileserver\company"},
            },
            "data": {
                "command_line_arguments": r"\\fileserver\company\run.cmd",
            },
        }

        report = build_share_report(document)
        share = report["share_names"][0]
        self.assertEqual(share["share_name"], r"\\?\UNC\fileserver\company")
        self.assertEqual(
            share["evidence"][0]["field"],
            "link_info.location_info.net_name",
        )
        self.assertEqual(report["unconfirmed"][0]["field"], "data.command_line_arguments")

    def test_audit_reads_existing_samples_without_mutating_documents(self):
        documents = [(name, load_document(name)) for name in sorted(os.listdir(SAMPLE_DIR))]
        snapshots = copy.deepcopy(documents)

        report = audit_lnks(documents)

        self.assertEqual(list(report), ["network_info"])
        self.assertEqual(documents, snapshots)


if __name__ == "__main__":
    unittest.main()
