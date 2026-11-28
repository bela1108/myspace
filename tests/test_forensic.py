import base64
import json
import unittest
import warnings
from contextlib import redirect_stdout
from io import StringIO

import LnkParse3
from LnkParse3.forensic import CONSISTENT
from LnkParse3.forensic import ForensicView
from LnkParse3.forensic import INSUFFICIENT_EVIDENCE


def sample(name):
    with open(f"tests/samples/{name}", "rb") as handle:
        return base64.b64decode(handle.read())


class TestForensicView(unittest.TestCase):
    def setUp(self):
        warnings.simplefilter("ignore", category=UserWarning)

    def test_known_folder_redirect_is_consistent_and_preserves_fields(self):
        view = ForensicView(sample("sample17"))

        self.assertEqual(view.status, CONSISTENT)
        self.assertEqual(view.known_folder_name, "Downloads")
        self.assertEqual(view.known_folder_id, "374DE290-123F-4565-9164-39C4925E467B")
        self.assertEqual(view.volume["label"], "OS")
        self.assertEqual(view.volume["serial_number"], "0x92bda1da")
        self.assertEqual(view.volume["volume_identifier"], "374DE290-123F-4565-9164-39C4925E467B")
        self.assertEqual(view.display_path, "C:\\Users\\Asus-PC\\Downloads")

        redirect = view.as_dict()["redirect"]
        self.assertEqual(redirect["folder_id"], "374DE290-123F-4565-9164-39C4925E467B")
        self.assertEqual(redirect["folder_name"], "Downloads")
        self.assertEqual(redirect["status"], CONSISTENT)

    def test_known_and_special_folder_identifiers_corroborate(self):
        view = ForensicView(sample("sample13"))

        self.assertEqual(view.known_folder_name, "System")
        self.assertEqual(view.special_folder_name, "System")
        self.assertEqual(view.status, CONSISTENT)

        interpretation = view.select("known_folder")
        checks = {check["check"]: check["status"] for check in interpretation.checks}
        self.assertEqual(checks["folder_identifier"], "corroborated")
        self.assertEqual(checks["redirect_offset"], "resolved")
        self.assertEqual(checks["display_path"], "corroborated")

    def test_selected_interpretation_can_be_traced_back_to_fields(self):
        view = ForensicView(sample("sample17"))
        view.select("known_folder")

        trace = view.trace()
        self.assertEqual(trace[0]["kind"], "interpretation")
        self.assertTrue(
            any(
                step.get("path") == "extra.KNOWN_FOLDER_LOCATION_BLOCK.known_folder_id"
                for step in trace
            )
        )
        self.assertTrue(
            any(step.get("path") == "link_info.location_info.volume_label" for step in trace)
        )

        source = next(
            step
            for step in trace
            if step.get("path") == "extra.KNOWN_FOLDER_LOCATION_BLOCK.known_folder_id"
        )
        self.assertEqual(view.resolve(source["path"]), source["value"])
        self.assertIsNotNone(source["offset"])

        view.select("known_folder")
        self.assertEqual(view.step_back()["step"], 1)
        self.assertEqual(view.step_back()["step"], 2)
        self.assertEqual(view.step_to(0)["kind"], "interpretation")

    def test_path_without_corroboration_is_insufficient(self):
        view = ForensicView(sample("broken_link_info"))

        self.assertEqual(view.status, INSUFFICIENT_EVIDENCE)
        self.assertFalse(view.consistent)
        self.assertFalse(view.sufficient_evidence)

    def test_unknown_folder_identifier_is_insufficient(self):
        indata = sample("sample17")
        guid = bytes.fromhex("90e24d373f126545916439c4925e467b")
        position = indata.rindex(guid)
        modified = indata[:position] + bytes(16) + indata[position + 16 :]

        view = ForensicView(modified)

        self.assertEqual(view.known_folder_name, None)
        self.assertEqual(view.status, INSUFFICIENT_EVIDENCE)
        self.assertEqual(view.redirect["status"], INSUFFICIENT_EVIDENCE)

    def test_unresolved_redirect_offset_is_insufficient(self):
        indata = sample("sample17")
        guid = bytes.fromhex("90e24d373f126545916439c4925e467b")
        offset_position = indata.rindex(guid) + 16
        modified = indata[:offset_position] + b"\xff\xff\xff\xff" + indata[offset_position + 4 :]

        view = ForensicView(modified)

        self.assertFalse(view.redirect["offset_resolved"])
        self.assertEqual(view.status, INSUFFICIENT_EVIDENCE)

    def test_bytes_and_lnkfile_entry_points(self):
        indata = sample("sample17")

        from_bytes = LnkParse3.forensic_view(indata)
        from_lnk = LnkParse3.lnk_file(indata=indata)

        self.assertEqual(from_bytes.status, from_lnk.forensic_view().status)
        self.assertEqual(from_lnk.get_forensic_view().display_path, from_lnk.forensic.display_path)

    def test_forensic_json_is_serializable(self):
        lnk = LnkParse3.lnk_file(indata=sample("sample17"))
        stream = StringIO()
        with redirect_stdout(stream):
            lnk.print_forensic_json()

        output = json.loads(stream.getvalue())
        self.assertEqual(output["status"], CONSISTENT)
        self.assertEqual(output["redirect"]["folder_name"], "Downloads")


if __name__ == "__main__":
    unittest.main()
