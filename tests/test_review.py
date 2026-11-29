# -*- coding: utf-8 -*-
import io
import json
import os
import tempfile
import unittest

from Registry import Registry
from Registry import Review


SECRET = "UNAUTHORIZED_SECRET_CONTENT"
NEIGHBOR = "NEIGHBORING_VALUE_MUST_NOT_BE_COPIED"


class FakeValue(object):
    def __init__(self, name, value, value_type):
        self._name = name
        self._value = value
        self._value_type = value_type

    def value(self):
        return self._value

    def value_type_str(self):
        return self._value_type


class ProtectedValue(object):
    def value(self):
        raise AssertionError(SECRET)


class FakeKey(object):
    def __init__(self, path, value):
        self._path = path
        self._value = value

    def path(self):
        return self._path

    def value(self, name):
        if name != "CompanyName":
            raise Registry.RegistryValueNotFoundException(self._path + " : " + name)
        return self._value

    def values(self):
        raise AssertionError(NEIGHBOR)


class BlankFieldReviewTest(unittest.TestCase):
    def setUp(self):
        self.blank_key = FakeKey(
            r"CMI\Vendor\Blank",
            FakeValue("CompanyName", "", "RegSZ"),
        )
        self.missing_key = FakeKey(
            r"CMI\Vendor\Missing",
            FakeValue("CompanyName", None, "RegSZ"),
        )
        self.protected_key = FakeKey(
            r"CMI\Vendor\Protected",
            ProtectedValue(),
        )

    def test_three_blank_entries_get_different_follow_up_actions(self):
        report = Review.ReviewReport()

        report.add(Review.review_blank_field(
            self.blank_key,
            "CompanyName",
            Review.COLLECTION_STATUS_COLLECTED,
            field_name="CompanyName",
        ))
        report.add(Review.review_blank_field(
            self.missing_key,
            "CompanyName",
            Review.COLLECTION_STATUS_NOT_COLLECTED,
            field_name="CompanyName",
        ))
        report.add(Review.review_blank_field(
            self.protected_key,
            "CompanyName",
            Review.COLLECTION_STATUS_SKIPPED,
            authorized=False,
            field_name="CompanyName",
        ))

        self.assertEqual(
            [entry.displayed_value for entry in report.entries],
            ["", "", ""],
        )
        self.assertEqual(
            [entry.status for entry in report.entries],
            [
                Review.BLANK_SOURCE,
                Review.NOT_COLLECTED,
                Review.AUTHORIZATION_SKIPPED,
            ],
        )
        self.assertEqual(
            [entry.action for entry in report.entries],
            ["accept_blank", "recollect", "review_authorization"],
        )
        self.assertEqual(
            [entry.location["key_path"] for entry in report.entries],
            [
                r"CMI\Vendor\Blank",
                r"CMI\Vendor\Missing",
                r"CMI\Vendor\Protected",
            ],
        )
        self.assertEqual(
            [entry.location["value_name"] for entry in report.entries],
            ["CompanyName", "CompanyName", "CompanyName"],
        )
        self.assertNotEqual(
            report.entries[0].instruction,
            report.entries[1].instruction,
        )
        self.assertNotEqual(
            report.entries[1].instruction,
            report.entries[2].instruction,
        )

    def test_handoff_json_records_locations_without_source_or_neighbor_values(self):
        report = Review.ReviewReport()
        report.add(Review.review_blank_field(
            self.blank_key,
            "CompanyName",
            Review.COLLECTION_STATUS_COLLECTED,
        ))
        report.add(Review.review_blank_field(
            self.missing_key,
            "CompanyName",
            Review.COLLECTION_STATUS_NOT_COLLECTED,
        ))
        report.add(Review.review_blank_field(
            self.protected_key,
            "CompanyName",
            Review.COLLECTION_STATUS_SKIPPED,
            authorized=False,
        ))

        temp_dir = tempfile.mkdtemp()
        handoff_path = os.path.join(temp_dir, "review-handoff.json")
        report.write_handoff(handoff_path)

        with io.open(handoff_path, encoding="utf-8") as handoff:
            serialized = handoff.read()

        payload = json.loads(serialized)
        self.assertEqual(len(payload["entries"]), 3)
        self.assertNotIn(SECRET, serialized)
        self.assertNotIn(NEIGHBOR, serialized)
        self.assertNotIn("None", serialized)

    def test_unauthorized_collected_value_is_rejected_without_reading_content(self):
        with self.assertRaises(ValueError) as context:
            Review.review_blank_field(
                self.protected_key,
                "CompanyName",
                Review.COLLECTION_STATUS_COLLECTED,
                authorized=False,
            )

        self.assertNotIn(SECRET, str(context.exception))

    def test_non_blank_collected_value_is_not_accepted_as_review_blank(self):
        key = FakeKey(
            r"CMI\Vendor\Populated",
            FakeValue("CompanyName", "Contoso", "RegSZ"),
        )

        with self.assertRaises(ValueError):
            Review.review_blank_field(
                key,
                "CompanyName",
                Review.COLLECTION_STATUS_COLLECTED,
            )

    def test_empty_binary_and_multi_string_values_are_blank_source(self):
        binary_key = FakeKey(
            r"CMI\Vendor\BlankBinary",
            FakeValue("CompanyName", b"", "RegBin"),
        )
        multi_key = FakeKey(
            r"CMI\Vendor\BlankMulti",
            FakeValue("CompanyName", [], "RegMultiSZ"),
        )

        binary_entry = Review.review_blank_field(
            binary_key,
            "CompanyName",
            Review.COLLECTION_STATUS_COLLECTED,
        )
        multi_entry = Review.review_blank_field(
            multi_key,
            "CompanyName",
            Review.COLLECTION_STATUS_COLLECTED,
        )

        self.assertEqual(binary_entry.status, Review.BLANK_SOURCE)
        self.assertEqual(multi_entry.status, Review.BLANK_SOURCE)


if __name__ == "__main__":
    unittest.main()
