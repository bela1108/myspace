import struct
import unittest
from datetime import datetime
from datetime import timedelta
from datetime import timezone

from LnkParse3 import LnkSnapshot
from LnkParse3 import diff_snapshots


UTC = timezone.utc


def build_lnk(description, working_directory):
    header = bytearray(76)
    struct.pack_into("<I", header, 0, 76)
    header[4:20] = bytes.fromhex("0114020000000000c000000000000046")
    struct.pack_into("<I", header, 20, 0x94)
    struct.pack_into("<I", header, 24, 0x20)

    string_data = bytearray()
    for value in (description, working_directory):
        encoded = value.encode("utf-16le")
        string_data.extend(struct.pack("<H", len(value)))
        string_data.extend(encoded)

    return bytes(header + string_data)


def snapshot(snapshot_id, hour, description, working_directory, uncertainty_minutes=30):
    source_time = datetime(2026, 11, 29, hour, tzinfo=UTC)
    uncertainty = timedelta(minutes=uncertainty_minutes)
    return LnkSnapshot(
        snapshot_id=snapshot_id,
        data=build_lnk(description, working_directory),
        source_time=source_time,
        observed_range=(
            source_time - uncertainty,
            source_time + uncertainty,
        ),
    )


class TestLnkDiff(unittest.TestCase):
    def test_overlapping_change_ranges_confirm_changes_without_order(self):
        snapshots = [
            snapshot("s1", 9, "旧注释", "C:\\维护站A", 35),
            snapshot("s2", 10, "新注释", "C:\\维护站B", 35),
            snapshot("s3", 11, "新注释", "C:\\维护站B", 35),
        ]

        result = diff_snapshots(snapshots)

        self.assertEqual(result["snapshot_ids"], ["s1", "s2", "s3"])
        self.assertFalse(result["order_determinable"])
        self.assertEqual(
            [change["field"] for change in result["changes"]],
            [
                "description",
                "working_directory",
            ],
        )

        description_change, working_directory_change = result["changes"]
        self.assertEqual(description_change["previous_value"], "旧注释")
        self.assertEqual(description_change["current_value"], "新注释")
        self.assertEqual(description_change["change_type"], "string_change")
        self.assertEqual(working_directory_change["previous_value"], "C:\\维护站A")
        self.assertEqual(working_directory_change["current_value"], "C:\\维护站B")
        self.assertEqual(working_directory_change["change_type"], "string_change")
        self.assertEqual(
            description_change["time_range"],
            (
                datetime(2026, 11, 29, 9, tzinfo=UTC),
                datetime(2026, 11, 29, 10, tzinfo=UTC),
            ),
        )
        self.assertEqual(description_change["time_range"], working_directory_change["time_range"])
        self.assertEqual(
            description_change["source_times"]["previous"],
            datetime(2026, 11, 29, 9, tzinfo=UTC),
        )
        self.assertEqual(
            description_change["source_times"]["current"],
            datetime(2026, 11, 29, 10, tzinfo=UTC),
        )
        self.assertEqual(
            description_change["observed_ranges"]["previous"],
            (
                datetime(2026, 11, 29, 8, 25, tzinfo=UTC),
                datetime(2026, 11, 29, 9, 35, tzinfo=UTC),
            ),
        )
        self.assertFalse(description_change["order_determinable"])
        self.assertFalse(working_directory_change["order_determinable"])

    def test_non_overlapping_change_ranges_confirm_order(self):
        snapshots = [
            snapshot("s1", 9, "旧注释", "C:\\维护站A", 10),
            snapshot("s2", 10, "新注释", "C:\\维护站A", 10),
            snapshot("s3", 11, "新注释", "C:\\维护站B", 10),
        ]

        result = diff_snapshots(snapshots)

        self.assertTrue(result["order_determinable"])
        self.assertEqual(
            [change["field"] for change in result["changes"]],
            [
                "description",
                "working_directory",
            ],
        )
        self.assertTrue(all(change["order_determinable"] for change in result["changes"]))

    def test_snapshots_are_sorted_by_source_time(self):
        snapshots = [
            snapshot("s3", 11, "新注释", "C:\\维护站B"),
            snapshot("s1", 9, "旧注释", "C:\\维护站A"),
            snapshot("s2", 10, "旧注释", "C:\\维护站B"),
        ]

        result = diff_snapshots(snapshots)

        self.assertEqual(result["snapshot_ids"], ["s1", "s2", "s3"])
        self.assertEqual(result["changes"][0]["field"], "working_directory")


if __name__ == "__main__":
    unittest.main()
