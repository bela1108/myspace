#!/usr/bin/env python3
"""End-to-end demonstration of resolution-preserving evidence intervals.

The forensic workflow exports FAT, POSIX and host file times to a unified ISO
representation. Displayed fractional digits must not be read as the source
precision: a FAT record is quantized to 2 second steps while a POSIX
nanosecond record carries 1 nanosecond resolution.

This script builds one 2 second FAT record and one nanosecond POSIX record
(plus a host FILETIME record), wraps them as TimeEvidence, exports the evidence
envelopes to a JSON file, reads them back and compares the intervals. The
report points out that the two intervals overlap; the padded trailing digits
of a unified ISO export are format inflation and must not be used to assign
event responsibility.

Run with: .venv/bin/python evidence_overlap_demo.py
"""

import json
import os
import sys
import tempfile

# The script lives at the repository root and imports the local package.
# pylint: disable=wrong-import-position
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from dfdatetime import evidence  # noqa: E402
from dfdatetime import fat_date_time  # noqa: E402
from dfdatetime import filetime  # noqa: E402
from dfdatetime import posix_time  # noqa: E402
from dfdatetime import serializer  # noqa: E402

# 2024-03-15 09:30:06 UTC encoded as a FAT 32-bit date/time value. The FAT
# time field stores seconds in 2-second intervals, so seconds value 3 encodes
# 06 seconds and the record covers the [09:30:06, 09:30:08) bin.
FAT_RAW_VALUE = 1271093359
FAT_ANCHOR_NS = 1710495006000000000
FAT_INTERVAL_END_NS = FAT_ANCHOR_NS + 2_000_000_000

POSIX_NS_STRING = "2024-03-15 09:30:07.250000000"
POSIX_ANCHOR_NS = 1710495007250000000

FILETIME_STRING = "2024-03-15 09:30:07.500000"


def BuildRecords():
    """Builds the FAT (2s), POSIX (1ns) and host FILETIME evidence records."""
    fat = fat_date_time.FATDateTime(fat_date_time=FAT_RAW_VALUE)
    fat_evidence = evidence.TimeEvidence.FromDateTimeValues(
        fat, source="FAT", rounding_direction=evidence.ROUND_DOWN
    )

    posix = posix_time.PosixTimeInNanoseconds()
    posix.CopyFromDateTimeString(POSIX_NS_STRING)
    posix_evidence = evidence.TimeEvidence.FromDateTimeValues(
        posix, source="POSIX_NANOSECOND", rounding_direction=evidence.ROUND_DOWN
    )

    host_file_time = filetime.Filetime()
    host_file_time.CopyFromDateTimeString(FILETIME_STRING)
    host_evidence = evidence.TimeEvidence.FromDateTimeValues(
        host_file_time,
        source="HOST_FILETIME",
        rounding_direction=evidence.ROUND_DOWN,
    )

    return fat_evidence, posix_evidence, host_evidence


def ExportAndReadBack(records):
    """Exports records to a temporary JSON file and reads them back."""
    envelopes = [record.ToSerializableDict() for record in records]
    json_text = json.dumps(envelopes, ensure_ascii=False, indent=2)

    temporary_file = tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", prefix="dfdatetime-evidence-", delete=False
    )
    temporary_path = temporary_file.name
    try:
        temporary_file.write(json_text)
        temporary_file.close()
        with open(temporary_path, "r", encoding="utf-8") as file_object:
            loaded_envelopes = json.load(file_object)
    finally:
        try:
            os.unlink(temporary_path)
        except OSError:
            pass

    return [
        evidence.EvidenceSerializer.ConvertDictToEvidence(envelope)
        for envelope in loaded_envelopes
    ]


def ReadLegacyRecord():
    """Reads a plain pre-evidence serializer record as pending evidence."""
    legacy_dict = serializer.Serializer.ConvertDateTimeValuesToJSON(
        fat_date_time.FATDateTime(fat_date_time=FAT_RAW_VALUE)
    )
    return evidence.EvidenceSerializer.ConvertDictToEvidence(legacy_dict)


def main():
    """Runs the export/read-back overlap scenario and asserts the outcome."""
    records = BuildRecords()
    fat_loaded, posix_loaded, host_loaded = ExportAndReadBack(records)

    print("== Exported FAT evidence envelope ==")
    print(json.dumps(fat_loaded.ToSerializableDict(), ensure_ascii=False, indent=2))
    print()

    report = evidence.build_overlap_report(fat_loaded, posix_loaded)
    report_text = report.ToText()
    print(report_text)
    print()

    comparison = report.comparison
    assert comparison.relation == evidence.RELATION_OVERLAP, comparison.relation
    assert comparison.overlap is True
    assert "OVERLAP" in report_text
    assert "重叠" in report_text
    assert "格式补齐" in report_text

    assert fat_loaded.precision == "2s"
    assert fat_loaded.rounding_direction == evidence.ROUND_DOWN
    assert fat_loaded.status == evidence.STATUS_VERIFIED
    assert fat_loaded.interval.start_ns == FAT_ANCHOR_NS
    assert fat_loaded.interval.end_ns == FAT_INTERVAL_END_NS
    assert posix_loaded.precision == "1ns"
    assert posix_loaded.interval.start_ns == POSIX_ANCHOR_NS
    assert fat_loaded.interval.contains_nanoseconds(POSIX_ANCHOR_NS) is True

    host_comparison = fat_loaded.compare(host_loaded)
    assert (
        host_comparison.relation == evidence.RELATION_OVERLAP
    ), host_comparison.relation

    legacy = ReadLegacyRecord()
    print("== Legacy serialized record read as pending verification ==")
    print(f"status={legacy.status} pending={legacy.is_pending_verification}")
    print(f"interval={legacy.interval.ToSerializableDict()}")

    gated_comparison = legacy.compare(posix_loaded)
    geometric_comparison = evidence.compare_intervals(legacy, posix_loaded)
    provisional_comparison = legacy.compare(posix_loaded, require_verification=False)
    print(f"Default comparison (verification gate): {gated_comparison.relation}")
    print(f"Conservative geometric comparison: {geometric_comparison.relation}")
    print(
        "Provisional comparison without gate: "
        f"{provisional_comparison.relation} conclusive="
        f"{provisional_comparison.conclusive}"
    )

    assert legacy.is_pending_verification
    assert legacy.status == evidence.STATUS_PENDING_VERIFICATION
    assert gated_comparison.relation == evidence.RELATION_UNKNOWN
    assert gated_comparison.pending is True
    assert geometric_comparison.relation == evidence.RELATION_OVERLAP
    assert provisional_comparison.relation == evidence.RELATION_OVERLAP
    assert provisional_comparison.conclusive is False
    print()

    naive_gap_nanoseconds = POSIX_ANCHOR_NS - FAT_ANCHOR_NS
    print("== Naive digit comparison contrast ==")
    print(
        f"Exact anchor difference is {naive_gap_nanoseconds} ns "
        "(1.25 seconds). Treating the padded ISO tails as exact moments "
        "would force an ordering, but the 2 second FAT bin overlaps the "
        "nanosecond record, so the tails cannot assign event responsibility."
    )
    print(
        "SCENARIO_OK: the 2 second record and the nanosecond record survive "
        "export/read-back and are reported as overlapping."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
