from __future__ import annotations

from io import BytesIO
from types import SimpleNamespace
from typing import TYPE_CHECKING

import pytest

from dissect.fat.c_exfat import c_exfat
from dissect.fat.c_fat import c_fat
from dissect.fat.fat import DirectoryEntry
from dissect.fat.migration import (
    AttributeComparisonStatus,
    FileAttribute,
    MigrationPolicy,
    compare_directory_entry_pair,
    compare_paired_directory_entries,
    pair_directory_entries,
)

if TYPE_CHECKING:
    from dissect.fat.migration import MigrationComparisonReport, PairedDirectoryEntries


def fat_entry(name: str, attributes: int) -> DirectoryEntry:
    fat_name = name.encode("ascii").ljust(11, b" ")
    return DirectoryEntry(
        SimpleNamespace(encoding="ibm437"),
        BytesIO(c_fat.Dirent(DIR_Name=fat_name, DIR_Attr=attributes).dumps()),
    )


def exfat_file(
    name: str,
    *,
    read_only: bool,
    hidden: bool,
    system: bool,
    directory: bool,
    archive: bool,
) -> c_exfat.FILE:
    metadata = c_exfat.FILE_DIRECTORY_ENTRY(
        attributes=c_exfat.ATTRIBUTES(
            read_only=read_only,
            hidden=hidden,
            system=system,
            directory=directory,
            archive=archive,
        )
    )
    stream = c_exfat.STREAM_DIRECTORY_ENTRY()
    filename = c_exfat.FILENAME_DIRECTORY_ENTRY(filename=name)
    return c_exfat.FILE(metadata=metadata, stream=stream, fn_entries=[filename])


def make_pairs() -> tuple[PairedDirectoryEntries, ...]:
    common_attributes = (
        c_fat.ATTR_READ_ONLY | c_fat.ATTR_HIDDEN | c_fat.ATTR_SYSTEM | c_fat.ATTR_VOLUME_ID | c_fat.ATTR_ARCHIVE
    )

    fat_entries = {
        "CONTROL": fat_entry("CONTROL", common_attributes),
        "CHANGED": fat_entry("CHANGED", common_attributes),
    }
    exfat_files = {
        "CONTROL": exfat_file("CONTROL", read_only=True, hidden=True, system=True, directory=False, archive=True),
        "CHANGED": exfat_file("CHANGED", read_only=False, hidden=True, system=True, directory=False, archive=True),
    }
    return pair_directory_entries(fat_entries, exfat_files)


def report_by_name(reports: tuple[MigrationComparisonReport, ...]) -> dict[str, MigrationComparisonReport]:
    return {report.name: report for report in reports}


def comparison_by_attribute(report: MigrationComparisonReport) -> dict[FileAttribute, object]:
    return {comparison.attribute: comparison for comparison in report.comparisons}


def test_explicit_same_name_pairs_keep_independent_attribute_snapshots() -> None:
    pairs = {pair.name: pair for pair in make_pairs()}
    control = pairs["CONTROL"]
    changed = pairs["CHANGED"]

    assert control.name == "CONTROL"
    assert changed.name == "CHANGED"
    assert control.fat.name == "CONTROL"
    assert control.exfat.name == "CONTROL"
    assert control.fat.values[FileAttribute.READ_ONLY].value is True
    assert control.exfat.values[FileAttribute.READ_ONLY].value is True
    assert changed.fat.values[FileAttribute.READ_ONLY].value is True
    assert changed.exfat.values[FileAttribute.READ_ONLY].value is False
    assert changed.fat.values[FileAttribute.HIDDEN].value is True
    assert changed.exfat.values[FileAttribute.HIDDEN].value is True
    assert changed.exfat.values[FileAttribute.VOLUME_ID].value is None
    assert changed.exfat.values[FileAttribute.VOLUME_ID].supported is False


def test_compare_pairs_separates_unsupported_format_attribute_from_approved_change() -> None:
    assert int(FileAttribute.READ_ONLY) == 0b00001
    assert int(FileAttribute.VOLUME_ID) == 0b01000

    reports = report_by_name(compare_paired_directory_entries(make_pairs()))
    control_report = reports["CONTROL"]
    changed_report = reports["CHANGED"]

    control = comparison_by_attribute(control_report)
    assert control[FileAttribute.VOLUME_ID].status is AttributeComparisonStatus.UNSUPPORTED
    assert control[FileAttribute.VOLUME_ID].target_supported is False
    assert control[FileAttribute.VOLUME_ID].target_value is None
    assert control[FileAttribute.VOLUME_ID].expected_target_value is None
    assert control_report.changed_attributes == ()
    assert control_report.unsupported_attributes == (FileAttribute.VOLUME_ID,)

    changed = comparison_by_attribute(changed_report)
    assert changed_report.changed_attributes == (FileAttribute.READ_ONLY,)
    assert changed_report.unsupported_attributes == (FileAttribute.VOLUME_ID,)
    assert changed[FileAttribute.READ_ONLY].status is AttributeComparisonStatus.CHANGED
    assert changed[FileAttribute.READ_ONLY].approved is True
    assert changed[FileAttribute.READ_ONLY].target_supported is True
    assert changed[FileAttribute.READ_ONLY].source_value is True
    assert changed[FileAttribute.READ_ONLY].target_value is False
    assert changed[FileAttribute.READ_ONLY].expected_target_value is True
    assert changed[FileAttribute.HIDDEN].status is AttributeComparisonStatus.MATCH
    assert changed[FileAttribute.VOLUME_ID].status is AttributeComparisonStatus.UNSUPPORTED


def test_undeclared_supported_attribute_is_not_reported_as_changed() -> None:
    pair = make_pairs()[1]
    report = compare_directory_entry_pair(
        pair,
        policy=MigrationPolicy(
            frozenset(
                {
                    FileAttribute.HIDDEN,
                    FileAttribute.SYSTEM,
                    FileAttribute.DIRECTORY,
                    FileAttribute.ARCHIVE,
                }
            )
        ),
    )
    comparisons = comparison_by_attribute(report)

    assert comparisons[FileAttribute.READ_ONLY].status is AttributeComparisonStatus.UNDECLARED
    assert comparisons[FileAttribute.READ_ONLY].target_value is None
    assert report.changed_attributes == ()
    assert report.undeclared_attributes == (FileAttribute.READ_ONLY,)


def test_pair_directory_entries_requires_complete_explicit_mapping() -> None:
    fat_entries = {"MATCH": fat_entry("MATCH", c_fat.ATTR_ARCHIVE)}
    exfat_files = {
        "OTHER": exfat_file("OTHER", read_only=False, hidden=False, system=False, directory=False, archive=True)
    }

    with pytest.raises(ValueError, match="same explicit file names"):
        pair_directory_entries(fat_entries, exfat_files)


def test_migration_policy_cannot_approve_unsupported_attribute() -> None:
    with pytest.raises(ValueError, match="unsupported exFAT attributes: VOLUME_ID"):
        MigrationPolicy(frozenset({FileAttribute.VOLUME_ID}))
