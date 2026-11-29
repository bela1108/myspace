from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, IntEnum, unique
from types import MappingProxyType
from typing import TYPE_CHECKING

from dissect.fat.c_fat import c_fat

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping, Sequence

    from dissect.fat.c_exfat import c_exfat
    from dissect.fat.fat import DirectoryEntry, RootDirectory


@unique
class FileAttribute(IntEnum):
    READ_ONLY = c_fat.ATTR_READ_ONLY
    HIDDEN = c_fat.ATTR_HIDDEN
    SYSTEM = c_fat.ATTR_SYSTEM
    VOLUME_ID = c_fat.ATTR_VOLUME_ID
    DIRECTORY = c_fat.ATTR_DIRECTORY
    ARCHIVE = c_fat.ATTR_ARCHIVE


@unique
class AttributeComparisonStatus(Enum):
    MATCH = "match"
    CHANGED = "changed"
    UNDECLARED = "undeclared"
    UNSUPPORTED = "unsupported"


FAT_ATTRIBUTES = frozenset(FileAttribute)
EXFAT_SUPPORTED_ATTRIBUTES = frozenset(
    {
        FileAttribute.READ_ONLY,
        FileAttribute.HIDDEN,
        FileAttribute.SYSTEM,
        FileAttribute.DIRECTORY,
        FileAttribute.ARCHIVE,
    }
)


@dataclass(frozen=True, slots=True)
class AttributeValue:
    value: bool | None
    supported: bool


@dataclass(frozen=True, slots=True)
class FATDirectoryEntryAttributes:
    name: str
    values: Mapping[FileAttribute, AttributeValue]

    def __post_init__(self) -> None:
        object.__setattr__(self, "values", MappingProxyType(dict(self.values)))

    @classmethod
    def from_directory_entry(cls, entry: DirectoryEntry | RootDirectory) -> FATDirectoryEntryAttributes:
        values = {
            FileAttribute.READ_ONLY: AttributeValue(entry.is_readonly(), True),
            FileAttribute.HIDDEN: AttributeValue(entry.is_hidden(), True),
            FileAttribute.SYSTEM: AttributeValue(entry.is_system(), True),
            FileAttribute.VOLUME_ID: AttributeValue(entry.is_volume_id(), True),
            FileAttribute.DIRECTORY: AttributeValue(entry.is_directory(), True),
            FileAttribute.ARCHIVE: AttributeValue(entry.is_archive(), True),
        }
        return cls(entry.name, values)

    @classmethod
    def from_fat_directory_entry(cls, entry: DirectoryEntry | RootDirectory) -> FATDirectoryEntryAttributes:
        return cls.from_directory_entry(entry)


@dataclass(frozen=True, slots=True)
class ExFATDirectoryEntryAttributes:
    name: str
    values: Mapping[FileAttribute, AttributeValue]

    def __post_init__(self) -> None:
        object.__setattr__(self, "values", MappingProxyType(dict(self.values)))

    @classmethod
    def from_file(cls, name: str, entry: c_exfat.FILE) -> ExFATDirectoryEntryAttributes:
        attributes = entry.metadata.attributes
        values = {
            FileAttribute.READ_ONLY: AttributeValue(bool(attributes.read_only), True),
            FileAttribute.HIDDEN: AttributeValue(bool(attributes.hidden), True),
            FileAttribute.SYSTEM: AttributeValue(bool(attributes.system), True),
            FileAttribute.VOLUME_ID: AttributeValue(None, False),
            FileAttribute.DIRECTORY: AttributeValue(bool(attributes.directory), True),
            FileAttribute.ARCHIVE: AttributeValue(bool(attributes.archive), True),
        }
        return cls(name, values)

    @classmethod
    def from_exfat_file(cls, name: str, entry: c_exfat.FILE) -> ExFATDirectoryEntryAttributes:
        return cls.from_file(name, entry)


DirectoryEntryAttributes = FATDirectoryEntryAttributes | ExFATDirectoryEntryAttributes


@dataclass(frozen=True, slots=True)
class MigrationPolicy:
    converted_attributes: frozenset[FileAttribute]

    def __post_init__(self) -> None:
        unsupported = self.converted_attributes - EXFAT_SUPPORTED_ATTRIBUTES
        if unsupported:
            attributes = ", ".join(attribute.name for attribute in sorted(unsupported, key=lambda item: item.value))
            raise ValueError(f"Migration policy declares unsupported exFAT attributes: {attributes}")

    def declares(self, attribute: FileAttribute) -> bool:
        return attribute in self.converted_attributes


DEFAULT_FAT_TO_EXFAT_POLICY = MigrationPolicy(frozenset(EXFAT_SUPPORTED_ATTRIBUTES))


@dataclass(frozen=True, slots=True)
class PairedDirectoryEntries:
    name: str
    fat: FATDirectoryEntryAttributes
    exfat: ExFATDirectoryEntryAttributes

    @classmethod
    def from_directory_entries(
        cls, name: str, fat_entry: DirectoryEntry | RootDirectory, exfat_entry: c_exfat.FILE
    ) -> PairedDirectoryEntries:
        return cls(
            name,
            FATDirectoryEntryAttributes.from_fat_directory_entry(fat_entry),
            ExFATDirectoryEntryAttributes.from_exfat_file(name, exfat_entry),
        )


@dataclass(frozen=True, slots=True)
class AttributeComparison:
    attribute: FileAttribute
    source_value: bool
    target_value: bool | None
    expected_target_value: bool | None
    target_supported: bool
    approved: bool
    status: AttributeComparisonStatus


@dataclass(frozen=True, slots=True)
class MigrationComparisonReport:
    pair: PairedDirectoryEntries
    comparisons: tuple[AttributeComparison, ...]

    @property
    def name(self) -> str:
        return self.pair.name

    @property
    def changed_attributes(self) -> tuple[FileAttribute, ...]:
        return tuple(
            comparison.attribute
            for comparison in self.comparisons
            if comparison.status is AttributeComparisonStatus.CHANGED
        )

    @property
    def unsupported_attributes(self) -> tuple[FileAttribute, ...]:
        return tuple(
            comparison.attribute
            for comparison in self.comparisons
            if comparison.status is AttributeComparisonStatus.UNSUPPORTED
        )

    @property
    def undeclared_attributes(self) -> tuple[FileAttribute, ...]:
        return tuple(
            comparison.attribute
            for comparison in self.comparisons
            if comparison.status is AttributeComparisonStatus.UNDECLARED
        )


def pair_directory_entries(
    fat_entries: Mapping[str, DirectoryEntry | RootDirectory],
    exfat_files: Mapping[str, c_exfat.FILE],
) -> tuple[PairedDirectoryEntries, ...]:
    if tuple(sorted(fat_entries)) != tuple(sorted(exfat_files)):
        raise ValueError("FAT and exFAT mappings must contain the same explicit file names")

    return tuple(
        PairedDirectoryEntries.from_directory_entries(name, fat_entries[name], exfat_files[name])
        for name in sorted(fat_entries)
    )


def compare_directory_entry_pair(
    pair: PairedDirectoryEntries,
    policy: MigrationPolicy = DEFAULT_FAT_TO_EXFAT_POLICY,
) -> MigrationComparisonReport:
    comparisons = []
    for attribute, source in pair.fat.values.items():
        target = pair.exfat.values[attribute]
        approved = policy.declares(attribute)

        if not target.supported:
            status = AttributeComparisonStatus.UNSUPPORTED
            target_value = None
            expected_target_value = None
        elif not approved:
            status = AttributeComparisonStatus.UNDECLARED
            target_value = None
            expected_target_value = None
        else:
            target_value = target.value
            expected_target_value = source.value
            status = (
                AttributeComparisonStatus.MATCH
                if target_value == expected_target_value
                else AttributeComparisonStatus.CHANGED
            )

        comparisons.append(
            AttributeComparison(
                attribute=attribute,
                source_value=source.value,
                target_value=target_value,
                expected_target_value=expected_target_value,
                target_supported=target.supported,
                approved=approved,
                status=status,
            )
        )

    return MigrationComparisonReport(pair, tuple(comparisons))


def compare_paired_directory_entries(
    pairs: Sequence[PairedDirectoryEntries] | Iterable[PairedDirectoryEntries],
    policy: MigrationPolicy = DEFAULT_FAT_TO_EXFAT_POLICY,
) -> tuple[MigrationComparisonReport, ...]:
    return tuple(compare_directory_entry_pair(pair, policy) for pair in pairs)
