from __future__ import annotations

from dissect.fat.exceptions import (
    BadClusterError,
    EmptyDirectoryError,
    Error,
    FileNotFoundError,
    FreeClusterError,
    InvalidBPB,
    InvalidDirectoryError,
    InvalidHeaderMagic,
    LastEmptyDirectoryError,
    NotADirectoryError,
)
from dissect.fat.exfat import ExFAT
from dissect.fat.fat import FATFS
from dissect.fat.names import (
    ComparisonBasis,
    NameCandidate,
    NameGroup,
    NameIndex,
    NameKind,
    NameQueryResult,
    RawName,
    UpcaseTable,
    VolumeNameRules,
    compare_names,
    group_names,
    query_names,
)

__all__ = [
    "FATFS",
    "BadClusterError",
    "ComparisonBasis",
    "EmptyDirectoryError",
    "Error",
    "ExFAT",
    "FileNotFoundError",
    "FreeClusterError",
    "InvalidBPB",
    "InvalidDirectoryError",
    "InvalidHeaderMagic",
    "LastEmptyDirectoryError",
    "NameCandidate",
    "NameGroup",
    "NameIndex",
    "NameKind",
    "NameQueryResult",
    "NotADirectoryError",
    "RawName",
    "UpcaseTable",
    "VolumeNameRules",
    "compare_names",
    "group_names",
    "query_names",
]
