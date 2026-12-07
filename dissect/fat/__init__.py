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
from dissect.fat.lineage import (
    Boundary,
    BoundaryKind,
    LineageRecord,
    LineageReport,
    LineageStatus,
    Observation,
    compare_lineage,
)

__all__ = [
    "FATFS",
    "BadClusterError",
    "Boundary",
    "BoundaryKind",
    "EmptyDirectoryError",
    "Error",
    "ExFAT",
    "FileNotFoundError",
    "FreeClusterError",
    "InvalidBPB",
    "InvalidDirectoryError",
    "InvalidHeaderMagic",
    "LastEmptyDirectoryError",
    "LineageRecord",
    "LineageReport",
    "LineageStatus",
    "NotADirectoryError",
    "Observation",
    "compare_lineage",
]
