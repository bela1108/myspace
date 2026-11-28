from __future__ import annotations

from dissect.fat.evidence import (
    CollectionRange,
    ContentCoverage,
    ContentGap,
    DirectoryEvidence,
    DirectoryGap,
    EvidenceReport,
    FileEvidence,
    FileRange,
    ImageSegment,
    SegmentedImage,
    analyze_evidence,
)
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

__all__ = [
    "FATFS",
    "BadClusterError",
    "CollectionRange",
    "ContentCoverage",
    "ContentGap",
    "DirectoryEvidence",
    "DirectoryGap",
    "EmptyDirectoryError",
    "Error",
    "EvidenceReport",
    "ExFAT",
    "FileEvidence",
    "FileNotFoundError",
    "FileRange",
    "FreeClusterError",
    "ImageSegment",
    "InvalidBPB",
    "InvalidDirectoryError",
    "InvalidHeaderMagic",
    "LastEmptyDirectoryError",
    "NotADirectoryError",
    "SegmentedImage",
    "analyze_evidence",
]
