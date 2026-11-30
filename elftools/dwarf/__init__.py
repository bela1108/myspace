"""DWARF parsing helpers.

The line-table evidence index is optional; importing this package does not
read any section until the caller asks for it.
"""

from typing import Any

__all__ = [
    "APPROVALS_SCHEMA",
    "INDEX_SCHEMA",
    "ORIGINAL_PATHS_SCHEMA",
    "SCHEMA_VERSION",
    "ApprovalStore",
    "ArchiveCandidate",
    "ArchiveIdentity",
    "ArchiveStatus",
    "EntrySource",
    "EvidenceIndexBundle",
    "EvidenceResolution",
    "IndexConflict",
    "LineFileEvidence",
    "LineRowEvidence",
    "LineTableIndex",
    "LineTableSource",
    "MappingApproval",
    "OriginalPath",
    "PathStatus",
    "build_line_table_index",
    "build_line_table_index_from_sources",
]


def __getattr__(name: str) -> Any:
    """Lazily expose line-index symbols without importing them for ``-m``."""

    if name in __all__:
        from . import lineindex
        return getattr(lineindex, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
