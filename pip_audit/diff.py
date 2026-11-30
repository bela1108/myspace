"""
Public helpers for reconciling two `pip-audit` observations.

See `pip_audit._diff` for the full input schema and attribution rules.
"""

from pip_audit._diff import (
    Advisory,
    AffectedRange,
    DiffReport,
    PackageRecord,
    ReconciliationError,
    RenameDeclaration,
    ServiceStatus,
    Snapshot,
    SnapshotError,
    diff_snapshots,
    load_snapshot,
    reconcile,
)

__all__ = [
    "Advisory",
    "AffectedRange",
    "DiffReport",
    "PackageRecord",
    "ReconciliationError",
    "RenameDeclaration",
    "ServiceStatus",
    "Snapshot",
    "SnapshotError",
    "diff_snapshots",
    "load_snapshot",
    "reconcile",
]


if __name__ == "__main__":
    from pip_audit._diff import main

    raise SystemExit(main())
