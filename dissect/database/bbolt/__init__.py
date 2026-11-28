from __future__ import annotations

from dissect.database.bbolt.bbolt import Bbolt
from dissect.database.bbolt.bucket import (
    BucketCollection,
    BucketEntry,
    BucketInfo,
    BucketPath,
    DiffError,
    PageRef,
    SnapshotInfo,
    build_bucket_tree,
    flatten_buckets,
    verify_page_ref,
)
from dissect.database.bbolt.diff import (
    BucketDiff,
    Candidate,
    ComparisonBasis,
    DiffCollection,
    DiffStatus,
    GraphEdge,
    GraphPath,
    SnapshotDiff,
    bucket_diff,
    bucket_diff_snapshots,
    compare,
    diff_snapshots,
    snapshot_diff,
)

BoltDB = Bbolt
"""Alias Bbolt to BoltDB."""

__all__ = [
    "Bbolt",
    "BoltDB",
    "BucketCollection",
    "BucketDiff",
    "BucketEntry",
    "BucketInfo",
    "BucketPath",
    "Candidate",
    "ComparisonBasis",
    "DiffCollection",
    "DiffError",
    "DiffStatus",
    "GraphEdge",
    "GraphPath",
    "PageRef",
    "SnapshotDiff",
    "SnapshotInfo",
    "bucket_diff",
    "bucket_diff_snapshots",
    "build_bucket_tree",
    "compare",
    "diff_snapshots",
    "flatten_buckets",
    "snapshot_diff",
    "verify_page_ref",
]
