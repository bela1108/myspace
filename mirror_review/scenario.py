"""Deterministic two-export scenario for the bbolt mirror review.

Story
-----
``prev_export.db`` is the earlier small library. It contains the bucket
``app/events`` with six event records.

``current_export.db`` is a rebuilt export:

- the entire ``events`` bucket was moved to the deeper path
  ``platform/audit/events``; its six records are byte-identical and only the
  physical page numbers/offsets changed;
- a *new* bucket also named ``events`` was added at ``legacy/events``. It shares
  some keys (and one identical record) with the old bucket but has a different
  identity, so it must stay an independent bucket;
- ``app/rollup`` was partially mirrored to ``ops/rollup`` (some records copied,
  one changed, one added), producing a partial-mirror unresolved relation;
- ``app/config`` and ``system`` are stable anchors with identical records.

The generator writes both bbolt files plus a ``scenario_manifest.json`` that
records the intended correspondence for cross-checking the review tool.
"""

from __future__ import annotations

import json
from pathlib import Path

from mirror_review.bbolt_writer import BucketNode, write_database

PREVIOUS_FILENAME = "prev_export.db"
CURRENT_FILENAME = "current_export.db"
MANIFEST_FILENAME = "scenario_manifest.json"

PREVIOUS_TXID = 17
CURRENT_TXID = 42


def _json(payload: dict) -> bytes:
    return json.dumps(payload, separators=(",", ":"), sort_keys=True, ensure_ascii=True).encode("utf-8")


# The six records of the bucket that is physically moved. The exact same byte
# values are reused in the rebuilt export at the new path.
MOVED_EVENTS: list[tuple[str, bytes]] = [
    ("evt-1001", _json({"id": "evt-1001", "type": "login", "user": "alice", "host": "edge-01", "ts": "2026-11-20T09:00:11Z"})),
    ("evt-1002", _json({"id": "evt-1002", "type": "upload", "user": "alice", "object": "docs/plan.pdf", "bytes": 2048, "ts": "2026-11-20T09:04:02Z"})),
    ("evt-1003", _json({"id": "evt-1003", "type": "logout", "user": "alice", "ts": "2026-11-20T09:10:47Z"})),
    ("evt-1004", _json({"id": "evt-1004", "type": "login", "user": "bob", "host": "edge-02", "ts": "2026-11-20T10:02:31Z"})),
    ("evt-1005", _json({"id": "evt-1005", "type": "download", "user": "bob", "object": "data/export.csv", "bytes": 4096, "ts": "2026-11-20T10:09:15Z"})),
    ("evt-1006", _json({"id": "evt-1006", "type": "logout", "user": "bob", "ts": "2026-11-20T10:15:03Z"})),
]

CONFIG_RECORDS: list[tuple[str, bytes]] = [
    ("theme", b"aurora"),
    ("retention_days", b"30"),
    ("feature_flags", b"beta=1;new-ui=0"),
]

SYSTEM_RECORDS: list[tuple[str, bytes]] = [
    ("build", b"prev-20261120-01"),
    ("schema_version", b"3"),
]

APP_SERVICE_RECORD: list[tuple[str, bytes]] = [("service", b"myspace-gateway")]

ROLLUP_PREV: list[tuple[str, bytes]] = [
    ("r-001", _json({"day": "2026-11-18", "events": 120})),
    ("r-002", _json({"day": "2026-11-19", "events": 132})),
    ("r-003", _json({"day": "2026-11-20", "events": 141})),
    ("r-004", _json({"day": "2026-11-21", "events": 98})),
]

# The newly added same-name ``legacy/events`` bucket: same keys for 1001/1003
# but different values, one copied record (evt-1002), plus brand-new keys.
DECOY_EVENTS: list[tuple[str, bytes]] = [
    ("evt-1001", _json({"id": "evt-1001", "type": "login", "user": "carol", "host": "legacy-09", "ts": "2026-12-05T08:00:00Z", "rebuilt": True})),
    ("evt-1002", MOVED_EVENTS[1][1]),
    ("evt-1003", _json({"id": "evt-1003", "type": "logout", "user": "carol", "ts": "2026-12-05T08:05:00Z"})),
    ("evt-2001", _json({"id": "evt-2001", "type": "login", "user": "dave", "host": "legacy-10", "ts": "2026-12-05T08:12:00Z"})),
    ("evt-2002", _json({"id": "evt-2002", "type": "logout", "user": "dave", "ts": "2026-12-05T08:20:00Z"})),
]

ROLLUP_CURRENT: list[tuple[str, bytes]] = [
    ("r-001", ROLLUP_PREV[0][1]),
    ("r-002", ROLLUP_PREV[1][1]),
    ("r-003", _json({"day": "2026-11-20", "events": 150})),
    ("r-009", _json({"day": "2026-11-22", "events": 77})),
]

POLICY_RECORDS: list[tuple[str, bytes]] = [
    ("p-001", b"retention=90d"),
    ("p-002", b"audit=full"),
]


def previous_tree() -> BucketNode:
    """The earlier small library: ``app/events`` still at its original path."""
    return BucketNode(
        name=None,
        buckets=[
            BucketNode(
                name="app",
                records=list(APP_SERVICE_RECORD),
                buckets=[
                    BucketNode(name="events", records=list(MOVED_EVENTS)),
                    BucketNode(name="config", records=list(CONFIG_RECORDS)),
                    BucketNode(name="rollup", records=list(ROLLUP_PREV)),
                ],
            ),
            BucketNode(name="system", records=list(SYSTEM_RECORDS)),
        ],
    )


def current_tree() -> BucketNode:
    """The rebuilt export: moved bucket at a deeper path plus a same-name decoy."""
    return BucketNode(
        name=None,
        buckets=[
            BucketNode(
                name="platform",
                records=[("region", b"cn-east")],
                buckets=[
                    BucketNode(
                        name="audit",
                        records=[("audit_mode", b"full")],
                        buckets=[
                            BucketNode(name="events", records=list(MOVED_EVENTS)),
                        ],
                    ),
                    BucketNode(name="policy", records=list(POLICY_RECORDS)),
                ],
            ),
            BucketNode(
                name="legacy",
                buckets=[
                    BucketNode(name="events", records=list(DECOY_EVENTS)),
                ],
            ),
            BucketNode(
                name="app",
                records=list(APP_SERVICE_RECORD),
                buckets=[
                    BucketNode(name="config", records=list(CONFIG_RECORDS)),
                ],
            ),
            BucketNode(
                name="ops",
                buckets=[
                    BucketNode(name="rollup", records=list(ROLLUP_CURRENT)),
                ],
            ),
            BucketNode(name="system", records=list(SYSTEM_RECORDS)),
        ],
    )


def _manifest(*, previous_image, current_image) -> dict:
    def layout(image) -> dict:
        return {"/".join(path): pgid for path, pgid in sorted(image.bucket_pgids.items())}

    return {
        "scenario": "bbolt mirror review: whole-bucket move plus independent same-name bucket",
        "page_size": previous_image.page_size,
        "exports": {
            "previous": {
                "file": PREVIOUS_FILENAME,
                "txid": PREVIOUS_TXID,
                "total_pages": previous_image.total_pages,
                "root_pgid": previous_image.root_pgid,
                "freelist_pgid": previous_image.freelist_pgid,
                "bucket_root_pgids": layout(previous_image),
            },
            "current": {
                "file": CURRENT_FILENAME,
                "txid": CURRENT_TXID,
                "total_pages": current_image.total_pages,
                "root_pgid": current_image.root_pgid,
                "freelist_pgid": current_image.freelist_pgid,
                "bucket_root_pgids": layout(current_image),
            },
        },
        "intended_relations": [
            {
                "id": "EXPECT-MOVE-1",
                "kind": "confirmed_bucket_move",
                "previous_path": ["app", "events"],
                "current_path": ["platform", "audit", "events"],
                "record_count": len(MOVED_EVENTS),
                "note": "Entire bucket relocated; every key/value byte identical; page ids changed.",
            },
            {
                "id": "EXPECT-DECOY-1",
                "kind": "unresolved_bucket_identity_conflict",
                "previous_path": ["app", "events"],
                "current_path": ["legacy", "events"],
                "signals": ["same_bucket_name", "partial_record_mirror", "same_key_divergent_values"],
                "disposition": "current_same_name_bucket_remains_independent",
            },
            {
                "id": "EXPECT-PARTIAL-1",
                "kind": "unresolved_partial_mirror",
                "previous_path": ["app", "rollup"],
                "current_path": ["ops", "rollup"],
                "shared_keys": ["r-001", "r-002"],
                "divergent_keys": ["r-003"],
                "current_only_keys": ["r-009"],
            },
            {
                "id": "EXPECT-ANCHOR-1",
                "kind": "confirmed_bucket_unchanged",
                "path": ["app", "config"],
                "record_count": len(CONFIG_RECORDS),
            },
            {
                "id": "EXPECT-ANCHOR-2",
                "kind": "confirmed_bucket_unchanged",
                "path": ["system"],
                "record_count": len(SYSTEM_RECORDS),
            },
        ],
    }


def generate_fixtures(output_dir: str | Path) -> dict:
    """Write both bbolt exports and the scenario manifest into ``output_dir``."""
    destination = Path(output_dir)
    destination.mkdir(parents=True, exist_ok=True)

    previous_image = write_database(
        previous_tree(), destination / PREVIOUS_FILENAME, txid=PREVIOUS_TXID
    )
    current_image = write_database(
        current_tree(), destination / CURRENT_FILENAME, txid=CURRENT_TXID
    )
    manifest = _manifest(previous_image=previous_image, current_image=current_image)
    (destination / MANIFEST_FILENAME).write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return manifest
