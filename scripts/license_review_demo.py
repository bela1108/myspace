#!/usr/bin/env python3
"""Build the canonical offline license-review fixture and run the interface.

The worked scenario keeps the data deliberately minimal, exactly as specified:

* one shared, ordinary small CFB stream (identical bytes in the published
  release and in the new version);
* one explicit owner approval from the independently-owned storage;
* a genuine relocation topology: the original directory location is vacated
  and the stream reappears under IndependentVault/Moved.

It writes, into the output directory (default: the repository review_demo/
directory):

* published_report_v1.cfb   -- the explicitly published release CFB;
* new_report_v2.cfb          -- the new version with the moved stream;
* review_bundle.json         -- release/path/ownership/approval input;
* review_report.json          -- full machine-readable review explanation;
* licensed_sources.json      -- ONLY the provenance sources with a license;
* review_report.txt           -- human-readable Chinese review report.

Run:  python scripts/license_review_demo.py [--out DIR]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from olefile.cfb_writer import CfbNode, write_cfb  # noqa: E402
from olefile.license_review import (  # noqa: E402
    BUNDLE_SCHEMA_VERSION,
    SCHEMA_VERSION,
    render_text,
    review_bundle,
)

PUBLISHED_RELEASE = "report-2026.01"
NEW_RELEASE = "report-2026.02"
ORIGINAL_PATH = "Reports/Shared/SharedNote"
APPROVAL_ID = "APPROVAL-032"
PUBLISHER_OWNER = "owner-report-publisher"
INDIE_OWNER = "owner-indie-vault"

# One shared normal small stream (well below the 4096-byte mini-stream cutoff).
SHARED_STREAM = (
    b"MYSPACE-CFB-SHARED-STREAM-032 | "
    b"one normal small stream shared by the published report and the new version"
)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_demo(out_dir: Path) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    stream_hash = sha256_hex(SHARED_STREAM)

    published_cfb = write_cfb(
        out_dir / "published_report_v1.cfb",
        [
            CfbNode.storage(
                "Reports",
                [
                    CfbNode.storage(
                        "Shared",
                        [CfbNode.stream("SharedNote", SHARED_STREAM)],
                    )
                ],
            )
        ],
    )

    new_cfb = write_cfb(
        out_dir / "new_report_v2.cfb",
        [
            # The original Reports/Shared/ directory slot is gone; Reports
            # itself still carries an unrelated changelog stream.
            CfbNode.storage(
                "Reports",
                [CfbNode.stream("Changelog", b"report-2026.02 changelog: stream moved")],
            ),
            # The stream was genuinely relocated into an independently owned
            # storage subtree.
            CfbNode.storage(
                "IndependentVault",
                [
                    CfbNode.storage(
                        "Moved",
                        [CfbNode.stream("SharedNote", SHARED_STREAM)],
                    )
                ],
            ),
        ],
    )

    bundle = {
        "schema": BUNDLE_SCHEMA_VERSION,
        "description": (
            "Canonical offline review: published report report-2026.01 licenses "
            "Reports/Shared/SharedNote; report-2026.02 genuinely moves the same "
            "small stream into independently owned IndependentVault; one explicit "
            "owner approval authorizes the follow."
        ),
        "published": {
            "release": PUBLISHED_RELEASE,
            "artifact": published_cfb.name,
            "original_path": ORIGINAL_PATH,
            "content_sha256": stream_hash,
            "owner": PUBLISHER_OWNER,
            "license": {
                "id": "PUBLISHED-REPORT-LICENSE-032",
                "permission": "use",
                "scope": "Use the identified CFB stream content in downstream reports.",
            },
        },
        "targets": [
            {
                "release": NEW_RELEASE,
                "artifact": new_cfb.name,
                "label": "new version where the stream was moved into another storage",
            }
        ],
        "ownership": [
            {"storage": "Reports", "owner": PUBLISHER_OWNER},
            {"storage": "IndependentVault", "owner": INDIE_OWNER},
        ],
        "approvals": [
            {
                "approval_id": APPROVAL_ID,
                "decision": "approved",
                "owner": INDIE_OWNER,
                "storage": "IndependentVault",
                "published_release": PUBLISHED_RELEASE,
                "source_path": ORIGINAL_PATH,
                "content_sha256": stream_hash,
                "target_release": NEW_RELEASE,
                "scope": ["use"],
                "issued_at": "2026-12-01T10:00:00+08:00",
                "note": (
                    "IndependentVault 的归属 owner 明确批准：发布版 report-2026.01 中 "
                    "Reports/Shared/SharedNote 这一共享小流迁入本独立 storage，"
                    "许可随内容与目录锚点迁移到新出处。"
                ),
            }
        ],
        "options": {"now": "2026-12-02T09:00:00+08:00"},
    }

    (out_dir / "review_bundle.json").write_text(
        json.dumps(bundle, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    report = review_bundle(bundle, base_dir=out_dir)
    (out_dir / "review_report.json").write_text(
        json.dumps(report.to_dict(), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    licensed_payload = {
        "schema": SCHEMA_VERSION,
        "bundle_schema": BUNDLE_SCHEMA_VERSION,
        "published_release": report.published_release,
        "original_path": report.original_path,
        "licensed_sha256": report.licensed_sha256,
        "count": len(report.licensed_sources),
        "licensed_sources": [source.to_dict() for source in report.licensed_sources],
    }
    (out_dir / "licensed_sources.json").write_text(
        json.dumps(licensed_payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    (out_dir / "review_report.txt").write_text(render_text(report), encoding="utf-8")

    return bundle


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out",
        default=str(REPO_ROOT / "review_demo"),
        help="output directory for fixtures and review artifacts",
    )
    args = parser.parse_args(argv)
    out_dir = Path(args.out).expanduser().resolve()
    bundle = build_demo(out_dir)

    print("Demo review artifacts written to: %s" % out_dir)
    print("Shared stream sha256: %s" % bundle["published"]["content_sha256"])
    report = review_bundle(bundle, base_dir=out_dir)
    print(report.verdict)
    print("Licensed provenance sources (licensed_sources.json):")
    for source in report.licensed_sources:
        print(
            "  - [%s/%s] %s!%s owner=%s approval=%s"
            % (
                source.context,
                source.release or "-",
                source.artifact_name,
                source.path,
                source.owner or "未登记",
                source.approval_id or "published grant",
            )
        )
    if report.unlicensed_sources:
        print("Unlicensed sources excluded: %d" % len(report.unlicensed_sources))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
