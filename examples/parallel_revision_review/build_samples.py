#!/usr/bin/env python
"""Generate the two local STIX parallel-revision review samples."""

from __future__ import annotations

import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from stix2.review import build_approval, review_submission  # noqa: E402


SAMPLE_DIR = Path(__file__).resolve().parent

INCIDENT_ID = "incident--11111111-1111-4111-8111-111111111111"
ACTOR_ID = "threat-actor--22222222-2222-4222-8222-222222222222"
RELATIONSHIP_ID = "relationship--33333333-3333-4333-8333-333333333333"
APPROVAL_ID = "approval--44444444-4444-4444-8444-444444444444"

CREATED = "2026-11-01T08:00:00.000Z"
RELATIONSHIP_CREATED = "2026-11-02T08:00:00.000Z"
BASE_MODIFIED = "2026-11-10T08:00:00.000Z"
LEFT_MODIFIED = "2026-11-20T09:00:00.000Z"
RIGHT_MODIFIED = "2026-11-20T09:05:00.000Z"
UPSTREAM_MODIFIED = "2026-11-20T12:00:00.000Z"
APPROVED_AT = "2026-11-10T09:00:00.000Z"


def bundle(bundle_id, objects):
    return {
        "type": "bundle",
        "id": bundle_id,
        "objects": objects,
    }


def sample_objects():
    incident = {
        "type": "incident",
        "spec_version": "2.1",
        "id": INCIDENT_ID,
        "created": CREATED,
        "modified": BASE_MODIFIED,
        "name": "Case IR-2026-0042",
        "description": "Initial case summary.",
        "confidence": 40,
        "labels": ["investigation", "priority:high"],
        "external_references": [
            {
                "source_name": "case-system",
                "external_id": "IR-2026-0042",
            },
        ],
    }
    actor = {
        "type": "threat-actor",
        "spec_version": "2.1",
        "id": ACTOR_ID,
        "created": CREATED,
        "modified": BASE_MODIFIED,
        "name": "Blue Lantern Cluster",
        "threat_actor_types": ["crime-syndicate"],
        "roles": ["director"],
        "sophistication": "advanced",
        "resource_level": "team",
        "primary_motivation": "financial-gain",
    }
    relationship = {
        "type": "relationship",
        "spec_version": "2.1",
        "id": RELATIONSHIP_ID,
        "created": RELATIONSHIP_CREATED,
        "modified": BASE_MODIFIED,
        "relationship_type": "targets",
        "source_ref": INCIDENT_ID,
        "target_ref": ACTOR_ID,
        "description": "Approved link: incident attributed to the cluster.",
        "confidence": 70,
        "labels": ["approved-link"],
    }
    return incident, actor, relationship


def common_package():
    incident, actor, relationship = sample_objects()
    left_incident = dict(
        incident,
        modified=LEFT_MODIFIED,
        description=(
            "Initial case summary. Scope expanded to EU assets after the "
            "second intrusion report."
        ),
    )
    right_incident = dict(
        incident,
        modified=RIGHT_MODIFIED,
        confidence=85,
    )
    approval = build_approval(
        relationship,
        approved_by="governance.analyst.a",
        approved_at=APPROVED_AT,
        approval_id=APPROVAL_ID,
    )

    base = bundle(
        "bundle--00000000-0000-4000-8000-000000000001",
        [incident, actor, relationship],
    )
    left = bundle(
        "bundle--00000000-0000-4000-8000-000000000002",
        [left_incident, actor, relationship],
    )
    right = bundle(
        "bundle--00000000-0000-4000-8000-000000000003",
        [right_incident, actor, relationship],
    )
    return base, left, right, approval


def auto_merge_package():
    base, left, right, approval = common_package()
    return {
        "description": (
            "Two groups edit different incident fields; the approved "
            "relationship version is unchanged. Expected: automatic merge."
        ),
        "base": base,
        "left": left,
        "right": right,
        "approvals": [approval],
    }


def resign_required_package():
    base, left, right, approval = common_package()
    _, _, relationship_v1 = sample_objects()
    relationship_v2 = dict(
        relationship_v1,
        modified=UPSTREAM_MODIFIED,
        description=(
            "Approved link: incident attributed to the cluster; additional "
            "infrastructure corroborated."
        ),
        confidence=75,
    )
    upstream = bundle(
        "bundle--00000000-0000-4000-8000-000000000004",
        [relationship_v2],
    )
    return {
        "description": (
            "Two groups edit different incident fields while the approved "
            "relationship is replaced upstream. Expected: incident merge "
            "succeeds, but the old approval cannot migrate."
        ),
        "base": base,
        "left": left,
        "right": right,
        "upstream": upstream,
        "approvals": [approval],
    }


def write_sample(name, package):
    output_dir = SAMPLE_DIR / name
    output_dir.mkdir(parents=True, exist_ok=True)

    with (output_dir / "submission.json").open("w", encoding="utf-8") as handle:
        json.dump(package, handle, indent=2, ensure_ascii=False)
        handle.write("\n")

    result = review_submission(package)
    with (output_dir / "review.json").open("w", encoding="utf-8") as handle:
        json.dump(result.to_dict(), handle, indent=2, ensure_ascii=False)
        handle.write("\n")

    if result.merged_bundle is not None:
        with (output_dir / "merged_bundle.json").open("w", encoding="utf-8") as handle:
            json.dump(result.merged_bundle, handle, indent=2, ensure_ascii=False)
            handle.write("\n")

    print("%s: %s / merge=%s / approvals=%s" % (
        name, result.status, result.merge_status, result.approval_status,
    ))


def main():
    write_sample("auto_merge", auto_merge_package())
    write_sample("resign_required", resign_required_package())


if __name__ == "__main__":
    main()
