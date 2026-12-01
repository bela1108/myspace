import copy
import json
from pathlib import Path

import pytest

from stix2.review import (
    APPROVAL_RESIGN_REQUIRED,
    APPROVAL_VALID,
    MERGE_CLEAN,
    MERGE_CONFLICT,
    OVERALL_ACCEPTED,
    OVERALL_BLOCKED,
    OVERALL_REVIEW_REQUIRED,
    build_approval,
    review_parallel_revisions,
    review_submission,
    verify_approval,
)


SAMPLE_ROOT = Path(__file__).resolve().parents[2] / "examples" / "parallel_revision_review"
INCIDENT_ID = "incident--11111111-1111-4111-8111-111111111111"
RELATIONSHIP_ID = "relationship--33333333-3333-4333-8333-333333333333"


def load_package(name):
    with (SAMPLE_ROOT / name / "submission.json").open(encoding="utf-8") as handle:
        return json.load(handle)


def object_by_id(bundle, object_id):
    return next(obj for obj in bundle["objects"] if obj["id"] == object_id)


def test_non_conflicting_field_edits_are_merged_automatically():
    result = review_submission(load_package("auto_merge"))

    assert result.status == OVERALL_ACCEPTED
    assert result.merge_status == MERGE_CLEAN
    assert result.approval_status == APPROVAL_VALID
    assert result.conflicts == []

    merged_incident = object_by_id(result.merged_bundle, INCIDENT_ID)
    assert merged_incident["description"].endswith("second intrusion report.")
    assert merged_incident["confidence"] == 85
    assert merged_incident["modified"] == "2026-11-20T09:05:00.000001Z"

    merged_relationship = object_by_id(result.merged_bundle, RELATIONSHIP_ID)
    assert merged_relationship["modified"] == "2026-11-10T08:00:00.000Z"
    assert result.approvals_valid[0]["carried_forward"] is True


def test_superseded_relationship_approval_cannot_migrate():
    result = review_submission(load_package("resign_required"))

    assert result.status == OVERALL_REVIEW_REQUIRED
    assert result.merge_status == MERGE_CLEAN
    assert result.approval_status == APPROVAL_RESIGN_REQUIRED

    merged_incident = object_by_id(result.merged_bundle, INCIDENT_ID)
    assert merged_incident["description"].endswith("second intrusion report.")
    assert merged_incident["confidence"] == 85

    merged_relationship = object_by_id(result.merged_bundle, RELATIONSHIP_ID)
    assert merged_relationship["modified"] == "2026-11-20T12:00:00.000Z"
    assert merged_relationship["confidence"] == 75

    stale = result.approvals_resign_required[0]
    assert stale["reason"] == "relationship_version_superseded"
    assert stale["old_approval_migrated"] is False
    assert "旧审批无法迁移" in stale["message"]
    assert stale["approved_version"]["modified"] == "2026-11-10T08:00:00.000Z"
    assert stale["current_version"]["modified"] == "2026-11-20T12:00:00.000Z"

    assert result.required_actions == [{
        "action": "re_sign",
        "object_ref": RELATIONSHIP_ID,
        "object_type": "relationship",
        "old_approval_id": "approval--44444444-4444-4444-8444-444444444444",
        "reason": "relationship_version_superseded",
        "blocking": True,
        "message": stale["message"],
    }]
    assert result.approvals_valid == []


def test_same_field_different_edits_are_blocked():
    package = load_package("auto_merge")
    package = copy.deepcopy(package)
    object_by_id(package["right"], INCIDENT_ID)["description"] = "Right-side rewrite."

    result = review_submission(package)

    assert result.status == OVERALL_BLOCKED
    assert result.merge_status == MERGE_CONFLICT
    assert result.merged_bundle is None
    assert result.conflicts == [{
        "object_id": INCIDENT_ID,
        "type": "incident",
        "field": "description",
        "reason": "both_branches_changed_field_differently",
        "base": "Initial case summary.",
        "left": (
            "Initial case summary. Scope expanded to EU assets after the "
            "second intrusion report."
        ),
        "right": "Right-side rewrite.",
        "upstream": "Initial case summary.",
    }]


def test_identical_edits_are_safe_to_merge():
    package = load_package("auto_merge")
    package = copy.deepcopy(package)
    object_by_id(package["right"], INCIDENT_ID)["description"] = (
        object_by_id(package["left"], INCIDENT_ID)["description"]
    )

    result = review_submission(package)

    assert result.status == OVERALL_ACCEPTED
    assert object_by_id(result.merged_bundle, INCIDENT_ID)["description"] == (
        object_by_id(package["left"], INCIDENT_ID)["description"]
    )


def test_upstream_and_branch_collision_is_blocked():
    package = load_package("auto_merge")
    package = copy.deepcopy(package)
    upstream_incident = copy.deepcopy(object_by_id(package["base"], INCIDENT_ID))
    upstream_incident["modified"] = "2026-11-20T10:00:00.000Z"
    upstream_incident["description"] = "Upstream rewrite."
    package["upstream"] = {
        "type": "bundle",
        "id": "bundle--00000000-0000-4000-8000-000000000099",
        "objects": [upstream_incident],
    }

    result = review_submission(package)

    assert result.status == OVERALL_BLOCKED
    assert result.merge_status == MERGE_CONFLICT
    assert result.conflicts[0]["field"] == "description"
    assert result.conflicts[0]["reason"] == "upstream_and_branch_changed_field_differently"


def test_approval_is_bound_to_exact_relationship_version():
    package = load_package("resign_required")
    relationship_v1 = object_by_id(package["base"], RELATIONSHIP_ID)
    relationship_v2 = object_by_id(package["upstream"], RELATIONSHIP_ID)
    approval = build_approval(
        relationship_v1,
        approved_by="governance.analyst.a",
        approved_at="2026-11-10T09:00:00.000Z",
        approval_id="approval--44444444-4444-4444-8444-444444444444",
    )

    assert verify_approval(approval, relationship_v1)["valid"] is True
    verification = verify_approval(approval, relationship_v2)
    assert verification["valid"] is False
    assert verification["reason"] == "modified_mismatch"


def test_branch_edit_to_relationship_version_requires_resign():
    package = load_package("auto_merge")
    package = copy.deepcopy(package)
    right_relationship = object_by_id(package["right"], RELATIONSHIP_ID)
    right_relationship["modified"] = "2026-11-20T10:00:00.000Z"
    right_relationship["confidence"] = 80

    result = review_submission(package)

    assert result.status == OVERALL_REVIEW_REQUIRED
    assert result.merge_status == MERGE_CLEAN
    assert result.approval_status == APPROVAL_RESIGN_REQUIRED
    assert object_by_id(result.merged_bundle, RELATIONSHIP_ID)["confidence"] == 80
    assert result.approvals_resign_required[0]["reason"] == (
        "relationship_version_superseded"
    )


def test_added_object_can_be_reviewed():
    package = load_package("auto_merge")
    package = copy.deepcopy(package)
    added = {
        "type": "note",
        "spec_version": "2.1",
        "id": "note--66666666-6666-4666-8666-666666666666",
        "created": "2026-11-21T08:00:00.000Z",
        "modified": "2026-11-21T08:00:00.000Z",
        "content": "Added by the left reviewer.",
        "object_refs": [INCIDENT_ID],
    }
    package["left"]["objects"].append(added)

    result = review_submission(package)

    assert result.status == OVERALL_ACCEPTED
    assert object_by_id(result.merged_bundle, added["id"])["content"] == added["content"]


def test_invalid_stix_object_is_rejected():
    package = load_package("auto_merge")
    package = copy.deepcopy(package)
    object_by_id(package["left"], INCIDENT_ID)["id"] = "not-a-stix-id"

    with pytest.raises(ValueError, match="invalid STIX object"):
        review_submission(package)
