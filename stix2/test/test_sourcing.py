import copy

from stix2.sourcing import evaluate_source_support


RECOMMENDATION_ID = "course-of-action--block-recommendation"
ORIGINAL_OBSERVATION_ID = "observed-data--original-sample"
INDEPENDENT_OBSERVATION_ID = "observed-data--independent-sample"
PENDING_OBSERVATION_ID = "observed-data--pending-sample"
CONTRADICTING_OBSERVATION_ID = "observed-data--contradicting-sample"


def _observed_data(object_id, first_observed, external_references=None, **kwargs):
    observed_data = {
        "type": "observed-data",
        "id": object_id,
        "created": "2026-12-01T00:00:00.000Z",
        "modified": "2026-12-01T00:00:00.000Z",
        "first_observed": first_observed,
        "last_observed": first_observed,
        "number_observed": 1,
        "object_refs": ["ipv4-addr--198-51-100-1"],
        "external_references": external_references or [],
    }
    observed_data.update(kwargs)
    return observed_data


def _relationship(object_id, source_ref, relationship_type, target_ref, modified):
    return {
        "type": "relationship",
        "id": object_id,
        "created": modified,
        "modified": modified,
        "source_ref": source_ref,
        "relationship_type": relationship_type,
        "target_ref": target_ref,
    }


def _build_objects():
    objects = [
        {
            "type": "course-of-action",
            "id": RECOMMENDATION_ID,
            "created": "2026-12-01T00:00:00.000Z",
            "modified": "2026-12-01T00:00:00.000Z",
            "name": "Block malicious infrastructure",
        },
        _observed_data(
            ORIGINAL_OBSERVATION_ID,
            "2026-12-01T08:00:00.000Z",
            [{
                "source_name": "Original Sensor",
                "external_id": "sample-A",
            }],
            extensions={
                "extension-definition--sourcing": {
                    "extension_type": "toplevel-property-extension",
                    "x_sampling_event_id": "sampling-event-A",
                },
            },
        ),
        _observed_data(
            INDEPENDENT_OBSERVATION_ID,
            "2026-12-02T09:00:00.000Z",
            [{
                "source_name": "Independent Sensor",
                "external_id": "sample-B",
            }],
            extensions={
                "extension-definition--sourcing": {
                    "extension_type": "toplevel-property-extension",
                    "x_sampling_event_id": "sampling-event-B",
                },
            },
        ),
        _observed_data(
            PENDING_OBSERVATION_ID,
            "2026-12-03T10:00:00.000Z",
            x_verification_status="pending",
        ),
        _observed_data(
            CONTRADICTING_OBSERVATION_ID,
            "2026-12-04T11:00:00.000Z",
            [{
                "source_name": "Independent Verifier",
                "external_id": "sample-C",
            }],
        ),
    ]

    for index in range(10):
        report_id = f"report--same-source-brief-{index + 1:02d}"
        objects.append({
            "type": "report",
            "id": report_id,
            "created": f"2026-12-01T{10 + index:02d}:00:00.000Z",
            "modified": f"2026-12-01T{10 + index:02d}:00:00.000Z",
            "name": f"Same-source brief {index + 1}",
            "published": f"2026-12-01T{10 + index:02d}:00:00.000Z",
            "object_refs": [ORIGINAL_OBSERVATION_ID],
            "external_references": [{
                "source_name": "Syndicated Feed",
                "external_id": f"brief-{index + 1:02d}",
            }],
        })
        objects.append(_relationship(
            f"relationship--brief-derivation-{index + 1:02d}",
            report_id,
            "derived-from",
            ORIGINAL_OBSERVATION_ID,
            f"2026-12-01T{10 + index:02d}:00:00.000Z",
        ))
        objects.append(_relationship(
            f"relationship--brief-support-{index + 1:02d}",
            RECOMMENDATION_ID,
            "supports",
            report_id,
            f"2026-12-01T{10 + index:02d}:00:00.000Z",
        ))

    objects.extend([
        _relationship(
            "relationship--independent-support",
            RECOMMENDATION_ID,
            "supports",
            INDEPENDENT_OBSERVATION_ID,
            "2026-12-02T12:00:00.000Z",
        ),
        _relationship(
            "relationship--pending-support",
            RECOMMENDATION_ID,
            "supports",
            PENDING_OBSERVATION_ID,
            "2026-12-03T12:00:00.000Z",
        ),
        _relationship(
            "relationship--contradicts",
            RECOMMENDATION_ID,
            "contradicts",
            CONTRADICTING_OBSERVATION_ID,
            "2026-12-04T12:00:00.000Z",
        ),
    ])

    return objects


def test_homogeneous_briefs_count_as_one_effective_source():
    result = evaluate_source_support(
        _build_objects(), RECOMMENDATION_ID,
        minimum_independent_sources=2,
    )

    assert result["total_evidence_references"] == 13
    assert result["effective_support_count"] == 2
    assert result["pending_source_count"] == 1
    assert result["contradicting_source_count"] == 1
    assert [
        source["sampling_event_id"]
        for source in result["effective_support"]
    ] == ["sampling-event-A", "sampling-event-B"]
    assert result["pending_sources"][0]["observed_data_ref"] == PENDING_OBSERVATION_ID
    assert result["contradicting_sources"][0]["observed_data_ref"] == \
        CONTRADICTING_OBSERVATION_ID
    assert result["reapproval_required"] is True
    assert result["submittable"] is False


def test_recommendation_is_submittable_without_independent_contradiction():
    objects = [
        obj for obj in _build_objects()
        if obj.get("id") not in {
            CONTRADICTING_OBSERVATION_ID,
            "relationship--contradicts",
        }
    ]

    result = evaluate_source_support(
        objects, RECOMMENDATION_ID, minimum_independent_sources=2,
    )

    assert result["effective_support_count"] == 2
    assert result["pending_source_count"] == 1
    assert result["reapproval_required"] is False
    assert result["submittable"] is True


def test_below_threshold_remains_non_submittable():
    objects = [
        obj for obj in _build_objects()
        if obj.get("id") not in {
            INDEPENDENT_OBSERVATION_ID,
            "relationship--independent-support",
            CONTRADICTING_OBSERVATION_ID,
            "relationship--contradicts",
        }
    ]

    result = evaluate_source_support(
        objects, RECOMMENDATION_ID, minimum_independent_sources=2,
    )

    assert result["total_evidence_references"] == 11
    assert result["effective_support_count"] == 1
    assert result["pending_source_count"] == 1
    assert result["submittable"] is False


def test_same_sampling_event_is_deduplicated_across_observed_data_objects():
    objects = [
        obj for obj in _build_objects()
        if obj.get("id") not in {
            INDEPENDENT_OBSERVATION_ID,
            "relationship--independent-support",
            PENDING_OBSERVATION_ID,
            "relationship--pending-support",
            CONTRADICTING_OBSERVATION_ID,
            "relationship--contradicts",
        }
    ]
    duplicate_observation = _observed_data(
        "observed-data--duplicate-sample-record",
        "2026-12-01T08:05:00.000Z",
        extensions={
            "extension-definition--sourcing": {
                "extension_type": "toplevel-property-extension",
                "x_sampling_event_id": "sampling-event-A",
            },
        },
    )
    objects.extend([
        duplicate_observation,
        _relationship(
            "relationship--duplicate-sample-support",
            RECOMMENDATION_ID,
            "supports",
            duplicate_observation["id"],
            "2026-12-01T13:00:00.000Z",
        ),
    ])

    result = evaluate_source_support(
        objects, RECOMMENDATION_ID, minimum_independent_sources=2,
    )

    assert result["total_evidence_references"] == 11
    assert result["effective_support_count"] == 1
    assert result["submittable"] is False


def test_correction_version_removes_previously_supported_observation():
    objects = _build_objects()
    corrected_observation = copy.deepcopy(next(
        obj for obj in objects if obj["id"] == INDEPENDENT_OBSERVATION_ID
    ))
    corrected_observation["modified"] = "2026-12-05T00:00:00.000Z"
    corrected_observation["external_references"].append({
        "source_name": "correction",
        "external_id": "correction-B",
        "effect": "contradicts",
    })
    objects.append(corrected_observation)

    result = evaluate_source_support(
        objects, RECOMMENDATION_ID, minimum_independent_sources=2,
    )

    assert result["effective_support_count"] == 1
    assert result["contradicting_source_count"] == 2
    assert result["reapproval_required"] is True
    assert result["submittable"] is False


def test_latest_version_replaces_older_evidence_and_relationship():
    objects = _build_objects()
    independent_observation = next(
        obj for obj in objects
        if obj["id"] == INDEPENDENT_OBSERVATION_ID
    )
    old_observation = copy.deepcopy(independent_observation)
    old_observation["modified"] = "2026-11-30T23:00:00.000Z"
    old_observation["x_verification_status"] = "pending"

    old_relationship = _relationship(
        "relationship--independent-support",
        RECOMMENDATION_ID,
        "supports",
        INDEPENDENT_OBSERVATION_ID,
        "2026-11-30T23:30:00.000Z",
    )
    objects.extend([old_observation, old_relationship])

    result = evaluate_source_support(
        objects, RECOMMENDATION_ID, minimum_independent_sources=2,
    )

    assert result["total_evidence_references"] == 13
    assert result["effective_support_count"] == 2
    assert result["pending_source_count"] == 1


def test_bundle_input_and_recomputable_support_set_are_stable():
    bundle = {
        "type": "bundle",
        "id": "bundle--sourcing-evaluation",
        "objects": _build_objects(),
    }

    first = evaluate_source_support(bundle, RECOMMENDATION_ID)
    second = evaluate_source_support(copy.deepcopy(bundle), RECOMMENDATION_ID)

    assert first == second
    assert first["support_branches"]
    assert all(
        branch["root_id"] in {
            ORIGINAL_OBSERVATION_ID,
            INDEPENDENT_OBSERVATION_ID,
            PENDING_OBSERVATION_ID,
            CONTRADICTING_OBSERVATION_ID,
        }
        for branch in first["support_branches"]
    )
