import datetime as dt

import pytest

import stix2
from stix2.forensics import (
    ENDPOINT_REVOKED, OUTSIDE_VALIDITY, RELATIONSHIP_MISSING_TIME,
    RELATIONSHIP_REVOKED, RESOLVED, UNBOUND, TemporalRelationshipView,
    daily_relationship_versions, relationship_at,
)


UTC = dt.timezone.utc
SOURCE_ID = "indicator--11111111-1111-4111-8111-111111111111"
TARGET_ID = "malware--22222222-2222-4222-8222-222222222222"
REL_ID = "relationship--33333333-3333-4333-8333-333333333333"


def at(day, hour=0):
    return dt.datetime(2024, 1, day, hour, tzinfo=UTC)


def revision(stix_id, obj_type, day, hour=0, **kwargs):
    result = {
        "type": obj_type,
        "id": stix_id,
        "created": "2024-01-01T00:00:00Z",
        "modified": at(day, hour).isoformat().replace("+00:00", "Z"),
    }
    result.update(kwargs)
    return result


def relationship(day, start_day, stop_day, **kwargs):
    result = revision(
        REL_ID, "relationship", day,
        source_ref=SOURCE_ID,
        target_ref=TARGET_ID,
        relationship_type="uses",
        start_time=at(start_day).isoformat().replace("+00:00", "Z"),
        stop_time=at(stop_day).isoformat().replace("+00:00", "Z"),
    )
    result.update(kwargs)
    return result


def endpoint_evidence():
    return [
        revision(SOURCE_ID, "indicator", 1, valid_from="2024-01-01T00:00:00Z"),
        revision(SOURCE_ID, "indicator", 3, valid_from="2024-01-03T00:00:00Z"),
        revision(TARGET_ID, "malware", 1),
        revision(TARGET_ID, "malware", 4),
    ]


def test_binds_endpoint_versions_on_half_open_boundaries():
    evidence = endpoint_evidence() + [relationship(1, 1, 8)]
    view = TemporalRelationshipView(evidence)

    before_source_revision = view.relationship_at(REL_ID, at(2))
    assert before_source_revision["status"] == RESOLVED
    assert before_source_revision["source_modified"] == at(1)
    assert before_source_revision["target_modified"] == at(1)

    at_source_revision = view.relationship_at(REL_ID, at(3))
    assert at_source_revision["source_modified"] == at(3)
    assert at_source_revision["target_modified"] == at(1)

    at_target_revision = view.relationship_at(REL_ID, at(4))
    assert at_target_revision["source_modified"] == at(3)
    assert at_target_revision["target_modified"] == at(4)

    # stop_time is an exclusive boundary.
    assert view.relationship_at(REL_ID, at(8))["status"] == OUTSIDE_VALIDITY


def test_endpoint_revocation_has_its_own_result():
    evidence = endpoint_evidence()
    evidence.append(
        revision(
            SOURCE_ID, "indicator", 5,
            revoked=True, valid_from="2024-01-05T00:00:00Z",
        ),
    )
    evidence.append(relationship(1, 1, 10))
    view = TemporalRelationshipView(evidence)

    assert view.relationship_at(REL_ID, at(4))["status"] == RESOLVED
    revoked = view.relationship_at(REL_ID, at(5))
    assert revoked["status"] == ENDPOINT_REVOKED
    assert revoked["source_status"] == ENDPOINT_REVOKED
    assert revoked["target_status"] == RESOLVED
    assert revoked["source"]["revoked"] is True
    assert revoked["issues"][0]["role"] == "source"


def test_relationship_without_time_has_its_own_result():
    rel = revision(
        REL_ID, "relationship", 1,
        source_ref=SOURCE_ID,
        target_ref=TARGET_ID,
        relationship_type="uses",
    )
    view = TemporalRelationshipView(endpoint_evidence() + [rel])

    missing_time = view.relationship_at(REL_ID, at(2))
    assert missing_time["status"] == RELATIONSHIP_MISSING_TIME
    assert missing_time["relationship_status"] == RELATIONSHIP_MISSING_TIME
    assert missing_time["source_status"] == RESOLVED
    assert missing_time["target_status"] == RESOLVED
    assert missing_time["version_combination"] is None


def test_uncovered_gap_is_not_bound_to_the_latest_revision():
    evidence = [
        revision(
            SOURCE_ID, "indicator", 1,
            valid_from="2024-01-01T00:00:00Z",
            valid_until="2024-01-03T00:00:00Z",
        ),
        # There is no evidence for the source between Jan 3 and Jan 5.
        revision(SOURCE_ID, "indicator", 5),
        revision(TARGET_ID, "malware", 1),
        relationship(1, 1, 10),
    ]
    view = TemporalRelationshipView(evidence)

    assert view.relationship_at(REL_ID, at(2))["status"] == RESOLVED
    gap = view.relationship_at(REL_ID, at(3))
    assert gap["status"] == UNBOUND
    assert gap["source_status"] == UNBOUND
    assert gap["source"] is None
    assert view.relationship_at(REL_ID, at(5))["status"] == RESOLVED
    assert view.relationship_at(REL_ID, at(5))["source_modified"] == at(5)


def test_mixed_old_and_new_relationship_revisions_day_by_day():
    evidence = endpoint_evidence() + [
        relationship(1, 1, 4),
        relationship(4, 4, 8),
    ]
    view = TemporalRelationshipView(evidence)

    days = view.timeline(REL_ID, dt.date(2024, 1, 1), dt.date(2024, 1, 8))
    assert [result["day"] for result in days] == [
        dt.date(2024, 1, day) for day in range(1, 9)
    ]

    combinations = [
        (
            result["relationship_modified"],
            result["source_modified"],
            result["target_modified"],
        )
        for result in days
    ]
    assert combinations == [
        (at(1), at(1), at(1)),
        (at(1), at(1), at(1)),
        (at(1), at(3), at(1)),
        (at(4), at(3), at(4)),
        (at(4), at(3), at(4)),
        (at(4), at(3), at(4)),
        (at(4), at(3), at(4)),
    ] + [(at(4), at(3), at(4))]

    compact = daily_relationship_versions(
        evidence, REL_ID, dt.date(2024, 1, 1), dt.date(2024, 1, 4),
    )
    assert compact[0]["version_combination"] == (
        SOURCE_ID, at(1), TARGET_ID, at(1),
    )
    assert compact[-1]["version_combination"] == (
        SOURCE_ID, at(3), TARGET_ID, at(4),
    )


def test_revoked_relationship_is_distinct_from_endpoint_revocation():
    evidence = endpoint_evidence() + [
        relationship(1, 1, 10),
        relationship(5, 1, 10, revoked=True),
    ]
    view = TemporalRelationshipView(evidence)

    assert view.relationship_at(REL_ID, at(4))["status"] == RESOLVED
    revoked = view.relationship_at(REL_ID, at(5))
    assert revoked["status"] == RELATIONSHIP_REVOKED
    assert revoked["source_status"] == RESOLVED


def test_memory_store_and_bundle_are_supported():
    pattern = "[file:hashes.md5 = 'd41d8cd98f00b204e9800998ecf8427e']"
    source_old = stix2.Indicator(
        id=SOURCE_ID,
        created=at(1), modified=at(1),
        pattern=pattern, pattern_type="stix",
        valid_from=at(1),
    )
    source_new = stix2.Indicator(
        id=SOURCE_ID,
        created=at(1), modified=at(3),
        pattern=pattern, pattern_type="stix",
        valid_from=at(3),
    )
    target_old = stix2.Malware(
        id=TARGET_ID, created=at(1), modified=at(1),
        name="target-old", is_family=False,
    )
    target_new = stix2.Malware(
        id=TARGET_ID, created=at(1), modified=at(4),
        name="target-new", is_family=False,
    )
    rel = stix2.Relationship(
        id=REL_ID, created=at(1), modified=at(1),
        source_ref=SOURCE_ID, target_ref=TARGET_ID,
        relationship_type="uses", start_time=at(1), stop_time=at(8),
    )
    evidence = [source_old, source_new, target_old, target_new, rel]
    store = stix2.MemoryStore(evidence)
    bundle = stix2.v21.Bundle(evidence)

    assert store.relationship_at(REL_ID, at(3))["source_modified"] == at(3)
    assert bundle_relationship_at(bundle) == at(3)
    assert relationship_at(evidence, REL_ID, at(3))["source_modified"] == at(3)


def bundle_relationship_at(bundle):
    return TemporalRelationshipView(bundle).relationship_at(
        REL_ID, at(3),
    )["source_modified"]


def test_status_and_key_aliases_work():
    view = TemporalRelationshipView(endpoint_evidence() + [relationship(1, 1, 8)])
    result = view.relationship_at(REL_ID, at(3))

    assert result["status"] == "ok"
    assert result.status == "resolved"
    assert result["source_version"] is result["source"]
    assert result["target_version"] is result["target"]
    assert result["relationship_version"] is result["relationship"]


@pytest.mark.parametrize(
    "when",
    [
        dt.date(2024, 1, 3),
        at(3),
        "2024-01-03",
        "2024-01-03T00:00:00Z",
    ],
)
def test_date_datetime_and_string_queries_agree(when):
    view = TemporalRelationshipView(endpoint_evidence() + [relationship(1, 1, 8)])
    assert view.relationship_at(REL_ID, when)["source_modified"] == at(3)
