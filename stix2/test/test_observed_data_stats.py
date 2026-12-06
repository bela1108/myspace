import stix2
from stix2.datastore.memory import MemoryStore
from stix2.observed_data_stats import (
    internal_asset_audit,
    public_observed_data_counts,
)


WEEK_START = "2026-12-07T00:00:00Z"
ORG_A = "identity--00000000-0000-4000-8000-000000000001"
ORG_B = "identity--00000000-0000-4000-8000-000000000002"
OBSERVED_DATA_A = "observed-data--00000000-0000-4000-8000-000000000001"
OBSERVED_DATA_B = "observed-data--00000000-0000-4000-8000-000000000002"
ASSET_ONE = "x-asset--00000000-0000-4000-8000-000000000001"
ASSET_TWO = "x-asset--00000000-0000-4000-8000-000000000002"


def _identity(stix_version, identity_id, name):
    kwargs = {
        "id": identity_id,
        "name": name,
        "identity_class": "organization",
        "created": "2026-12-01T00:00:00Z",
        "modified": "2026-12-01T00:00:00Z",
    }
    if stix_version == "2.1":
        return stix2.v21.Identity(**kwargs)
    return stix2.v20.Identity(**kwargs)


def _v20_bundle(restricted_asset_id):
    organizations = [
        _identity("2.0", ORG_A, "Org A"),
        _identity("2.0", ORG_B, "Org B"),
    ]
    observed_data = [
        stix2.v20.ObservedData(
            id=OBSERVED_DATA_A,
            created_by_ref=ORG_A,
            created="2026-12-08T00:00:00Z",
            modified="2026-12-08T00:00:00Z",
            first_observed="2026-12-08T00:00:00Z",
            last_observed="2026-12-08T00:00:00Z",
            number_observed=1,
            objects={
                "0": {"type": "file", "name": "one"},
                "1": {"type": "file", "name": "two"},
            },
        ),
        stix2.v20.ObservedData(
            id=OBSERVED_DATA_B,
            created_by_ref=ORG_B,
            created="2026-12-09T00:00:00Z",
            modified="2026-12-09T00:00:00Z",
            first_observed="2026-12-09T00:00:00Z",
            last_observed="2026-12-09T00:00:00Z",
            number_observed=1,
            objects={
                "0": {"type": "file", "name": "other"},
            },
        ),
    ]
    relationship = stix2.v20.Relationship(
        source_ref=OBSERVED_DATA_A,
        relationship_type="x-asset",
        target_ref=restricted_asset_id,
        created="2026-12-08T00:00:00Z",
        modified="2026-12-08T00:00:00Z",
        allow_custom=True,
    )
    return stix2.v20.Bundle(
        organizations + observed_data + [relationship],
        allow_custom=True,
    )


def _v21_bundle(restricted_asset_id):
    organizations = [
        _identity("2.1", ORG_A, "Org A"),
        _identity("2.1", ORG_B, "Org B"),
    ]
    observed_data = [
        stix2.v21.ObservedData(
            id=OBSERVED_DATA_A,
            created_by_ref=ORG_A,
            created="2026-12-08T00:00:00Z",
            modified="2026-12-08T00:00:00Z",
            first_observed="2026-12-08T00:00:00Z",
            last_observed="2026-12-08T00:00:00Z",
            number_observed=1,
            object_refs=[
                "file--00000000-0000-4000-8000-000000000001",
                "file--00000000-0000-4000-8000-000000000002",
                "file--00000000-0000-4000-8000-000000000001",
            ],
        ),
        stix2.v21.ObservedData(
            id=OBSERVED_DATA_B,
            created_by_ref=ORG_B,
            created="2026-12-09T00:00:00Z",
            modified="2026-12-09T00:00:00Z",
            first_observed="2026-12-09T00:00:00Z",
            last_observed="2026-12-09T00:00:00Z",
            number_observed=1,
            object_refs=[
                "file--00000000-0000-4000-8000-000000000003",
            ],
        ),
    ]
    relationship = stix2.v21.Relationship(
        source_ref=restricted_asset_id,
        relationship_type="x-observed-on",
        target_ref=OBSERVED_DATA_A,
        created="2026-12-08T00:00:00Z",
        modified="2026-12-08T00:00:00Z",
        allow_custom=True,
    )
    return stix2.v21.Bundle(
        organizations + observed_data + [relationship],
        allow_custom=True,
    )


def test_v20_public_counts_ignore_restricted_asset_relationships():
    first_bundle = _v20_bundle(ASSET_ONE)
    second_bundle = _v20_bundle(ASSET_TWO)

    first_counts = public_observed_data_counts(first_bundle, WEEK_START)
    second_counts = public_observed_data_counts(second_bundle, WEEK_START)

    expected = [{
        "week_start": "2026-12-07T00:00:00+00:00",
        "visible_groups": [
            {
                "organization_id": ORG_A,
                "organization_name": "Org A",
                "observed_data_count": 1,
            },
            {
                "organization_id": ORG_B,
                "organization_name": "Org B",
                "observed_data_count": 1,
            },
        ],
    }]
    assert first_counts == expected
    assert second_counts == expected
    assert all(
        "asset" not in group
        for count in first_counts
        for group in count["visible_groups"]
    )


def test_v20_internal_audit_deduplicates_within_observation_and_keeps_assets_distinct():
    first_store = MemoryStore(_v20_bundle(ASSET_ONE))
    second_store = MemoryStore(_v20_bundle(ASSET_TWO))

    first_audit = internal_asset_audit(first_store, WEEK_START)
    second_audit = internal_asset_audit(second_store, WEEK_START)

    org_a = first_audit[0]["organization_counts"][0]
    org_b = first_audit[0]["organization_counts"][1]
    assert org_a["asset_count"] == 3
    assert org_a["asset_keys"] == [
        "embedded:{}:0".format(OBSERVED_DATA_A),
        "embedded:{}:1".format(OBSERVED_DATA_A),
        "relationship:{}".format(ASSET_ONE),
    ]
    assert org_b["asset_count"] == 1
    assert second_audit[0]["organization_counts"][0]["asset_keys"] == [
        "embedded:{}:0".format(OBSERVED_DATA_A),
        "embedded:{}:1".format(OBSERVED_DATA_A),
        "relationship:{}".format(ASSET_TWO),
    ]


def test_v21_public_counts_ignore_restricted_asset_relationships():
    first_bundle = _v21_bundle(ASSET_ONE)
    second_bundle = _v21_bundle(ASSET_TWO)

    first_counts = public_observed_data_counts(first_bundle, WEEK_START)
    second_counts = public_observed_data_counts(second_bundle, WEEK_START)

    assert first_counts == second_counts
    assert first_counts[0]["visible_groups"] == [
        {
            "organization_id": ORG_A,
            "organization_name": "Org A",
            "observed_data_count": 1,
        },
        {
            "organization_id": ORG_B,
            "organization_name": "Org B",
            "observed_data_count": 1,
        },
    ]


def test_v21_internal_audit_deduplicates_reused_sco_refs_and_relationship_direction():
    audit = internal_asset_audit(_v21_bundle(ASSET_ONE), WEEK_START)

    org_a = audit[0]["organization_counts"][0]
    assert org_a["asset_count"] == 3
    assert org_a["asset_keys"] == [
        "relationship:{}".format(ASSET_ONE),
        "sco:file--00000000-0000-4000-8000-000000000001",
        "sco:file--00000000-0000-4000-8000-000000000002",
    ]


def test_internal_audit_ignores_relationships_without_observed_data():
    identity = _identity("2.1", ORG_A, "Org A")
    observed_data = stix2.v21.ObservedData(
        id="observed-data--00000000-0000-4000-8000-000000000030",
        created_by_ref=ORG_A,
        created="2026-12-08T00:00:00Z",
        modified="2026-12-08T00:00:00Z",
        first_observed="2026-12-08T00:00:00Z",
        last_observed="2026-12-08T00:00:00Z",
        number_observed=1,
        object_refs=[
            "file--00000000-0000-4000-8000-000000000030",
        ],
    )
    unrelated_relationship = stix2.v21.Relationship(
        source_ref="indicator--00000000-0000-4000-8000-000000000030",
        relationship_type="indicates",
        target_ref="malware--00000000-0000-4000-8000-000000000030",
        created="2026-12-08T00:00:00Z",
        modified="2026-12-08T00:00:00Z",
    )

    audit = internal_asset_audit(
        [identity, observed_data, unrelated_relationship],
        WEEK_START,
    )

    assert audit[0]["organization_counts"][0]["asset_keys"] == [
        "sco:file--00000000-0000-4000-8000-000000000030",
    ]


def test_mixed_20_and_21_datastore_uses_each_spec_representation():
    identity = _identity("2.1", ORG_A, "Org A")
    v20_observed_data = stix2.v20.ObservedData(
        id="observed-data--00000000-0000-4000-8000-000000000040",
        created_by_ref=ORG_A,
        created="2026-12-08T00:00:00Z",
        modified="2026-12-08T00:00:00Z",
        first_observed="2026-12-08T00:00:00Z",
        last_observed="2026-12-08T00:00:00Z",
        number_observed=1,
        objects={
            "0": {"type": "file", "name": "legacy-one"},
            "1": {"type": "file", "name": "legacy-two"},
        },
    )
    v21_observed_data = stix2.v21.ObservedData(
        id="observed-data--00000000-0000-4000-8000-000000000041",
        created_by_ref=ORG_A,
        created="2026-12-09T00:00:00Z",
        modified="2026-12-09T00:00:00Z",
        first_observed="2026-12-09T00:00:00Z",
        last_observed="2026-12-09T00:00:00Z",
        number_observed=1,
        object_refs=[
            "file--00000000-0000-4000-8000-000000000040",
            "file--00000000-0000-4000-8000-000000000041",
            "file--00000000-0000-4000-8000-000000000040",
        ],
    )
    relationships = [
        stix2.v20.Relationship(
            source_ref=v20_observed_data.id,
            relationship_type="x-asset",
            target_ref=ASSET_ONE,
            created="2026-12-08T00:00:00Z",
            modified="2026-12-08T00:00:00Z",
            allow_custom=True,
        ),
        stix2.v21.Relationship(
            source_ref=ASSET_TWO,
            relationship_type="x-observed-on",
            target_ref=v21_observed_data.id,
            created="2026-12-09T00:00:00Z",
            modified="2026-12-09T00:00:00Z",
            allow_custom=True,
        ),
    ]
    store = MemoryStore(
        [identity, v20_observed_data, v21_observed_data] + relationships,
    )

    public_counts = public_observed_data_counts(store, WEEK_START)
    internal = internal_asset_audit(store, WEEK_START)

    assert public_counts[0]["visible_groups"] == [{
        "organization_id": ORG_A,
        "organization_name": "Org A",
        "observed_data_count": 2,
    }]
    assert internal[0]["organization_counts"][0]["asset_count"] == 6


def test_non_organization_identity_does_not_become_visible_group():
    individual_id = "identity--00000000-0000-4000-8000-000000000050"
    individual = stix2.v21.Identity(
        id=individual_id,
        name="Individual User",
        identity_class="individual",
        created="2026-12-01T00:00:00Z",
        modified="2026-12-01T00:00:00Z",
    )
    observed_data = stix2.v21.ObservedData(
        id="observed-data--00000000-0000-4000-8000-000000000050",
        created_by_ref=individual_id,
        created="2026-12-08T00:00:00Z",
        modified="2026-12-08T00:00:00Z",
        first_observed="2026-12-08T00:00:00Z",
        last_observed="2026-12-08T00:00:00Z",
        number_observed=1,
        object_refs=[
            "file--00000000-0000-4000-8000-000000000050",
        ],
    )

    counts = public_observed_data_counts(
        [individual, observed_data],
        WEEK_START,
    )

    assert counts[0]["visible_groups"] == [{
        "organization_id": "unassigned",
        "organization_name": "Unassigned",
        "observed_data_count": 1,
    }]


def test_v21_internal_audit_deduplicates_sco_reused_across_observations():
    identity = _identity("2.1", ORG_A, "Org A")
    shared_sco = "file--00000000-0000-4000-8000-000000000010"
    first_observed_data = stix2.v21.ObservedData(
        id="observed-data--00000000-0000-4000-8000-000000000010",
        created_by_ref=ORG_A,
        created="2026-12-08T00:00:00Z",
        modified="2026-12-08T00:00:00Z",
        first_observed="2026-12-08T00:00:00Z",
        last_observed="2026-12-08T00:00:00Z",
        number_observed=1,
        object_refs=[
            shared_sco,
            "file--00000000-0000-4000-8000-000000000011",
        ],
    )
    second_observed_data = stix2.v21.ObservedData(
        id="observed-data--00000000-0000-4000-8000-000000000011",
        created_by_ref=ORG_A,
        created="2026-12-09T00:00:00Z",
        modified="2026-12-09T00:00:00Z",
        first_observed="2026-12-09T00:00:00Z",
        last_observed="2026-12-09T00:00:00Z",
        number_observed=1,
        object_refs=[
            shared_sco,
            "file--00000000-0000-4000-8000-000000000012",
        ],
    )

    audit = internal_asset_audit(
        [identity, first_observed_data, second_observed_data],
        WEEK_START,
    )

    assert audit[0]["organization_counts"][0]["asset_count"] == 3


def test_v21_embedded_objects_use_global_id_when_present():
    identity = _identity("2.1", ORG_A, "Org A")
    global_sco_id = "file--00000000-0000-4000-8000-000000000020"
    observed_data = stix2.v21.ObservedData(
        id="observed-data--00000000-0000-4000-8000-000000000020",
        created_by_ref=ORG_A,
        created="2026-12-08T00:00:00Z",
        modified="2026-12-08T00:00:00Z",
        first_observed="2026-12-08T00:00:00Z",
        last_observed="2026-12-08T00:00:00Z",
        number_observed=1,
        objects={
            "0": {
                "type": "file",
                "id": global_sco_id,
                "name": "embedded-with-id",
            },
        },
    )

    audit = internal_asset_audit([identity, observed_data], WEEK_START)

    assert audit[0]["organization_counts"][0]["asset_keys"] == [
        "sco:{}".format(global_sco_id),
    ]


def test_latest_observed_data_version_is_selected_for_weekly_count():
    identity = _identity("2.1", ORG_A, "Org A")
    old_version = stix2.v21.ObservedData(
        id=OBSERVED_DATA_A,
        created_by_ref=ORG_A,
        created="2026-12-01T00:00:00Z",
        modified="2026-12-01T00:00:00Z",
        first_observed="2026-12-02T00:00:00Z",
        last_observed="2026-12-02T00:00:00Z",
        number_observed=1,
        object_refs=[
            "file--00000000-0000-4000-8000-000000000001",
        ],
    )
    latest_version = stix2.v21.ObservedData(
        id=OBSERVED_DATA_A,
        created_by_ref=ORG_A,
        created="2026-12-01T00:00:00Z",
        modified="2026-12-08T00:00:00Z",
        first_observed="2026-12-08T00:00:00Z",
        last_observed="2026-12-08T00:00:00Z",
        number_observed=1,
        object_refs=[
            "file--00000000-0000-4000-8000-000000000001",
        ],
    )

    assert public_observed_data_counts(
        [identity, old_version, latest_version],
        WEEK_START,
    ) == [{
        "week_start": "2026-12-07T00:00:00+00:00",
        "visible_groups": [{
            "organization_id": ORG_A,
            "organization_name": "Org A",
            "observed_data_count": 1,
        }],
    }]
