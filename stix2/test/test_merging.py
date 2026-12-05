import json

import pytest

import stix2.v21
from stix2 import Contribution, merge_versions
from stix2.exceptions import MergeConflictError
from stix2.merging import RESTRICTED_RANK, TLP_RANKS
from stix2.v21 import TLP_AMBER, TLP_GREEN, TLP_RED

INDICATOR_ID = "indicator--00000000-0000-4000-8000-000000000001"
OBSERVED_DATA_ID = "observed-data--00000000-0000-4000-8000-000000000002"
IPV4_REF = "ipv4-addr--00000000-0000-4000-8000-000000000003"
SECRET_DOMAIN_REF = "domain-name--00000000-0000-4000-8000-000000000004"
UNKNOWN_MARKING = "marking-definition--00000000-0000-4000-8000-0000000000ff"

PUBLIC_IDENTITY = stix2.v21.Identity(
    id="identity--00000000-0000-4000-8000-0000000000a1",
    created="2026-01-01T00:00:00.000Z",
    modified="2026-01-01T00:00:00.000Z",
    name="public-supplier",
    identity_class="organization",
)
PRIVATE_IDENTITY = stix2.v21.Identity(
    id="identity--00000000-0000-4000-8000-0000000000b2",
    created="2026-01-01T00:00:00.000Z",
    modified="2026-01-01T00:00:00.000Z",
    name="internal-supplier",
    identity_class="organization",
)

KILL_CHAIN_PHASES = [
    {
        "kill_chain_name": "lockheed-martin-cyber-kill-chain",
        "phase_name": "reconnaissance",
    },
]


def make_public_indicator(**kwargs):
    props = dict(
        id=INDICATOR_ID,
        created_by_ref=PUBLIC_IDENTITY.id,
        created="2026-01-01T00:00:00.000Z",
        modified="2026-01-02T00:00:00.000Z",
        name="shared-indicator",
        description="shareable description",
        pattern="[ipv4-addr:value = '198.51.100.1']",
        pattern_type="stix",
        valid_from="2026-01-01T00:00:00.000Z",
        object_marking_refs=[TLP_GREEN],
    )
    props.update(kwargs)
    return stix2.v21.Indicator(**props)


def make_private_indicator(**kwargs):
    props = dict(
        id=INDICATOR_ID,
        created_by_ref=PRIVATE_IDENTITY.id,
        created="2026-01-01T00:00:00.000Z",
        modified="2026-02-01T00:00:00.000Z",
        name="shared-indicator",
        pattern="[ipv4-addr:value = '198.51.100.1']",
        pattern_type="stix",
        valid_from="2026-01-01T00:00:00.000Z",
        kill_chain_phases=KILL_CHAIN_PHASES,
        object_marking_refs=[TLP_RED],
    )
    props.update(kwargs)
    return stix2.v21.Indicator(**props)


def make_union(**kwargs):
    return merge_versions(
        [
            Contribution(make_public_indicator(), source="supplier-public"),
            Contribution(make_private_indicator(), source="supplier-internal"),
        ],
        **kwargs,
    )


def test_default_merge_never_takes_widest_permission():
    union = make_union()
    # union of all markings, not just the widest (green) one
    assert set(union.markings) == {TLP_GREEN.id, TLP_RED.id}
    assert set(union.merged["object_marking_refs"]) == {TLP_GREEN.id, TLP_RED.id}
    assert union.visibility == TLP_RANKS["red"]


def test_source_and_visibility_recorded_before_version_selection():
    union = make_union()
    assert union.sources == ["supplier-public", "supplier-internal"]
    visibilities = {c.source: c.visibility_label for c in union.contributions}
    assert visibilities == {
        "supplier-public": "TLP:GREEN",
        "supplier-internal": "TLP:RED",
    }
    # the newer (private) version wins after provenance was recorded
    assert union.base.source == "supplier-internal"
    assert union.merged_dict["modified"] == "2026-02-01T00:00:00.000Z"


def test_merged_object_is_field_union_with_newest_winning():
    union = make_union()
    merged = union.merged
    assert isinstance(merged, stix2.v21.Indicator)
    # only on the private copy
    assert [p.phase_name for p in merged["kill_chain_phases"]] == ["reconnaissance"]
    # only on the public copy; union fills the gap
    assert merged["description"] == "shareable description"
    # common field: newest version wins
    assert merged["name"] == "shared-indicator"


def test_provenance_explains_common_field_origin():
    union = make_union()
    assert union.provenance("name") == ["supplier-public", "supplier-internal"]
    assert union.provenance("kill_chain_phases") == ["supplier-internal"]
    assert union.selected_source("name") == "supplier-internal"
    assert union.selected_source("description") == "supplier-public"

    explanation = union.explain("name")
    assert "supplier-public" in explanation
    assert "supplier-internal" in explanation
    assert "(selected)" in explanation
    assert "kill_chain_phases" in union.explain()


def test_common_fields_can_be_jointly_checked():
    union = make_union()
    report = union.check_common_fields()
    assert report["name"]["consistent"] is True
    assert report["name"]["values"] == {
        "supplier-public": "shared-indicator",
        "supplier-internal": "shared-indicator",
    }

    conflicting = merge_versions(
        [
            Contribution(make_public_indicator(), source="supplier-public"),
            Contribution(
                make_private_indicator(name="conflicting-name"),
                source="supplier-internal",
            ),
        ],
    )
    report = conflicting.check_common_fields()
    assert report["name"]["consistent"] is False
    assert set(report["name"]["values"].values()) == {
        "shared-indicator", "conflicting-name",
    }


def test_public_view_excludes_private_only_fields_and_source_names():
    union = make_union()
    view = union.public_view()

    # public fields are still jointly usable
    assert view["name"] == "shared-indicator"
    assert view["description"] == "shareable description"
    assert view["object_marking_refs"] == [TLP_GREEN.id]
    assert view["created_by_ref"] == PUBLIC_IDENTITY.id

    # private-only fields and the private source's identity never leak
    blob = json.dumps(view)
    assert "kill_chain_phases" not in view
    assert PRIVATE_IDENTITY.id not in blob
    assert "internal-supplier" not in blob
    assert "supplier-internal" not in blob
    assert TLP_RED.id not in blob


def test_private_observations_do_not_leak_into_public_view():
    public_obs = stix2.v21.ObservedData(
        id=OBSERVED_DATA_ID,
        created_by_ref=PUBLIC_IDENTITY.id,
        created="2026-01-01T00:00:00.000Z",
        modified="2026-01-02T00:00:00.000Z",
        first_observed="2026-01-01T00:00:00.000Z",
        last_observed="2026-01-01T00:00:00.000Z",
        number_observed=1,
        object_refs=[IPV4_REF],
        object_marking_refs=[TLP_GREEN],
    )
    private_obs = stix2.v21.ObservedData(
        id=OBSERVED_DATA_ID,
        created_by_ref=PRIVATE_IDENTITY.id,
        created="2026-01-01T00:00:00.000Z",
        modified="2026-02-01T00:00:00.000Z",
        first_observed="2026-01-01T00:00:00.000Z",
        last_observed="2026-02-01T00:00:00.000Z",
        number_observed=2,
        object_refs=[IPV4_REF, SECRET_DOMAIN_REF],
        object_marking_refs=[TLP_RED],
    )
    union = merge_versions(
        [
            Contribution(public_obs, source="supplier-public"),
            Contribution(private_obs, source="supplier-internal"),
        ],
    )

    # internally, the newest version wins and keeps its observations
    assert set(union.merged["object_refs"]) == {IPV4_REF, SECRET_DOMAIN_REF}

    # externally, the private-only observation and source never appear
    view = union.public_view()
    assert view["object_refs"] == [IPV4_REF]
    blob = json.dumps(view)
    assert SECRET_DOMAIN_REF not in blob
    assert PRIVATE_IDENTITY.id not in blob


def test_defaultable_modified_falls_back_to_created():
    without_modified = json.loads(make_public_indicator().serialize())
    del without_modified["modified"]
    union = merge_versions(
        [
            Contribution(without_modified, source="supplier-public"),
            Contribution(make_private_indicator(), source="supplier-internal"),
        ],
    )
    # created (2026-01-01) is older than the private modified (2026-02-01)
    assert union.base.source == "supplier-internal"

    older_created = json.loads(make_private_indicator().serialize())
    del older_created["modified"]
    union = merge_versions(
        [
            Contribution(make_public_indicator(), source="supplier-public"),
            Contribution(older_created, source="supplier-internal"),
        ],
    )
    # public modified (2026-01-02) beats private created (2026-01-01)
    assert union.base.source == "supplier-public"


def test_scos_without_any_timestamps_still_merge():
    sco_public = stix2.v21.IPv4Address(
        value="198.51.100.1", object_marking_refs=[TLP_GREEN],
    )
    sco_private = stix2.v21.IPv4Address(
        value="198.51.100.1", object_marking_refs=[TLP_RED],
    )
    assert sco_public.id == sco_private.id

    union = merge_versions(
        [
            Contribution(sco_public, source="supplier-public"),
            Contribution(sco_private, source="supplier-internal"),
        ],
    )
    # deterministic tie-break: first contribution wins
    assert union.base.source == "supplier-public"
    assert set(union.markings) == {TLP_GREEN.id, TLP_RED.id}
    assert union.public_view()["value"] == "198.51.100.1"


def test_multiple_sources_with_different_markings():
    third = make_public_indicator(
        modified="2026-01-03T00:00:00.000Z",
        object_marking_refs=[TLP_AMBER],
    )
    union = merge_versions(
        [
            Contribution(make_public_indicator(), source="supplier-public"),
            Contribution(third, source="supplier-partner"),
            Contribution(make_private_indicator(), source="supplier-internal"),
        ],
    )
    assert set(union.markings) == {TLP_GREEN.id, TLP_AMBER.id, TLP_RED.id}
    assert union.visibility == TLP_RANKS["red"]
    assert union.base.source == "supplier-internal"


def test_unknown_marking_is_treated_as_restricted():
    marked = make_public_indicator(object_marking_refs=[UNKNOWN_MARKING])
    contrib = Contribution(marked, source="supplier-x")
    assert contrib.visibility == RESTRICTED_RANK
    assert contrib.visibility_label == "unknown-marking"

    union = merge_versions(
        [
            Contribution(make_public_indicator(), source="supplier-public"),
            Contribution(marked, source="supplier-x"),
        ],
    )
    # the unknown-marked copy is not visible at the public ceiling
    assert union.public_view()["object_marking_refs"] == [TLP_GREEN.id]


def test_explicit_visibility_override():
    contrib = Contribution(
        make_public_indicator(), source="supplier-x", visibility="amber",
    )
    assert contrib.visibility == TLP_RANKS["amber"]
    assert contrib.visibility_label == "TLP:AMBER"


def test_public_view_requires_a_public_contribution():
    union = merge_versions(
        [Contribution(make_private_indicator(), source="supplier-internal")],
    )
    with pytest.raises(MergeConflictError):
        union.public_view()


def test_selected_marking_policy_is_explicit_opt_in():
    union = make_union(marking_policy="selected")
    # only the selected (newest, private) version's markings are kept
    assert union.markings == [TLP_RED.id]


def test_mismatched_ids_types_and_spec_versions_are_rejected():
    other = make_public_indicator(
        id="indicator--00000000-0000-4000-8000-000000000099",
    )
    with pytest.raises(MergeConflictError):
        merge_versions([make_public_indicator(), other])

    identity_copy = json.loads(PUBLIC_IDENTITY.serialize())
    identity_copy["id"] = INDICATOR_ID
    with pytest.raises(MergeConflictError):
        merge_versions([make_public_indicator(), identity_copy])

    stix20_dict = {
        "type": "indicator",
        "id": INDICATOR_ID,
        "created": "2026-01-01T00:00:00.000Z",
        "modified": "2026-01-02T00:00:00.000Z",
        "labels": ["malicious-activity"],
        "pattern": "[ipv4-addr:value = '198.51.100.1']",
        "valid_from": "2026-01-01T00:00:00.000Z",
    }
    with pytest.raises(MergeConflictError):
        merge_versions([make_public_indicator(), stix20_dict])

    with pytest.raises(MergeConflictError):
        merge_versions([])


def test_stix20_contributions_merge():
    def stix20_indicator(modified, marking):
        return {
            "type": "indicator",
            "id": INDICATOR_ID,
            "created": "2026-01-01T00:00:00.000Z",
            "modified": modified,
            "labels": ["malicious-activity"],
            "pattern": "[ipv4-addr:value = '198.51.100.1']",
            "valid_from": "2026-01-01T00:00:00.000Z",
            "object_marking_refs": [marking],
        }

    union = merge_versions(
        [
            Contribution(
                stix20_indicator("2026-01-02T00:00:00.000Z", TLP_GREEN.id),
                source="supplier-public",
            ),
            Contribution(
                stix20_indicator("2026-02-01T00:00:00.000Z", TLP_RED.id),
                source="supplier-internal",
            ),
        ],
    )
    assert union.base.source == "supplier-internal"
    assert set(union.markings) == {TLP_GREEN.id, TLP_RED.id}
    assert union.public_view()["object_marking_refs"] == [TLP_GREEN.id]

