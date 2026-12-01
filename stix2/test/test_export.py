"""Tests for policy-aware bundle export."""

import json

import pytest

import stix2
from stix2.export import (
    ExportConstraintError, ExportPolicy, ForbiddenCombination, RequiredField,
)


@pytest.fixture
def malware():
    return stix2.Malware(name="Example malware", is_family=False)


@pytest.fixture
def indicator():
    return stix2.Indicator(
        name="Example indicator",
        pattern="[ipv4-addr:value = '198.51.100.1']",
        pattern_type="stix",
    )


def test_individually_releasable_bundles_blocked_when_merged(malware, indicator):
    policy = ExportPolicy(
        forbidden_combinations=[
            ForbiddenCombination("ASSOC-001", ["malware", "indicator"]),
        ],
        required_fields=[
            RequiredField("REQ-MAL", "malware:name"),
            RequiredField("REQ-IND", "indicator:pattern"),
        ],
    )

    first = stix2.Bundle(malware)
    second = stix2.Bundle(indicator)

    # Each package is releasable on its own.
    assert first.export(policy).objects
    assert second.export(policy).objects

    with pytest.raises(ExportConstraintError) as excinfo:
        first.merge(second, policy=policy)

    assert excinfo.value.rule_id == "ASSOC-001"
    assert "ASSOC-001" in str(excinfo.value)


def test_optional_field_is_removed_to_satisfy_combination(malware, indicator):
    indicator = stix2.Indicator(
        name=indicator.name,
        pattern=indicator.pattern,
        pattern_type="stix",
        description="Same infrastructure as the malware sample",
    )
    bundle = stix2.Bundle(malware, indicator)
    policy = ExportPolicy(
        forbidden_combinations=[
            ForbiddenCombination(
                "ASSOC-002",
                ["indicator:description", "malware:name"],
            ),
        ],
        required_fields=[RequiredField("REQ-IND", "indicator:pattern")],
    )

    exported = bundle.export(policy)
    exported_indicator = next(
        obj for obj in exported.objects if obj["type"] == "indicator"
    )

    assert "description" not in exported_indicator
    assert exported_indicator["pattern"] == indicator.pattern


def test_required_field_missing_names_required_rule(malware):
    broken = stix2.Malware(name="", is_family=False)
    # An empty name is still "present" in the STIX object, so use a field
    # which is never populated instead.
    policy = ExportPolicy(
        required_fields=[RequiredField("REQ-DESC", "malware:description")],
    )

    with pytest.raises(ExportConstraintError) as excinfo:
        stix2.Bundle(broken).export(policy)

    assert excinfo.value.rule_id == "REQ-DESC"
    assert "REQ-DESC" in str(excinfo.value)


def test_required_fields_are_conditional_on_object_type(malware, indicator):
    policy = ExportPolicy(
        required_fields=[
            RequiredField("REQ-MAL", "malware:name"),
            RequiredField("REQ-IND", "indicator:pattern"),
        ],
    )

    # A bundle without an indicator is not obliged to contain indicator
    # fields; the obligation applies when that object type is released.
    assert stix2.Bundle(malware).export(policy).objects
    assert stix2.Bundle(indicator).export(policy).objects


def test_global_required_field_must_be_present(malware):
    policy = ExportPolicy(
        required_fields=[
            RequiredField("REQ-IND", "indicator:pattern", conditional=False),
        ],
    )

    with pytest.raises(ExportConstraintError) as excinfo:
        stix2.Bundle(malware).export(policy)

    assert excinfo.value.rule_id == "REQ-IND"


def test_relationship_is_dropped_when_its_target_is_removed(malware, indicator):
    relationship = stix2.Relationship(
        relationship_type="indicates",
        source_ref=indicator.id,
        target_ref=malware.id,
    )
    bundle = stix2.Bundle(malware, indicator, relationship)
    policy = ExportPolicy(
        forbidden_combinations=[ForbiddenCombination("NO-MALWARE", ["malware"])],
        allow_object_removal=True,
    )

    exported = bundle.export(policy)
    types = {obj["type"] for obj in exported.objects}

    assert "malware" not in types
    assert "relationship" not in types
    assert "indicator" in types


def test_validate_bundle_reports_blocking_rule(malware, indicator):
    policy = ExportPolicy(
        forbidden_combinations=[
            ForbiddenCombination("ASSOC-003", ["malware", "indicator"]),
        ],
    )
    bundle = stix2.Bundle(malware, indicator)

    with pytest.raises(ExportConstraintError) as excinfo:
        policy.validate(bundle)

    assert excinfo.value.rule_id == "ASSOC-003"
    assert excinfo.value.blocking_rule.rule_id == "ASSOC-003"


def test_serialize_accepts_policy(malware, indicator):
    indicator = stix2.Indicator(
        name=indicator.name,
        pattern=indicator.pattern,
        pattern_type="stix",
        description="Not for release",
    )
    policy = ExportPolicy(
        forbidden_combinations=[
            ForbiddenCombination("ASSOC-004", ["indicator:description"]),
        ],
    )

    serialized = json.loads(stix2.Bundle(indicator).serialize(policy=policy))

    assert "description" not in serialized["objects"][0]


def test_merge_deduplicates_identical_objects(malware):
    first = stix2.Bundle(malware)
    second = stix2.Bundle(malware)

    merged = first.merge(second)

    assert len(merged.objects) == 1


def test_field_selector_supports_nested_paths():
    identity = stix2.Identity(
        name="Partner",
        identity_class="organization",
        external_references=[
            {
                "source_name": "partner-feed",
                "url": "https://partner.example/feed",
            },
        ],
    )
    policy = ExportPolicy(
        forbidden_combinations=[
            ForbiddenCombination(
                "NESTED",
                ["identity:external_references.url"],
            ),
        ],
    )

    exported = stix2.Bundle(identity).export(policy)
    exported_identity = exported.objects[0]

    assert "external_references" not in exported_identity


def test_bare_selector_is_treated_as_a_field():
    indicator = stix2.Indicator(
        name="Example",
        pattern="[ipv4-addr:value = '198.51.100.2']",
        pattern_type="stix",
        description="Remove me",
    )
    policy = ExportPolicy(forbidden_combinations=["description"])

    exported = stix2.Bundle(indicator).export(policy)

    assert "description" not in exported.objects[0]
