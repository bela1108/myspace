"""Tests for the joint-review namespace contract (stix2.jointreview)."""

import collections
import json

import pytest

import stix2.base
import stix2.exceptions
import stix2.jointreview
import stix2.properties
import stix2.registry

SOURCE_LABEL = "来源等级"
EXT_TYPE = "x-joint-review-source-ext"


def _make_contract(namespace, meaning):
    contract = stix2.jointreview.NamespaceContract(
        namespace, managed_fields=["source_level"],
    )
    contract.declare_label(SOURCE_LABEL, meaning, field="source_level")
    return contract


def _make_extension_class(class_name, extra_prop):
    return type(
        class_name,
        (stix2.base._Extension,),
        {
            "_type": EXT_TYPE,
            "_properties": collections.OrderedDict([
                ("source_level", stix2.properties.StringProperty()),
                (extra_prop, stix2.properties.StringProperty()),
            ]),
        },
    )


@pytest.fixture
def two_party_contracts():
    contract_a = _make_contract("test-party-a", "fact-level")
    contract_b = _make_contract("test-party-b", "personal-score")
    contract_a.register_extension(EXT_TYPE, _make_extension_class("PartyAExt", "note"))
    contract_b.register_extension(EXT_TYPE, _make_extension_class("PartyBExt", "reviewer"))
    stix2.jointreview.register_contract(contract_a)
    stix2.jointreview.register_contract(contract_b)
    yield contract_a, contract_b
    stix2.jointreview.unregister_contract("test-party-a")
    stix2.jointreview.unregister_contract("test-party-b")


def _sco_dict(source_level, extra_prop, extra_value):
    return {
        "type": "ipv4-addr",
        "spec_version": "2.1",
        "value": "10.0.0.1",
        "extensions": {
            EXT_TYPE: {
                "source_level": source_level,
                extra_prop: extra_value,
            },
        },
    }


def test_same_named_extensions_registered_separately(two_party_contracts):
    contract_a, contract_b = two_party_contracts
    cls_a = contract_a.extension_class(EXT_TYPE)
    cls_b = contract_b.extension_class(EXT_TYPE)
    assert cls_a is not cls_b
    assert cls_a._type == cls_b._type == EXT_TYPE
    # The global STIX extension map is untouched by contract registrations.
    assert stix2.registry.class_for_type(EXT_TYPE, "2.1", "extensions") is None


def test_parse_reviewed_keeps_separate_identities(two_party_contracts):
    reviewed_a = stix2.jointreview.parse_reviewed(
        _sco_dict("high", "note", "from party a"), "test-party-a",
    )
    reviewed_b = stix2.jointreview.parse_reviewed(
        _sco_dict("7", "reviewer", "analyst-42"), "test-party-b",
    )

    assert reviewed_a.namespace == "test-party-a"
    assert reviewed_b.namespace == "test-party-b"
    assert reviewed_a.registrations[0].status == stix2.jointreview.CONTRACT
    assert reviewed_b.registrations[0].status == stix2.jointreview.CONTRACT
    assert (
        reviewed_a.registrations[0].registered_class
        is not reviewed_b.registrations[0].registered_class
    )
    assert reviewed_a.review_fields()["source_level"] == "high"
    assert reviewed_b.review_fields()["source_level"] == "7"


def test_unregistered_extension_is_unknown_not_official(two_party_contracts):
    contract_a, _ = two_party_contracts
    record = contract_a.resolve_registration("x-never-registered-ext")
    assert record.status == stix2.jointreview.UNKNOWN
    assert record.registered_class is None
    # Undeclared labels are unknown too.
    assert contract_a.label_meaning("未登记标签") == stix2.jointreview.UNKNOWN


def test_unregistered_namespace_raises():
    with pytest.raises(stix2.exceptions.UnregisteredNamespaceError):
        stix2.jointreview.get_contract("no-such-namespace")


def test_duplicate_contract_registration_rejected(two_party_contracts):
    with pytest.raises(stix2.exceptions.DuplicateRegistrationError):
        stix2.jointreview.register_contract(
            _make_contract("test-party-a", "fact-level"),
        )


def test_label_field_must_be_managed():
    contract = stix2.jointreview.NamespaceContract("test-lone", managed_fields=[])
    with pytest.raises(ValueError):
        contract.declare_label(SOURCE_LABEL, "fact-level", field="source_level")


def test_semantic_conflict_detection(two_party_contracts):
    contract_a, contract_b = two_party_contracts
    conflicts = stix2.jointreview.find_semantic_conflicts(contract_a, contract_b)
    assert len(conflicts) == 1
    conflict = conflicts[0]
    assert conflict.label == SOURCE_LABEL
    assert conflict.meanings == {
        "test-party-a": "fact-level",
        "test-party-b": "personal-score",
    }


def test_merge_blocks_only_conflicting_managed_fields(two_party_contracts):
    contract_a, contract_b = two_party_contracts
    session = stix2.jointreview.JointReviewSession(contract_a, contract_b)
    into = {"source_level": "high", "note": "kept"}
    other = {"source_level": "7", "reviewer": "analyst-42"}

    with pytest.raises(stix2.exceptions.NamespaceConflictError) as excinfo:
        session.merge(into, other)

    assert excinfo.value.blocked == [("source_level", SOURCE_LABEL)]
    # Unmanaged fields still merged; the blocked managed field kept its
    # original value.
    assert excinfo.value.partial == {
        "source_level": "high",
        "note": "kept",
        "reviewer": "analyst-42",
    }


def test_merge_after_approved_mapping(two_party_contracts):
    contract_a, contract_b = two_party_contracts
    session = stix2.jointreview.JointReviewSession(contract_a, contract_b)
    session.approve_mapping(
        SOURCE_LABEL,
        rule="keep both values, keyed by namespace",
        resolver=lambda current, incoming: {
            "test-party-a": current,
            "test-party-b": incoming,
        },
        approved_by="review-board",
    )

    merged = session.merge(
        {"source_level": "high", "note": "kept"},
        {"source_level": "7", "reviewer": "analyst-42"},
    )
    assert merged["source_level"] == {
        "test-party-a": "high",
        "test-party-b": "7",
    }
    assert merged["reviewer"] == "analyst-42"


def test_approve_mapping_requires_conflict(two_party_contracts):
    contract_a, contract_b = two_party_contracts
    session = stix2.jointreview.JointReviewSession(contract_a, contract_b)
    with pytest.raises(ValueError):
        session.approve_mapping("无冲突标签", rule="no-op")


def test_serialize_reviewed_preserves_identity(two_party_contracts):
    reviewed = stix2.jointreview.parse_reviewed(
        _sco_dict("high", "note", "from party a"), "test-party-a",
    )
    envelope = json.loads(stix2.jointreview.serialize_reviewed(reviewed))

    meta = envelope["x_joint_review"]
    assert meta["namespace"] == "test-party-a"
    assert meta["registrations"] == [{
        "namespace": "test-party-a",
        "key": EXT_TYPE,
        "status": "contract",
        "registered_class": "PartyAExt",
    }]
    # The label keeps its original full name in the output.
    assert meta["labels"] == [{
        "full_name": SOURCE_LABEL,
        "meaning": "fact-level",
        "field": "source_level",
    }]
    # The object itself is serialized unchanged.
    assert envelope["object"]["extensions"][EXT_TYPE]["source_level"] == "high"


def test_serialize_reviewed_unknown_registration(two_party_contracts):
    data = _sco_dict("high", "note", "from party a")
    data["extensions"]["x-unregistered-ext"] = {"foo": "bar"}
    reviewed = stix2.jointreview.parse_reviewed(data, "test-party-a")
    envelope = json.loads(stix2.jointreview.serialize_reviewed(reviewed))

    statuses = {
        rec["key"]: rec["status"]
        for rec in envelope["x_joint_review"]["registrations"]
    }
    assert statuses[EXT_TYPE] == "contract"
    assert statuses["x-unregistered-ext"] == "unknown"

