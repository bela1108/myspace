import copy

import pytest

from taxii2client.exceptions import InvalidArgumentsError
from taxii2client.withdrawal import (
    APPLIED, FAILED, MANUAL, NOT_NEEDED, UNKNOWN,
    WithdrawalIntent, build_withdrawal_intents, compare_withdrawal_intents,
    execute_withdrawal_comparison, withdraw_annotations,
)


OBJECT_ID = "observed-data--11111111-1111-1111-1111-111111111111"
VERSION = "2024-01-02T03:04:05.000Z"
OTHER_VERSION = "2024-02-03T04:05:06.000Z"


def object_body():
    return {
        "type": "observed-data",
        "id": OBJECT_ID,
        "spec_version": "2.1",
        "created": "2023-12-01T00:00:00.000Z",
        "modified": VERSION,
        "first_observed": "2023-11-30T12:00:00.000Z",
        "last_observed": "2023-11-30T12:30:00.000Z",
        "number_observed": 1,
        "x_observation_body": {
            "source": "sensor-a",
            "summary": "The observed connection remained encrypted.",
        },
        "x_public_annotations": {
            "approved": {
                "text": "This public annotation has been approved for withdrawal.",
                "reviewer": "analyst-1",
            },
            "keep": {
                "text": "This annotation is not part of the withdrawal request.",
                "reviewer": "analyst-2",
            },
        },
    }


def withdrawal_message(path="x_public_annotations.approved", version=VERSION):
    return {
        "request_id": "request-1",
        "object_id": OBJECT_ID,
        "object_version": version,
        "field_path": path,
        "expected_value": object_body()["x_public_annotations"]["approved"]
    }


class FakeCollectionBase(object):
    def __init__(self, body=None):
        self.body = copy.deepcopy(body or object_body())
        self.get_object_calls = []
        self.delete_object_calls = 0

    def object_versions(self, object_id):
        return {"versions": [{"version": self.body["modified"]}]}

    def get_object(self, object_id, version=None, **kwargs):
        self.get_object_calls.append((object_id, version or kwargs.get("match[version]")))
        if object_id != self.body["id"]:
            return {"objects": []}
        return {"objects": [copy.deepcopy(self.body)]}

    def delete_object(self, object_id, **kwargs):
        self.delete_object_calls += 1
        if object_id == self.body["id"]:
            self.body = None


class FakePreciseCollection(FakeCollectionBase):
    annotation_withdrawal_capability = "precise"

    def withdraw_annotation(self, object_id=None, object_version=None,
                            version=None, field_path=None, expected_value=None):
        if object_id != self.body["id"] or (object_version or version) != self.body["modified"]:
            raise ValueError("wrong object scope")
        if field_path == "x_public_annotations.approved":
            del self.body["x_public_annotations"]["approved"]
            return {"objects": [copy.deepcopy(self.body)]}
        raise ValueError("unknown field path")


class FakeWholeObjectOnlyCollection(FakeCollectionBase):
    annotation_withdrawal_capability = "whole_object"


class FakeFieldDeleteCollection(FakeCollectionBase):
    def delete_object(self, object_id=None, version=None, field_path=None, **kwargs):
        self.delete_object_calls += 1
        if field_path != "x_public_annotations.approved":
            self.body = None
            return
        del self.body["x_public_annotations"]["approved"]


def test_precise_service_removes_only_the_approved_annotation():
    collection = FakePreciseCollection()
    run = withdraw_annotations(collection, [withdrawal_message()])

    assert len(run.applied) == 1
    assert run.applied[0].status == APPLIED
    assert run.applied[0].intent.field_path == "x_public_annotations.approved"
    assert collection.delete_object_calls == 0

    remaining = collection.body["x_public_annotations"]
    assert "approved" not in remaining
    assert remaining["keep"] == object_body()["x_public_annotations"]["keep"]
    assert collection.body["x_observation_body"] == object_body()["x_observation_body"]


def test_whole_object_only_service_requires_manual_decision_and_changes_nothing():
    collection = FakeWholeObjectOnlyCollection()
    run = withdraw_annotations(collection, [withdrawal_message()])

    assert len(run.manual) == 1
    assert run.manual[0].status == MANUAL
    assert run.manual[0].requires_manual_decision
    assert collection.delete_object_calls == 0
    assert collection.body == object_body()


def test_delete_object_with_explicit_field_path_is_treated_as_precise():
    collection = FakeFieldDeleteCollection()
    run = withdraw_annotations(collection, [withdrawal_message()])

    assert len(run.applied) == 1
    assert collection.delete_object_calls == 1
    assert "approved" not in collection.body["x_public_annotations"]
    assert collection.body["x_public_annotations"]["keep"] == object_body()["x_public_annotations"]["keep"]


def test_absent_field_is_definitely_not_needed_without_a_service_call():
    collection = FakeWholeObjectOnlyCollection()
    message = withdrawal_message(path="x_public_annotations.already_gone")
    message.pop("expected_value")
    comparison = compare_withdrawal_intents(collection, [message])

    assert len(comparison.not_needed) == 1
    assert comparison.not_needed[0].status == NOT_NEEDED
    assert comparison.not_needed[0].reason == "target_field_absent"


def test_missing_field_path_and_unknown_capability_are_not_executed():
    class FakeUnknownCollection(FakeCollectionBase):
        delete_object = None

    collection = FakeUnknownCollection()
    messages = [
        {"object_id": OBJECT_ID, "object_version": VERSION},
        withdrawal_message(),
    ]
    run = withdraw_annotations(collection, messages)

    assert len(run.unknown) == 2
    assert {item.assessment.reason for item in run.unknown} == {
        "missing_field_path", "service_capability_unknown"
    }
    assert collection.delete_object_calls == 0
    assert collection.body == object_body()


def test_version_mismatch_is_unknown_not_a_reason_to_delete_the_object():
    class NewerVersionCollection(FakePreciseCollection):
        def object_versions(self, object_id):
            return {"versions": [{"version": VERSION}, {"version": OTHER_VERSION}]}

        def get_object(self, object_id, version=None, **kwargs):
            newer = object_body()
            newer["modified"] = OTHER_VERSION
            return {"objects": [newer]}

    collection = NewerVersionCollection()
    comparison = compare_withdrawal_intents(collection, [withdrawal_message()])

    assert len(comparison.unknown) == 1
    assert comparison.unknown[0].reason == "object_version_mismatch"


def test_expected_value_mismatch_does_not_remove_a_different_annotation():
    collection = FakePreciseCollection()
    message = withdrawal_message()
    message["expected_value"] = {"text": "different annotation"}
    comparison = compare_withdrawal_intents(collection, [message])

    assert len(comparison.unknown) == 1
    assert comparison.unknown[0].reason == "expected_value_mismatch"


def test_observation_body_path_is_out_of_scope_even_for_a_precise_service():
    collection = FakePreciseCollection()
    message = withdrawal_message(path="x_observation_body.summary")
    message.pop("expected_value")
    run = withdraw_annotations(collection, [message])

    assert len(run.unknown) == 1
    assert run.unknown[0].status == UNKNOWN
    assert run.unknown[0].assessment.reason == "field_path_outside_annotation_scope"
    assert collection.body == object_body()


def test_executor_verifies_body_and_non_target_annotations():
    class CollateralDamageCollection(FakePreciseCollection):
        def withdraw_annotation(self, object_id=None, object_version=None,
                                version=None, field_path=None, expected_value=None):
            self.body["x_observation_body"]["summary"] = "changed"
            del self.body["x_public_annotations"]["approved"]

    collection = CollateralDamageCollection()
    comparison = compare_withdrawal_intents(collection, [withdrawal_message()])
    run = execute_withdrawal_comparison(collection, comparison)

    assert len(run.failed) == 1
    assert run.failed[0].status == FAILED
    assert run.failed[0].reason == "object_body_or_non_target_fields_changed"


def test_intent_parser_merges_duplicates_and_rejects_body_root_path():
    intent = WithdrawalIntent.from_message(withdrawal_message())
    intents = build_withdrawal_intents([intent, withdrawal_message()])
    assert len(intents) == 1

    with pytest.raises(InvalidArgumentsError):
        WithdrawalIntent.from_message({"version": VERSION, "field_path": "/"})

    comparison = compare_withdrawal_intents(FakePreciseCollection(), [{
        "object_id": OBJECT_ID, "object_version": VERSION, "field_path": "/"
    }])
    assert len(comparison.unknown) == 1
    assert comparison.unknown[0].reason.startswith("invalid_field_path")
