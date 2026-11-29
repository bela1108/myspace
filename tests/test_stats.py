import json
import pathlib

import pytest

import ijson
from ijson import common


FIXTURE_DIR = pathlib.Path(__file__).parent / "stats_fixtures"


def load_fixture(name):
    return (FIXTURE_DIR / name).read_bytes()


def consume_incomplete(backend, data, stats):
    with pytest.raises(common.IncompleteJSONError):
        for event in backend.parse(data):
            stats.send(event)


def test_complete_groups_are_disclosed_at_threshold(backend):
    stats = ijson.count_completed_objects(
        backend.parse(load_fixture("complete_groups.json")),
        "item",
        "purpose",
        key_field="record_id",
        minimum_group_size=2,
    )

    report = stats.report()

    assert report == {
        "total_completed_objects": 3,
        "total_unique_members": 3,
        "total_duplicate_objects": 0,
        "minimum_group_size": 2,
        "groups": [
            {
                "purpose": "research",
                "completed_objects": 2,
                "unique_members": 2,
                "duplicate_objects": 0,
            }
        ],
        "redacted": {
            "purpose": "redacted",
            "completed_objects": 1,
            "unique_members": 1,
            "duplicate_objects": 0,
        },
    }
    assert (
        sum(group["completed_objects"] for group in report["groups"])
        + report["redacted"]["completed_objects"]
        == report["total_completed_objects"]
    )
    serialized_report = json.dumps(report)
    assert "p1" not in serialized_report
    assert "p2" not in serialized_report
    assert "p3" not in serialized_report


def test_unfinished_object_is_not_counted(backend):
    stats = ijson.EventStats(
        "item",
        "purpose",
        key_field="record_id",
        minimum_group_size=2,
    )

    consume_incomplete(backend, load_fixture("incomplete_group.json"), stats)

    report = stats.report()
    assert report["total_completed_objects"] == 2
    assert report["total_unique_members"] == 2
    assert report["groups"] == [
        {
            "purpose": "research",
            "completed_objects": 2,
            "unique_members": 2,
            "duplicate_objects": 0,
        }
    ]
    assert report["redacted"]["completed_objects"] == 0
    assert "support" not in json.dumps(report)
    assert "p3" not in json.dumps(report)


def test_duplicate_people_are_counted_once_as_members(backend):
    stats = ijson.count_completed_objects(
        backend.parse(load_fixture("duplicate_people.json")),
        "item",
        "purpose",
        key_field="record_id",
        minimum_group_size=2,
    )

    report = stats.report()

    assert report["total_completed_objects"] == 4
    assert report["total_unique_members"] == 3
    assert report["total_duplicate_objects"] == 1
    assert report["groups"] == [
        {
            "purpose": "research",
            "completed_objects": 3,
            "unique_members": 2,
            "duplicate_objects": 1,
        }
    ]
    assert report["redacted"] == {
        "purpose": "redacted",
        "completed_objects": 1,
        "unique_members": 1,
        "duplicate_objects": 0,
    }
    assert "p1" not in json.dumps(report)
    assert "Alice Duplicate" not in json.dumps(report)


def test_start_map_does_not_count_an_object():
    stats = ijson.EventStats(
        "item",
        "purpose",
        key_field="record_id",
    )

    stats.send(("item", "start_map", None))
    stats.send(("item", "map_key", "record_id"))
    stats.send(("item.record_id", "string", "p1"))
    stats.send(("item", "map_key", "purpose"))
    stats.send(("item.purpose", "string", "research"))

    assert stats.report()["total_completed_objects"] == 0

    stats.send(("item", "end_map", None))

    assert stats.report()["total_completed_objects"] == 1


def test_nested_containers_do_not_close_matching_object(backend):
    data = b"""[
      {
        "record_id": "p1",
        "purpose": "research",
        "details": {"tags": ["a", {"nested": true}]}
      },
      {
        "record_id": "p2",
        "purpose": "research",
        "details": {}
      }
    ]"""
    stats = ijson.EventStats(
        "item",
        "purpose",
        key_field="record_id",
    )

    for event in backend.parse(data):
        stats.send(event)

    report = stats.report()
    assert report["total_completed_objects"] == 2
    assert report["total_unique_members"] == 2


def test_nested_fields_with_same_names_are_not_used(backend):
    data = b"""[
      {
        "record_id": "p1",
        "purpose": "research",
        "details": {
          "record_id": "internal-value",
          "purpose": "other"
        }
      }
    ]"""
    stats = ijson.EventStats(
        "item",
        "purpose",
        key_field="record_id",
    )

    for event in backend.parse(data):
        stats.send(event)

    report = stats.report()
    assert report["groups"] == [
        {
            "purpose": "research",
            "completed_objects": 1,
            "unique_members": 1,
            "duplicate_objects": 0,
        }
    ]


def test_missing_required_fields_are_rejected_at_completion():
    stats = ijson.EventStats(
        "item",
        "purpose",
        key_field="record_id",
    )

    with pytest.raises(ValueError, match="association key"):
        for event in ijson.parse(b'[{"purpose": "research"}]'):
            stats.send(event)


def test_without_association_key_each_completed_object_is_a_member(backend):
    stats = ijson.count_completed_objects(
        backend.parse(b'[{"purpose": "research"},{"purpose": "support"}]'),
        "item",
        "purpose",
        minimum_group_size=2,
    )

    report = stats.report()

    assert report["total_completed_objects"] == 2
    assert report["total_unique_members"] == 2
    assert report["redacted"]["completed_objects"] == 2
    assert report["redacted"]["unique_members"] == 2
