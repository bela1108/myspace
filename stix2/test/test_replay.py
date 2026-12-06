import stix2
from stix2.replay import render_replay_report, replay_point_in_time


INDICATOR_ID = "indicator--replay"
MALWARE_ID = "malware--replay"
CAMPAIGN_ID = "campaign--replay"
ATTACK_PATTERN_ID = "attack-pattern--replay"
UNKNOWN_ID = "note--no-receipt"
DANGLING_TARGET_ID = "infrastructure--no-receipt"
DANGLING_RELATIONSHIP_ID = "relationship--dangling"
RELATIONSHIP_IDS = [
    "relationship--one",
    "relationship--two",
    "relationship--three",
]
OPINION_ID = "opinion--counter"


def _base(object_id, object_type, **kwargs):
    data = {
        "id": object_id,
        "type": object_type,
        "spec_version": "2.1",
        "created": "2024-01-01T00:00:00.000Z",
        "modified": "2024-01-01T00:00:00.000Z",
    }
    data.update(kwargs)
    return data


def _relationship(relationship_id, source_ref, target_ref, relationship_type, **kwargs):
    return _base(
        relationship_id,
        "relationship",
        relationship_type=relationship_type,
        source_ref=source_ref,
        target_ref=target_ref,
        **kwargs,
    )


def _fixture():
    indicator = _base(
        INDICATOR_ID,
        "indicator",
        name="Replay indicator",
        pattern="[file:hashes.'SHA-256' = 'a']",
        pattern_type="stix",
        valid_from="2024-01-01T00:00:00.000Z",
    )
    malware = _base(MALWARE_ID, "malware", name="Replay malware", is_family=False)
    campaign = _base(CAMPAIGN_ID, "campaign", name="Replay campaign")
    attack_pattern = _base(
        ATTACK_PATTERN_ID,
        "attack-pattern",
        name="Replay technique",
    )
    unknown = _base(UNKNOWN_ID, "note", content="No first receipt")
    dangling_target = _base(
        DANGLING_TARGET_ID,
        "infrastructure",
        name="No receipt infrastructure",
    )

    relationships = [
        _relationship(
            RELATIONSHIP_IDS[0], INDICATOR_ID, MALWARE_ID, "indicates",
        ),
        _relationship(
            RELATIONSHIP_IDS[1], MALWARE_ID, CAMPAIGN_ID, "related-to",
        ),
        _relationship(
            RELATIONSHIP_IDS[2], CAMPAIGN_ID, ATTACK_PATTERN_ID, "uses",
        ),
    ]
    counter = _base(
        OPINION_ID,
        "opinion",
        opinion="disagree",
        explanation="Later review disagrees with the indicator relationship.",
        object_refs=[RELATIONSHIP_IDS[0]],
        modified="2024-02-05T00:00:00.000Z",
    )
    dangling_relationship = _relationship(
        DANGLING_RELATIONSHIP_ID,
        INDICATOR_ID,
        DANGLING_TARGET_ID,
        "indicates",
    )
    objects = [
        indicator,
        malware,
        campaign,
        attack_pattern,
        unknown,
        dangling_target,
        *relationships,
        dangling_relationship,
        counter,
    ]
    receipts = [
        {"object_ref": INDICATOR_ID, "received": "2024-01-10T08:00:00.000Z"},
        {"object_ref": MALWARE_ID, "received": "2024-01-10T08:05:00.000Z"},
        {"object_ref": CAMPAIGN_ID, "received": "2024-01-10T08:10:00.000Z"},
        {"object_ref": ATTACK_PATTERN_ID, "received": "2024-01-10T08:15:00.000Z"},
        {
            "object_ref": RELATIONSHIP_IDS[0],
            "received": "2024-01-10T09:00:00.000Z",
        },
        {
            "object_ref": RELATIONSHIP_IDS[1],
            "received": "2024-01-10T09:05:00.000Z",
        },
        {
            "object_ref": RELATIONSHIP_IDS[2],
            "received": "2024-01-10T09:10:00.000Z",
        },
        {
            "object_ref": DANGLING_RELATIONSHIP_ID,
            "received": "2024-01-10T09:12:00.000Z",
        },
        {
            "object_ref": OPINION_ID,
            "received": "2024-02-10T10:00:00.000Z",
        },
    ]
    return objects, receipts


def test_replay_builds_only_report_time_provable_graph():
    objects, receipts = _fixture()

    result = replay_point_in_time(
        objects,
        receipts,
        "2024-01-31T23:59:59.000Z",
    )

    assert len(result["relationships"]) == 3
    assert [item["id"] for item in result["relationships"]] == RELATIONSHIP_IDS[:3]
    assert len(result["graph"]["edges"]) == 3
    assert UNKNOWN_ID not in result["objects"]
    assert {
        "object_ref": UNKNOWN_ID,
        "reason": "missing_first_receipt",
    } in result["not_known_at_cutoff"]
    assert {
        "object_ref": OPINION_ID,
        "first_received": stix2.utils.parse_into_datetime(
            "2024-02-10T10:00:00.000Z",
        ),
    } in result["later_received"]
    assert all(
        item["object_ref"] != OPINION_ID
        for item in result["not_known_at_cutoff"]
    )
    assert DANGLING_RELATIONSHIP_ID not in [
        item["id"]
        for item in result["relationships"]
    ]
    unsupported = next(
        item
        for item in result["unsupported_relationships"]
        if item["id"] == DANGLING_RELATIONSHIP_ID
    )
    assert unsupported["missing_refs"] == [DANGLING_TARGET_ID]


def test_replay_separates_source_dates_from_receipt_dates():
    objects, receipts = _fixture()

    result = replay_point_in_time(
        objects,
        receipts,
        "2024-01-31T23:59:59.000Z",
    )
    relationship = result["objects"][RELATIONSHIP_IDS[0]]

    assert stix2.utils.format_datetime(relationship["source_modified"]) == (
        "2024-01-01T00:00:00Z"
    )
    assert stix2.utils.format_datetime(relationship["version_received"]) == (
        "2024-01-10T09:00:00Z"
    )


def test_later_review_is_listed_as_counter_evidence_only():
    objects, receipts = _fixture()

    result = replay_point_in_time(
        objects,
        receipts,
        "2024-01-31T23:59:59.000Z",
    )

    assert len(result["later_counter_evidence"]) == 1
    counter = result["later_counter_evidence"][0]
    assert counter["object_ref"] == OPINION_ID
    assert counter["object"]["opinion"] == "disagree"
    assert stix2.utils.format_datetime(counter["version_received"]) == (
        "2024-02-10T10:00:00Z"
    )


def test_object_level_receipt_property_can_establish_first_receipt():
    visible_object = _base(
        "indicator--embedded-receipt",
        "indicator",
        name="Embedded receipt",
        pattern="[file:hashes.'SHA-256' = 'b']",
        pattern_type="stix",
        valid_from="2024-01-01T00:00:00.000Z",
        x_received="2024-01-10T08:00:00.000Z",
    )

    result = replay_point_in_time(
        [visible_object],
        [],
        "2024-01-31T23:59:59.000Z",
    )

    assert "indicator--embedded-receipt" in result["objects"]
    assert result["not_known_at_cutoff"] == []


def test_tuple_receipts_are_supported():
    obj = _base(
        "indicator--tuple-receipt",
        "indicator",
        name="Tuple receipt",
        pattern="[file:hashes.'SHA-256' = 'c']",
        pattern_type="stix",
        valid_from="2024-01-01T00:00:00.000Z",
    )

    result = replay_point_in_time(
        [obj],
        [("indicator--tuple-receipt", "2024-01-10T08:00:00.000Z")],
        "2024-01-31T23:59:59.000Z",
    )

    assert "indicator--tuple-receipt" in result["objects"]


def test_custom_review_property_is_counter_evidence():
    review = _base(
        "x-review--custom",
        "x-review",
        x_counter_evidence=True,
        modified="2024-02-05T00:00:00.000Z",
    )

    result = replay_point_in_time(
        [review],
        [
            {
                "object_ref": "x-review--custom",
                "received": "2024-02-10T10:00:00.000Z",
            },
        ],
        "2024-01-31T23:59:59.000Z",
    )

    assert len(result["later_counter_evidence"]) == 1
    assert result["later_counter_evidence"][0]["object_ref"] == (
        "x-review--custom"
    )
    assert "x-review--custom" not in result["objects"]


def test_render_replay_report_contains_required_sections():
    objects, receipts = _fixture()
    result = replay_point_in_time(
        objects,
        receipts,
        "2024-01-31T23:59:59.000Z",
    )

    report = render_replay_report(result)

    assert "## 当时可证关系" in report
    assert "## 后续反证（旁列，不回写入当时图）" in report
    assert "## 截止后首次收件对象" in report
    assert "## 不能标为当时已知" in report
    assert "2024-01-01T00:00:00Z" in report
    assert "2024-01-10T09:00:00Z" in report
