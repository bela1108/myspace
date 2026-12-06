from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock
from uuid import UUID

from dissect.etl.correlation import (
    STATUS_CHINESE_LABELS,
    CorrelationEngine,
    CorrelationStatus,
    correlate_records,
    observation_from_etl_event,
)
from dissect.etl.headers.event import ExtType

UTC = timezone.utc
BASE_TIME = datetime(2026, 12, 7, 9, 0, tzinfo=UTC)
SHARED_PROVIDER = "provider-shared-handhelds"
REINSTALL_MARKER = {
    "marker_id": "reinstall-group-a-number-7",
    "at": BASE_TIME + timedelta(minutes=60),
    "provider_id": SHARED_PROVIDER,
    "source_group": "group-a",
    "subject_id": "7",
}


def at(minutes: float) -> datetime:
    return BASE_TIME + timedelta(minutes=minutes)


def build_records() -> list[dict]:
    return [
        {
            "record_id": "a-old-1",
            "timestamp": at(0),
            "provider_id": SHARED_PROVIDER,
            "source_group": "group-a",
            "subject_id": "7",
            "session_id": "session-a-old",
            "evidence": {"installation_fingerprint": "fingerprint-a-old"},
        },
        {
            "record_id": "a-old-2",
            "timestamp": at(5),
            "provider_id": SHARED_PROVIDER,
            "source_group": "group-a",
            "subject_id": "7",
            "session_id": "session-a-old",
            "evidence": {"installation_fingerprint": "fingerprint-a-old"},
        },
        {
            "record_id": "b-1",
            "timestamp": at(20),
            "provider_id": SHARED_PROVIDER,
            "source_group": "group-b",
            "subject_id": "7",
            "session_id": "session-b",
            "evidence": {"installation_fingerprint": "fingerprint-b"},
        },
        {
            "record_id": "b-2",
            "timestamp": at(25),
            "provider_id": SHARED_PROVIDER,
            "source_group": "group-b",
            "subject_id": "7",
            "session_id": "session-b",
            "evidence": {"installation_fingerprint": "fingerprint-b"},
        },
        {
            "record_id": "a-new-1",
            "timestamp": at(65),
            "provider_id": SHARED_PROVIDER,
            "source_group": "group-a",
            "subject_id": "7",
            "session_id": "session-a-new",
            "evidence": {"installation_fingerprint": "fingerprint-a-new"},
        },
        {
            "record_id": "a-new-2",
            "timestamp": at(70),
            "provider_id": SHARED_PROVIDER,
            "source_group": "group-a",
            "subject_id": "7",
            "session_id": "session-a-new",
            "evidence": {"installation_fingerprint": "fingerprint-a-new"},
        },
        {
            "record_id": "c-1",
            "timestamp": at(80),
            "provider_id": SHARED_PROVIDER,
            "source_group": "group-c",
            "subject_id": "9",
        },
        {
            "record_id": "c-2",
            "timestamp": at(85),
            "provider_id": SHARED_PROVIDER,
            "source_group": "group-c",
            "subject_id": "9",
        },
        {"record_id": "unknown-1", "timestamp": at(90)},
    ]


def build_sessions() -> list[dict]:
    return [
        {
            "session_id": "session-a-old",
            "started_at": at(-2),
            "provider_id": SHARED_PROVIDER,
            "source_group": "group-a",
        },
        {
            "session_id": "session-b",
            "started_at": at(18),
            "provider_id": SHARED_PROVIDER,
            "source_group": "group-b",
        },
        {
            "session_id": "session-a-new",
            "started_at": at(60),
            "provider_id": SHARED_PROVIDER,
            "source_group": "group-a",
        },
    ]


def test_reinstall_marker_splits_reused_number_but_keeps_session_evidence() -> None:
    result = correlate_records(
        build_records(),
        reinstall_markers=[REINSTALL_MARKER],
        sessions=build_sessions(),
    )

    confirmed_members = [
        set(cluster.record_ids) for cluster in result.clusters if cluster.status is CorrelationStatus.CONFIRMED
    ]
    assert {"a-old-1", "a-old-2"} in confirmed_members
    assert {"a-new-1", "a-new-2"} in confirmed_members
    assert {"b-1", "b-2"} in confirmed_members
    assert not any({"a-old-1", "a-new-1"} <= set(cluster.record_ids) for cluster in result.clusters)

    old_to_new = result.relation_between("a-old-1", "a-new-1")
    assert old_to_new is not None
    assert old_to_new.status is CorrelationStatus.SAME_IDENTIFIER_ONLY
    assert old_to_new.reinstall_separated is True
    assert any(
        window_id in old_to_new.window_ids
        for window_id in ("window-identifier-provider-shared-handhelds-group-a-7-epoch-0",)
    )
    assert any(window_id.endswith("group-a-7-epoch-1") for window_id in old_to_new.window_ids)

    assert result.relation_between("a-new-1", "a-new-2").status is CorrelationStatus.CONFIRMED
    assert result.relation_between("a-old-1", "a-old-2").status is CorrelationStatus.CONFIRMED

    cross_group = result.relation_between("a-old-1", "b-1")
    assert cross_group is not None
    assert cross_group.status is CorrelationStatus.SAME_IDENTIFIER_ONLY
    assert cross_group.reinstall_separated is False

    identifier_pair = result.relation_between("c-1", "c-2")
    assert identifier_pair is not None
    assert identifier_pair.status is CorrelationStatus.SAME_IDENTIFIER_ONLY
    assert result.cluster_for("c-1").status is CorrelationStatus.SAME_IDENTIFIER_ONLY
    assert result.cluster_for("unknown-1").status is CorrelationStatus.UNKNOWN_SOURCE

    lineage = next(lineage for lineage in result.identifier_lineages if lineage.subject_id == "7")
    assert [epoch.record_ids for epoch in lineage.epochs] == [
        ["a-old-1", "a-old-2"],
        ["b-1", "b-2"],
        ["a-new-1", "a-new-2"],
    ]
    assert lineage.epochs[0].marker_ids == ["reinstall-group-a-number-7"]
    assert lineage.epochs[1].marker_ids == []
    assert lineage.epochs[2].marker_ids == ["reinstall-group-a-number-7"]

    assert json.dumps(result.to_dict(), ensure_ascii=False)
    assert result.relation_counts()[CorrelationStatus.CONFIRMED.value] == 3
    assert result.relation_counts()[CorrelationStatus.SAME_IDENTIFIER_ONLY.value] >= 7


def test_later_marker_recomputes_previous_identifier_merge() -> None:
    records = [record for record in build_records() if record["record_id"].startswith("a-")]
    sessions = [session for session in build_sessions() if session["session_id"].startswith("session-a")]
    engine = CorrelationEngine(records, sessions=sessions)

    before = engine.recompute()
    before_relation = before.relation_between("a-old-1", "a-new-1")
    assert before_relation is not None
    assert before_relation.status is CorrelationStatus.SAME_IDENTIFIER_ONLY
    assert before_relation.reinstall_separated is False
    before_lineage = next(lineage for lineage in before.identifier_lineages if lineage.subject_id == "7")
    assert before_lineage.epochs[0].record_ids == ["a-old-1", "a-old-2", "a-new-1", "a-new-2"]

    engine.add_reinstall_marker(REINSTALL_MARKER)
    after = engine.recompute()

    assert after.marker_version == 1
    assert engine.result is after
    after_relation = after.relation_between("a-old-1", "a-new-1")
    assert after_relation is not None
    assert after_relation.reinstall_separated is True
    assert after.relation_between("a-new-1", "a-new-2").status is CorrelationStatus.CONFIRMED
    assert any(change.change_type == "reinstall_marker_discovered" for change in after.changes)
    assert any(change.change_type == "reinstall_separation_applied" for change in after.changes)
    after_lineage = next(lineage for lineage in after.identifier_lineages if lineage.subject_id == "7")
    assert [epoch.record_ids for epoch in after_lineage.epochs] == [
        ["a-old-1", "a-old-2"],
        ["a-new-1", "a-new-2"],
    ]


def test_reinstall_marker_splits_bare_subject_number_cohorts() -> None:
    records = [
        {
            "record_id": "bare-old-1",
            "timestamp": at(0),
            "provider_id": SHARED_PROVIDER,
            "source_group": "group-a",
            "subject_id": "100",
        },
        {
            "record_id": "bare-old-2",
            "timestamp": at(1),
            "provider_id": SHARED_PROVIDER,
            "source_group": "group-a",
            "subject_id": "100",
        },
        {
            "record_id": "bare-new-1",
            "timestamp": at(65),
            "provider_id": SHARED_PROVIDER,
            "source_group": "group-a",
            "subject_id": "100",
        },
        {
            "record_id": "bare-new-2",
            "timestamp": at(70),
            "provider_id": SHARED_PROVIDER,
            "source_group": "group-a",
            "subject_id": "100",
        },
    ]
    marker = {
        **REINSTALL_MARKER,
        "marker_id": "reinstall-group-a-100",
        "at": at(60),
        "subject_id": "100",
    }

    result = correlate_records(records, reinstall_markers=[marker])
    old_cluster = result.cluster_for("bare-old-1")
    new_cluster = result.cluster_for("bare-new-1")

    assert old_cluster is not None
    assert new_cluster is not None
    assert old_cluster.cluster_id != new_cluster.cluster_id
    assert old_cluster.status is CorrelationStatus.SAME_IDENTIFIER_ONLY
    assert new_cluster.status is CorrelationStatus.SAME_IDENTIFIER_ONLY
    assert set(old_cluster.record_ids) == {"bare-old-1", "bare-old-2"}
    assert set(new_cluster.record_ids) == {"bare-new-1", "bare-new-2"}

    cross_epoch = result.relation_between("bare-old-1", "bare-new-1")
    assert cross_epoch is not None
    assert cross_epoch.status is CorrelationStatus.SAME_IDENTIFIER_ONLY
    assert cross_epoch.reinstall_separated is True

    same_epoch = result.relation_between("bare-old-1", "bare-old-2")
    assert same_epoch is not None
    assert same_epoch.status is CorrelationStatus.SAME_IDENTIFIER_ONLY
    assert same_epoch.reinstall_separated is False

    lineage = next(lineage for lineage in result.identifier_lineages if lineage.subject_id == "100")
    assert [epoch.record_ids for epoch in lineage.epochs] == [
        ["bare-old-1", "bare-old-2"],
        ["bare-new-1", "bare-new-2"],
    ]


def test_etl_event_adapter_uses_header_extensions_and_independent_payload_evidence() -> None:
    assert STATUS_CHINESE_LABELS[CorrelationStatus.CONFIRMED] == "确认属于同一主体"
    assert STATUS_CHINESE_LABELS[CorrelationStatus.SAME_IDENTIFIER_ONLY] == "只出现同编号"
    assert STATUS_CHINESE_LABELS[CorrelationStatus.UNKNOWN_SOURCE] == "来源不明"

    activity_id = UUID("11111111-1111-1111-1111-111111111111")
    provider_id = UUID("22222222-2222-2222-2222-222222222222")
    extensions = [
        {"ExtType": ExtType.TS_ID, "SessionId": 42},
        {"ExtType": ExtType.RELATED_ACTIVITY_ID, "Guid": str(activity_id)},
    ]

    def make_event(record_name: str, correlation_id: str) -> Mock:
        header = Mock()
        header.timestamp = at(0)
        header.provider_id = provider_id
        header.process_id = 100
        header.thread_id = 200
        header.additional_header_fields.return_value = {
            "ThreadId": 200,
            "ProcessId": 100,
            "ActivityId": str(activity_id),
            "Extensions": extensions,
        }
        event = Mock()
        event.header = header
        event.event_values.return_value = {
            "ThreadId": 200,
            "ProcessId": 100,
            "ActivityId": str(activity_id),
            "SubjectNumber": "42",
            "CorrelationId": correlation_id,
            "Extensions": extensions,
        }
        return event

    first = observation_from_etl_event(make_event("first", "vendor-correlation-key"), record_id="etl-1")
    second = observation_from_etl_event(make_event("second", "vendor-correlation-key"), record_id="etl-2")
    assert first.subject_id == "42"
    assert first.provider_id == str(provider_id)

    result = correlate_records(
        [first, second],
        sessions=[{"session_id": "42", "started_at": at(-1), "provider_id": str(provider_id)}],
    )
    relation = result.relation_between("etl-1", "etl-2")
    assert relation is not None
    assert relation.status is CorrelationStatus.CONFIRMED
    assert any("vendor-correlation-key" in evidence for evidence in relation.evidence)
    assert any("relatedactivityguid" in evidence for evidence in relation.evidence)


def test_different_providers_do_not_merge_on_shared_evidence_value() -> None:
    result = correlate_records(
        [
            {
                "record_id": "p1",
                "timestamp": at(0),
                "provider_id": "provider-a",
                "evidence": {"correlation_id": "same"},
            },
            {
                "record_id": "p2",
                "timestamp": at(1),
                "provider_id": "provider-b",
                "evidence": {"correlation_id": "same"},
            },
        ]
    )
    assert result.relation_between("p1", "p2") is None
    assert all(cluster.status is CorrelationStatus.UNKNOWN_SOURCE for cluster in result.clusters)
