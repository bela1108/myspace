from __future__ import annotations

import typing

import pytest

from event_provenance import (
    ChannelEvidence,
    CollectorRecord,
    Observation,
    Provenance,
    build_report,
    classify,
    observations_from_archive,
    observations_from_evtx,
)

if typing.TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


def test_evtx_local_write(get_absolute_path: Callable[[str], Path]) -> None:
    observations = list(observations_from_evtx(get_absolute_path("_data/TestLogX.evtx")))

    assert len(observations) == 5
    for observation in observations:
        assert observation.provider_name == "TestAppX"
        assert observation.evidence.complete
        assert not observation.serialized_only

        attribution = classify(observation)
        assert attribution.provenance is Provenance.LOCAL_WRITE
        assert attribution.writer == "local event log service on DESKTOP-PJOQLJS"
        assert attribution.signable


def test_forwarded_copy_via_channel() -> None:
    observation = Observation(
        source="archive[0]",
        message="Test log message, information",
        provider_name="TestAppX",
        evidence=ChannelEvidence(channel="ForwardedEvents", event_record_id=42, computer="DESKTOP-PJOQLJS"),
        collector=CollectorRecord(collector="wef-subscription-01", forwarded=True),
    )

    attribution = classify(observation)

    # The provider self-reports as TestAppX, but the forwarding channel proves
    # the writer of record is the forwarding service.
    assert attribution.provenance is Provenance.FORWARDED_COPY
    assert attribution.writer == "wef-subscription-01"
    assert attribution.signable


def test_serialized_only_cannot_prove_local_write() -> None:
    observation = Observation(source="archive[0]", message="Test log message, information")

    attribution = classify(observation)

    assert observation.serialized_only
    assert attribution.provenance is Provenance.SERIALIZED_ONLY
    assert not attribution.signable


def test_conflicting_collector_record_not_signable() -> None:
    observation = Observation(
        source="archive[0]",
        message="Test log message, information",
        evidence=ChannelEvidence(channel="ForwardedEvents", event_record_id=42, computer="DESKTOP-PJOQLJS"),
        collector=CollectorRecord(collector="wef-subscription-01", forwarded=False),
    )

    attribution = classify(observation)

    assert attribution.provenance is Provenance.CONFLICT
    assert not attribution.signable


def test_same_message_two_independent_observations(get_absolute_path: Callable[[str], Path]) -> None:
    evtx_observations = list(observations_from_evtx(get_absolute_path("_data/TestLogX.evtx")))
    local = evtx_observations[0]

    archive_entries = [
        # Forwarded copy of the same message, with full channel evidence.
        {
            "message": "Test log message, information",
            "provider_name": "TestAppX",
            "channel": "ForwardedEvents",
            "event_record_id": 42,
            "computer": "DESKTOP-PJOQLJS",
            "collector": "wef-subscription-01",
            "forwarded": True,
        },
        # Serialized-only copy: same translated text, no channel evidence.
        {"message": "Test log message, information"},
    ]
    observations = [local, *observations_from_archive(archive_entries)]

    reports = build_report(observations)

    assert len(reports) == 1
    report = reports[0]
    assert report.message == "Test log message, information"

    # The same message is three independent observations, not duplicates.
    provenances = [attribution.provenance for attribution in report.attributions]
    assert provenances == [Provenance.LOCAL_WRITE, Provenance.FORWARDED_COPY, Provenance.SERIALIZED_ONLY]

    # The serialized-only observation blocks sign-off for the whole message.
    assert not report.signable


def test_complete_channel_evidence_report_is_signable(get_absolute_path: Callable[[str], Path]) -> None:
    evtx_observations = list(observations_from_evtx(get_absolute_path("_data/TestLogX.evtx")))
    local = evtx_observations[0]

    archive_entries = [
        {
            "message": "Test log message, information",
            "provider_name": "TestAppX",
            "channel": "ForwardedEvents",
            "event_record_id": 42,
            "computer": "DESKTOP-PJOQLJS",
            "collector": "wef-subscription-01",
            "forwarded": True,
        }
    ]
    observations = [local, *observations_from_archive(archive_entries)]

    (report,) = build_report(observations)

    # Both observations carry complete, consistent channel evidence.
    assert report.signable


def test_same_record_seen_twice_is_merged(get_absolute_path: Callable[[str], Path]) -> None:
    evtx_observations = list(observations_from_evtx(get_absolute_path("_data/TestLogX.evtx")))
    local = evtx_observations[0]

    archive_entries = [
        {
            "message": local.message,
            "provider_name": "TestAppX",
            "channel": local.evidence.channel,
            "event_record_id": local.evidence.event_record_id,
            "computer": local.evidence.computer,
        }
    ]
    observations = [local, *observations_from_archive(archive_entries)]

    (report,) = build_report(observations)

    # Identical channel evidence means the archive entry is the same record.
    assert len(report.attributions) == 1
    assert report.signable


def test_provider_name_does_not_override_channel_evidence() -> None:
    observation = Observation(
        source="archive[0]",
        message="Test log message, information",
        provider_name="Microsoft-Windows-Security-Auditing",
        evidence=ChannelEvidence(channel="ForwardedEvents", event_record_id=7, computer="WEB-01"),
    )

    attribution = classify(observation)

    assert attribution.provenance is Provenance.FORWARDED_COPY
    assert any("self-reported" in reason for reason in attribution.reasons)


@pytest.mark.parametrize(
    "entry",
    [
        {"message": "partial", "channel": "Security"},
        {"message": "partial", "channel": "Security", "computer": "WEB-01"},
        {"message": "partial", "event_record_id": 9, "computer": "WEB-01"},
    ],
)
def test_incomplete_channel_evidence_is_not_signable(entry: dict) -> None:
    (observation,) = observations_from_archive([entry])

    attribution = classify(observation)

    assert not attribution.signable
