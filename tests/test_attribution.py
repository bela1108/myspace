from __future__ import annotations

import pytest

from dissect.etl.attribution import (
    AttributionStatus,
    DriverCandidate,
    EvidenceKind,
    EvidenceState,
    TrustBoundary,
    attribute_driver_activity,
)

SAME_DISPLAY_NAME = "Contoso Virtual Driver"
PROVIDER_GUID = "11111111-1111-1111-1111-111111111111"


def driver(version: str, **evidence: object) -> DriverCandidate:
    return DriverCandidate(
        display_name=SAME_DISPLAY_NAME,
        provider_guid=PROVIDER_GUID,
        version=version,
        loaded=evidence.get("loaded"),
        file=evidence.get("file"),
        registry_description=evidence.get("registry_description", evidence.get("registered")),
        manifest_registration=evidence.get("manifest_registration", evidence.get("registered")),
        archive_registration=evidence.get("archive_registration"),
        installation_ledger=evidence.get("installation_ledger"),
    )


def test_loaded_driver_is_attributed_to_proven_installation() -> None:
    registered_only = driver("1.0.0", registered=EvidenceState.PRESENT, file=EvidenceState.PRESENT)
    loaded = driver(
        "2.0.0",
        registered=EvidenceState.PRESENT,
        file=EvidenceState.PRESENT,
        loaded=EvidenceState.PRESENT,
        installation_ledger={
            "version": "2.0.0",
            "source": "trusted-installer",
            "trust_boundary": TrustBoundary.TRUSTED,
        },
    )

    result = attribute_driver_activity(
        provider_guid=PROVIDER_GUID,
        display_name=SAME_DISPLAY_NAME,
        candidates=[registered_only, loaded],
    )

    assert result.status is AttributionStatus.ATTRIBUTED
    assert result.attributed_candidate == loaded
    assert result.attributed_version == "2.0.0"
    assert result.evidence[EvidenceKind.LOADED].state is EvidenceState.PRESENT
    assert result.evidence[EvidenceKind.FILE].state is EvidenceState.PRESENT
    assert result.evidence[EvidenceKind.REGISTRY_DESCRIPTION].state is EvidenceState.PRESENT
    assert result.evidence[EvidenceKind.MANIFEST_OR_ARCHIVE_REGISTRATION].state is EvidenceState.PRESENT


def test_same_display_name_without_load_witness_is_not_attributed() -> None:
    registered_only = driver(
        "1.0.0",
        registered=EvidenceState.PRESENT,
        file=EvidenceState.PRESENT,
        installation_ledger={
            "version": "1.0.0",
            "source": "trusted-installer",
            "trust_boundary": TrustBoundary.TRUSTED,
        },
    )
    loaded = driver(
        "2.0.0",
        registered=EvidenceState.PRESENT,
        file=EvidenceState.PRESENT,
        loaded=EvidenceState.PRESENT,
    )

    result = attribute_driver_activity(
        provider_guid=PROVIDER_GUID,
        display_name=SAME_DISPLAY_NAME,
        candidates=[registered_only, loaded],
    )

    unresolved = result.unresolved_candidates[0]
    assert unresolved.candidate is registered_only
    assert unresolved.missing_evidence == (EvidenceKind.LOADED,)
    assert unresolved.reasons == ("missing required load witness",)


def test_file_and_registration_do_not_count_as_loading() -> None:
    candidate = driver(
        "1.0.0",
        registered=EvidenceState.PRESENT,
        archive_registration=EvidenceState.PRESENT,
        file=EvidenceState.PRESENT,
    )

    result = attribute_driver_activity(PROVIDER_GUID, SAME_DISPLAY_NAME, [candidate])

    assert result.status is AttributionStatus.UNATTRIBUTED
    assert result.attributed_candidate is None
    assert result.attributed_version is None
    assert EvidenceKind.LOADED in result.unresolved_candidates[0].missing_evidence


def test_archive_registration_does_not_substitute_for_file_or_loading() -> None:
    candidate = driver(
        "1.0.0",
        registered=EvidenceState.PRESENT,
        archive_registration=EvidenceState.PRESENT,
        file=EvidenceState.ABSENT,
        loaded=EvidenceState.ABSENT,
        installation_ledger={
            "version": "1.0.0",
            "source": "trusted-installer",
            "trust_boundary": TrustBoundary.TRUSTED,
        },
    )

    result = attribute_driver_activity(PROVIDER_GUID, SAME_DISPLAY_NAME, [candidate])

    unresolved = result.unresolved_candidates[0]
    assert unresolved.missing_evidence[:2] == (EvidenceKind.LOADED, EvidenceKind.FILE)
    assert result.evidence[EvidenceKind.MANIFEST_OR_ARCHIVE_REGISTRATION].state is EvidenceState.PRESENT


def test_missing_actions_are_not_inferred_across_collection_segments() -> None:
    candidate = driver(
        "1.0.0",
        registered=EvidenceState.PRESENT,
        file=EvidenceState.UNKNOWN,
        loaded=EvidenceState.UNKNOWN,
        collection_segments=("segment-1", "segment-2"),
        installation_ledger={
            "version": "1.0.0",
            "source": "trusted-installer",
            "trust_boundary": TrustBoundary.TRUSTED,
        },
    )

    result = attribute_driver_activity(PROVIDER_GUID, SAME_DISPLAY_NAME, [candidate])

    unresolved = result.unresolved_candidates[0]
    assert unresolved.missing_evidence == (EvidenceKind.LOADED, EvidenceKind.FILE)
    assert result.evidence[EvidenceKind.FILE].state is EvidenceState.UNKNOWN
    assert result.evidence[EvidenceKind.LOADED].state is EvidenceState.UNKNOWN


def test_untrusted_installation_record_cannot_establish_provenance() -> None:
    candidate = driver(
        "1.0.0",
        registered=EvidenceState.PRESENT,
        file=EvidenceState.PRESENT,
        loaded=EvidenceState.PRESENT,
        installation_ledger={
            "version": "1.0.0",
            "source": "archive-export",
            "trust_boundary": TrustBoundary.UNTRUSTED,
        },
    )

    result = attribute_driver_activity(PROVIDER_GUID, SAME_DISPLAY_NAME, [candidate])

    assert result.status is AttributionStatus.UNATTRIBUTED
    assert result.unresolved_candidates[0].missing_evidence == (EvidenceKind.TRUSTED_INSTALLATION_LEDGER,)


def test_provider_identity_and_name_must_match_candidate() -> None:
    candidate = driver(
        "1.0.0",
        registered=EvidenceState.PRESENT,
        file=EvidenceState.PRESENT,
        loaded=EvidenceState.PRESENT,
        installation_ledger={
            "version": "1.0.0",
            "trust_boundary": TrustBoundary.TRUSTED,
        },
    )

    result = attribute_driver_activity(
        "22222222-2222-2222-2222-222222222222",
        SAME_DISPLAY_NAME,
        [candidate],
    )

    assert result.status is AttributionStatus.UNATTRIBUTED
    assert result.unresolved_candidates[0].missing_evidence == (EvidenceKind.PROVIDER_IDENTITY_MATCH,)


def test_multiple_load_witnesses_remain_unattributed() -> None:
    first = driver(
        "1.0.0",
        registered=EvidenceState.PRESENT,
        file=EvidenceState.PRESENT,
        loaded=EvidenceState.PRESENT,
        installation_ledger={"version": "1.0.0", "trust_boundary": TrustBoundary.TRUSTED},
    )
    second = driver(
        "2.0.0",
        registered=EvidenceState.PRESENT,
        file=EvidenceState.PRESENT,
        loaded=EvidenceState.PRESENT,
        installation_ledger={"version": "2.0.0", "trust_boundary": TrustBoundary.TRUSTED},
    )

    result = attribute_driver_activity(PROVIDER_GUID, SAME_DISPLAY_NAME, [first, second])

    assert result.status is AttributionStatus.AMBIGUOUS
    assert result.attributed_candidate is None
    assert tuple(candidate.candidate.version for candidate in result.qualifying_candidates) == ("1.0.0", "2.0.0")


@pytest.mark.parametrize("state", [EvidenceState.ABSENT, EvidenceState.UNKNOWN])
def test_absent_and_unknown_load_evidence_are_not_present(state: EvidenceState) -> None:
    candidate = driver("1.0.0", registered=EvidenceState.PRESENT, file=EvidenceState.PRESENT, loaded=state)

    result = attribute_driver_activity(PROVIDER_GUID, SAME_DISPLAY_NAME, [candidate])

    assert result.status is AttributionStatus.UNATTRIBUTED
    assert EvidenceKind.LOADED in result.unresolved_candidates[0].missing_evidence
