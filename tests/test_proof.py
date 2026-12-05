from __future__ import annotations

from unittest.mock import Mock

from dissect.etl.proof import (
    EventEvidence,
    ProofReason,
    retrieve_offline_proofs,
    search_offline_proofs,
)


def event(record_id: str, description: str, status: str | None = None) -> Mock:
    values = {"record_id": record_id, "description": description}
    if status is not None:
        values["status"] = status

    event = Mock()
    event.event_values.return_value = values
    return event


def test_check_completion_without_receipt_is_not_approved() -> None:
    result = search_offline_proofs(
        [
            event("record-1", "Check completed", "completed"),
        ]
    )

    proof = result.proofs[0]
    assert proof.target == "record-1"
    assert isinstance(proof.check_completed, EventEvidence)
    assert proof.approval_queued is None
    assert proof.receipt_written is None
    assert not proof.is_approved
    assert proof.reasons == (
        ProofReason.APPROVAL_NOT_QUEUED,
        ProofReason.RECEIPT_NOT_WRITTEN,
    )


def test_receipt_write_keeps_record_approved_and_reviewable() -> None:
    events = [
        event("record-2", "Validation completed", "completed"),
        event("record-2", "Approval queued", "queued"),
        event("record-2", "Approval receipt written", "written"),
    ]

    result = search_offline_proofs(events)

    proof = result.proofs[0]
    assert proof.is_approved
    assert proof.is_complete
    assert proof.reasons == ()
    assert proof.check_completed.event is events[0]
    assert proof.approval_queued.event is events[1]
    assert proof.receipt_written.event is events[2]
    assert result.approved_targets() == ("record-2",)


def test_legacy_event_without_status_can_still_prove_other_stages() -> None:
    events = [
        event("record-3", "Check completed"),
        event("record-3", "Receipt written"),
    ]

    result = search_offline_proofs(events)

    proof = result.proofs[0]
    assert proof.check_completed.status is None
    assert proof.receipt_written is not None
    assert proof.is_approved
    assert not proof.is_complete
    assert proof.reasons == (ProofReason.APPROVAL_NOT_QUEUED,)


def test_legacy_queued_approval_without_status_keeps_phase_and_reason() -> None:
    result = search_offline_proofs([event("record-4", "Approval queued")])

    proof = result.proofs[0]
    assert proof.approval_queued is not None
    assert proof.approval_queued.status is None
    assert not proof.is_approved
    assert proof.reasons == (
        ProofReason.NO_PROOF,
        ProofReason.STATUS_UNAVAILABLE,
        ProofReason.RECEIPT_NOT_WRITTEN,
    )


def test_ignores_events_without_trusted_target_or_known_description() -> None:
    missing_target = Mock()
    missing_target.event_values.return_value = {"description": "Check completed"}

    result = search_offline_proofs(
        [
            event("record-5", "Some unrelated event"),
            missing_target,
        ]
    )

    assert result.proofs == ()


def test_accepts_plain_dictionary_events() -> None:
    result = retrieve_offline_proofs(
        [
            {"record_id": "record-6", "description": "Check completed", "status": "completed"},
            {"record_id": "record-6", "description": "Approval queued", "status": "queued"},
            {"record_id": "record-6", "description": "Receipt write confirmed", "status": "written"},
        ]
    )

    assert result.approved_targets() == ("record-6",)
    assert result.proofs[0].is_complete
