import pytest
import requests
from requests.models import Response

from taxii2client.acceptance import (
    AdmissionReport, COMMITTED, DUPLICATE_AUTHORIZATION,
    DuplicateAuthorizationError, PARTIAL_SUCCESS, QUEUED, ROLLED_BACK,
    TRANSIENT_NETWORK_ERROR, admit_status, classify_add_error,
    reject_duplicate_authorization,
)
from taxii2client.exceptions import ValidationError
from taxii2client.v20 import Status as Status20
from taxii2client.v21 import Status


STATUS_URL = "https://example.com/api1/status/batch/"


def make_status(status="complete", total_count=0, success_count=0,
                failure_count=0, pending_count=0, successes=None,
                failures=None, pendings=None):
    return Status(
        STATUS_URL,
        status_info={
            "id": "batch",
            "status": status,
            "total_count": total_count,
            "success_count": success_count,
            "failure_count": failure_count,
            "pending_count": pending_count,
            "successes": successes or [],
            "failures": failures or [],
            "pendings": pendings or [],
        }
    )


def object_entry(number):
    return {"id": "indicator--{:02d}".format(number)}


def failure_entry(number, message="Not authorized"):
    entry = object_entry(number)
    entry["message"] = message
    return entry


def test_queued_status_exposes_only_approved_objects():
    status = make_status(
        status="pending",
        total_count=8,
        success_count=6,
        pending_count=2,
        successes=[object_entry(number) for number in range(1, 7)],
        pendings=[object_entry(number) for number in range(7, 9)],
    )

    report = status.admission_report()

    assert report.state == QUEUED
    assert report.is_queued
    assert report.trusted_commit_count == 6
    assert len(report.accepted_objects) == 6
    assert report.accepted_object_ids[-1] == "indicator--06"
    assert report.waiting_object_ids == ["indicator--07", "indicator--08"]
    assert [reason["id"] for reason in report.waiting_reasons] == report.waiting_object_ids
    assert all(reason["message"] for reason in report.waiting_reasons)
    assert report.rejected_objects == []


def test_status_check_can_review_waiting_reason():
    pending = object_entry(7)
    pending["message"] = "Awaiting partner authorization"
    status = make_status(
        status="pending",
        total_count=8,
        success_count=6,
        pending_count=2,
        successes=[object_entry(number) for number in range(1, 7)],
        pendings=[pending, object_entry(8)],
    )

    report = admit_status(status)

    assert report.waiting_reasons[0] == {
        "id": "indicator--07",
        "message": "Awaiting partner authorization",
    }
    assert report.waiting_reasons[1]["message"] == "Awaiting next-stage admission decision"


def test_partial_success_keeps_failed_objects_outside_commit_boundary():
    status = make_status(
        total_count=3,
        success_count=2,
        failure_count=1,
        successes=[object_entry(1), object_entry(2)],
        failures=[failure_entry(3)],
    )

    report = status.admit()

    assert report.state == PARTIAL_SUCCESS
    assert report.is_partial_success
    assert report.accepted_object_ids == ["indicator--01", "indicator--02"]
    assert report.rejected_object_ids == ["indicator--03"]
    assert report.trusted_commit_count == 2


def test_rollback_has_no_trusted_commit_boundary():
    status = make_status(
        total_count=2,
        failure_count=2,
        failures=[failure_entry(1), failure_entry(2, "Rolled back")],
    )

    report = AdmissionReport(status)

    assert report.state == ROLLED_BACK
    assert report.is_rolled_back
    assert report.accepted_objects == []
    assert report.trusted_commit_count == 0
    assert report.rejected_object_ids == ["indicator--01", "indicator--02"]


def test_complete_failure_has_empty_rollback_boundary():
    status = make_status(
        total_count=1,
        failure_count=1,
        failures=[failure_entry(1, "Validation failed")],
    )

    report = AdmissionReport(status)

    assert report.state == ROLLED_BACK
    assert report.is_rolled_back
    assert report.accepted_objects == []
    assert report.rejected_object_ids == ["indicator--01"]


def test_complete_success_is_committed():
    status = make_status(
        total_count=1,
        success_count=1,
        successes=[object_entry(1)],
    )

    report = admit_status(status)

    assert report.state == COMMITTED
    assert report.is_committed
    assert report.accepted_object_ids == ["indicator--01"]


def test_v20_status_uses_same_admission_boundary():
    status = Status20(
        STATUS_URL,
        status_info={
            "id": "batch",
            "status": "complete",
            "total_count": 1,
            "success_count": 1,
            "failure_count": 0,
            "pending_count": 0,
            "successes": [object_entry(1)],
            "failures": [],
            "pendings": [],
        }
    )

    report = status.admit()

    assert report.is_committed
    assert report.get_accepted_object_ids() == ["indicator--01"]


def http_error(status_code):
    response = Response()
    response.status_code = status_code
    return requests.HTTPError(response=response)


def test_transient_network_recovery_is_distinct_from_duplicate_authorization():
    assert classify_add_error(requests.ConnectionError()) == TRANSIENT_NETWORK_ERROR
    assert classify_add_error(requests.Timeout()) == TRANSIENT_NETWORK_ERROR
    assert classify_add_error(http_error(503)) == TRANSIENT_NETWORK_ERROR
    assert classify_add_error(http_error(409)) == DUPLICATE_AUTHORIZATION
    assert classify_add_error(http_error(401)) is None
    assert classify_add_error(http_error(400)) is None


def test_duplicate_authorization_is_not_retried_as_network_recovery():
    with pytest.raises(DuplicateAuthorizationError):
        reject_duplicate_authorization(http_error(409))


def test_transient_error_is_preserved_for_caller_recovery():
    error = requests.ConnectionError()

    with pytest.raises(requests.ConnectionError):
        reject_duplicate_authorization(error)


def test_invalid_status_cannot_enter_admission():
    with pytest.raises(ValidationError):
        make_status(total_count=2, success_count=1, failure_count=0, pending_count=0)
