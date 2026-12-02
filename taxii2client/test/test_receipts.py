import json
import re
from pathlib import Path

import pytest
import requests
import responses

from taxii2client import MEDIA_TYPE_TAXII_V21
from taxii2client.receipts import (
    REASON_DUPLICATE_OBJECT,
    REASON_INVALID_OBJECT,
    ReceiptCoordinator,
    ReasonPolicy,
    SourceBatch,
)
from taxii2client.v21 import Collection


MEDIA_TYPE_STIX_V21 = "application/stix+json;version=2.1"

API_ROOT_URL = "https://receipts.example.com/api1/"
COLLECTION_ID = "col-receipts-1234"
COLLECTION_URL = API_ROOT_URL + "collections/" + COLLECTION_ID + "/"
OBJECTS_URL = COLLECTION_URL + "objects/"
STATUS_URL_PATTERN = re.compile(
    r"^https://receipts\.example\.com/api1/status/[^/]+/?$"
)

COLLECTION_INFO = {
    "id": COLLECTION_ID,
    "title": "Shared Intelligence Receipt Collection",
    "description": "Test collection for source-scoped receipts",
    "can_read": False,
    "can_write": True,
    "media_types": [MEDIA_TYPE_STIX_V21],
}


def stix_object(object_id):
    return {
        "type": "indicator",
        "spec_version": "2.1",
        "id": object_id,
        "created": "2026-12-03T00:00:00.000Z",
        "modified": "2026-12-03T00:00:00.000Z",
        "pattern": "[file:hashes.MD5 = 'test']",
        "pattern_type": "stix",
    }


def status_document(status_id, status, successes=None, failures=None,
                    pendings=None, total_count=None):
    successes = successes or []
    failures = failures or []
    pendings = pendings or []
    return {
        "id": status_id,
        "status": status,
        "request_timestamp": "2026-12-03T00:00:00.000Z",
        "total_count": total_count
        if total_count is not None
        else len(successes) + len(failures) + len(pendings),
        "success_count": len(successes),
        "failure_count": len(failures),
        "pending_count": len(pendings),
        "successes": successes,
        "failures": failures,
        "pendings": pendings,
    }


def test_reason_policy_classifies_errors_without_echoing_raw_text():
    policy = ReasonPolicy()
    reason = policy.reason_for_failure(
        message="validation failed; internal token=TOPSECRET-123 invalid pattern"
    )

    assert reason.code == REASON_INVALID_OBJECT
    assert "TOPSECRET-123" not in reason.message
    assert "validation failed" not in reason.message.lower()

    duplicate = policy.reason_for_failure(
        message="Duplicate object already exists in source registry"
    )
    assert duplicate.code == REASON_DUPLICATE_OBJECT


def test_unbound_status_update_cannot_extend_source_receipt(tmp_path):
    coordinator = ReceiptCoordinator()
    batch = SourceBatch(
        "A", objects=[stix_object("indicator--a-1")], batch_id="batch-A"
    )
    receipt = coordinator.register_batch(batch)
    coordinator.bind_status("batch-A", "status-A")
    coordinator.apply_status(status_document(
        "status-A", "pending", pendings=[{"id": "indicator--a-1"}]
    ))

    foreign_status = status_document(
        "status-foreign",
        "complete",
        successes=[{"id": "indicator--a-1"}],
    )
    result = coordinator.apply_status(foreign_status)

    assert result is None
    assert receipt.counts["pending"] == 1
    assert receipt.counts["accepted"] == 0
    assert len(coordinator.unbound_status_updates) == 1
    assert coordinator.unbound_status_updates[0]["status_id"] == "status-foreign"

    paths = coordinator.write_receipts(tmp_path)
    assert len(paths) == 1
    document = json.loads(Path(paths[0]).read_text(encoding="utf-8"))
    assert document["source_id"] == "A"
    assert document["counts"]["pending"] == 1


def test_delayed_a_and_b_receipts_contain_only_own_source(tmp_path):
    coordinator = ReceiptCoordinator()

    batch_b = SourceBatch(
        "B",
        objects=[
            stix_object("indicator--b-1"),
            stix_object("indicator--b-2"),
        ],
        batch_id="batch-B",
    )
    receipt_b = coordinator.register_batch(batch_b)
    coordinator.bind_status("batch-B", "status-B")
    coordinator.apply_status(status_document(
        "status-B",
        "pending",
        pendings=[
            {"id": "indicator--b-1"},
            {"id": "indicator--b-2"},
        ],
    ))

    batch_a = SourceBatch(
        "A",
        objects=[
            stix_object("indicator--a-1"),
            stix_object("indicator--a-2"),
            stix_object("indicator--a-3"),
        ],
        batch_id="batch-A",
    )
    receipt_a = coordinator.register_batch(batch_a)
    coordinator.bind_status("batch-A", "status-A")
    coordinator.apply_status(status_document(
        "status-A",
        "pending",
        pendings=[
            {"id": "indicator--a-1"},
            {"id": "indicator--a-2"},
            {"id": "indicator--a-3"},
        ],
    ))

    b_final = coordinator.apply_status(status_document(
        "status-B",
        "complete",
        successes=[{"id": "indicator--b-1"}],
        failures=[{
            "id": "indicator--b-2",
            "message": "Invalid pattern; diagnostic path /internal/B/secret",
        }],
    ))
    assert b_final.final is True
    assert b_final.counts == {
        "delivered": 2,
        "accepted": 1,
        "failed": 1,
        "pending": 0,
        "manual_review": 0,
    }

    b_path = Path(coordinator.write_receipts(tmp_path, batch_ids=["batch-B"])[0])
    b_document = json.loads(b_path.read_text(encoding="utf-8"))
    assert b_document["source_id"] == "B"
    assert b_document["taxii_status_id"] == "status-B"
    assert [item["object_id"] for item in b_document["items"]] == [
        "indicator--b-1", "indicator--b-2"
    ]
    assert b_document["items"][1]["reason_code"] == REASON_INVALID_OBJECT
    b_text = b_path.read_text(encoding="utf-8")
    assert "/internal/B/secret" not in b_text
    assert "indicator--a-1" not in b_text
    assert "indicator--a-2" not in b_text
    assert "indicator--a-3" not in b_text
    assert "ghost" not in b_text

    a_final = coordinator.apply_status({
        "id": "status-A",
        "status": "complete",
        "total_count": 5,
        "success_count": 3,
        "failure_count": 2,
        "pending_count": 0,
        "successes": [
            {"id": "indicator--a-1"},
            {"id": "indicator--a-2"},
            {"id": "indicator--ghost-success"},
        ],
        "failures": [
            {
                "id": "indicator--a-3",
                "message": "Duplicate object; registry path /internal/A/secret",
            },
            {
                "id": "malware--ghost-failure",
                "message": "Unable to process shared queue object",
            },
        ],
    })

    assert a_final.final is True
    assert a_final.counts == {
        "delivered": 3,
        "accepted": 2,
        "failed": 1,
        "pending": 0,
        "manual_review": 0,
    }
    assert a_final.reconciliation_issues[0]["code"] == "aggregate_count_mismatch"

    receipt_paths = coordinator.write_receipts(tmp_path)
    assert sorted(Path(path).name for path in receipt_paths) == [
        "receipt-A-batch-A.json",
        "receipt-B-batch-B.json",
    ]

    a_path = tmp_path / "receipt-A-batch-A.json"
    a_document = json.loads(a_path.read_text(encoding="utf-8"))
    a_text = a_path.read_text(encoding="utf-8")
    assert a_document["source_id"] == "A"
    assert a_document["taxii_status_id"] == "status-A"
    assert [item["object_id"] for item in a_document["items"]] == [
        "indicator--a-1",
        "indicator--a-2",
        "indicator--a-3",
    ]
    assert a_document["items"][2]["reason_code"] == REASON_DUPLICATE_OBJECT
    assert "/internal/A/secret" not in a_text
    assert "indicator--b-1" not in a_text
    assert "indicator--b-2" not in a_text
    assert "indicator--ghost-success" not in a_text
    assert "malware--ghost-failure" not in a_text

    review_document = coordinator.manual_reviews.to_dict()
    review_ids = {item["object_id"] for item in review_document["items"]}
    assert review_ids == {
        "indicator--ghost-success",
        "malware--ghost-failure",
    }
    assert all(item["source_id"] is None for item in review_document["items"])
    assert all(
        item["context_batch_id"] == "batch-A"
        for item in review_document["items"]
    )
    assert receipt_a is coordinator.receipt_for_batch("batch-A")
    assert receipt_b is coordinator.receipt_for_batch("batch-B")


@responses.activate
def test_taxii_collection_and_status_refresh_drive_delayed_receipts(tmp_path):
    a_objects = [
        stix_object("indicator--http-a-1"),
        stix_object("indicator--http-a-2"),
        stix_object("indicator--http-a-3"),
    ]
    b_objects = [
        stix_object("indicator--http-b-1"),
        stix_object("indicator--http-b-2"),
    ]

    a_initial = status_document(
        "status-A",
        "pending",
        pendings=[{"id": obj["id"]} for obj in a_objects],
    )
    b_initial = status_document(
        "status-B",
        "pending",
        pendings=[{"id": obj["id"]} for obj in b_objects],
    )
    b_final = status_document(
        "status-B",
        "complete",
        successes=[{"id": "indicator--http-b-1"}],
        failures=[{
            "id": "indicator--http-b-2",
            "message": "Invalid pattern with internal diagnostic token B-SECRET",
        }],
    )
    a_final = {
        "id": "status-A",
        "status": "complete",
        "request_timestamp": "2026-12-03T00:00:00.000Z",
        "total_count": 5,
        "success_count": 3,
        "failure_count": 2,
        "pending_count": 0,
        "successes": [
            {"id": "indicator--http-a-1"},
            {"id": "indicator--http-a-2"},
            {"id": "indicator--http-ghost"},
        ],
        "failures": [
            {
                "id": "indicator--http-a-3",
                "message": "Duplicate object with internal token A-SECRET",
            },
            {"id": "malware--http-ghost"},
        ],
        "pendings": [],
    }
    final_statuses = {"status-A": a_final, "status-B": b_final}

    def post_callback(request):
        body = request.body
        if isinstance(body, bytes):
            body = body.decode("utf-8")
        envelope = json.loads(body)
        object_ids = [obj.get("id", "") for obj in envelope.get("objects", [])]
        if any(object_id.startswith("indicator--http-a-") for object_id in object_ids):
            payload = a_initial
        else:
            payload = b_initial
        return (
            202,
            {"Content-Type": MEDIA_TYPE_TAXII_V21},
            json.dumps(payload),
        )

    def status_callback(request):
        status_id = request.url.rstrip("/").split("/")[-1]
        payload = final_statuses.get(status_id)
        if payload is None:
            return 404, {"Content-Type": "application/json"}, json.dumps(
                {"message": "Unknown status"}
            )
        return (
            200,
            {"Content-Type": MEDIA_TYPE_TAXII_V21},
            json.dumps(payload),
        )

    responses.add_callback(responses.POST, OBJECTS_URL, post_callback)
    responses.add_callback(responses.GET, STATUS_URL_PATTERN, status_callback)

    collection = Collection(COLLECTION_URL, collection_info=COLLECTION_INFO)
    coordinator = ReceiptCoordinator()

    b_receipt = coordinator.submit(
        collection,
        "B",
        objects=b_objects,
        batch_id="http-batch-B",
        wait_for_completion=False,
    )
    a_receipt = coordinator.submit(
        collection,
        "A",
        objects=a_objects,
        batch_id="http-batch-A",
        wait_for_completion=False,
    )
    assert b_receipt.status == "pending"
    assert a_receipt.status == "pending"
    assert len(responses.calls) == 2

    b_final_receipt = coordinator.refresh_batch("http-batch-B")
    assert b_final_receipt.final is True
    assert b_final_receipt.counts["accepted"] == 1
    assert b_final_receipt.counts["failed"] == 1

    b_paths = coordinator.write_receipts(tmp_path, batch_ids=["http-batch-B"])
    b_path = Path(b_paths[0])
    b_document = json.loads(b_path.read_text(encoding="utf-8"))
    assert b_document["source_id"] == "B"
    assert "B-SECRET" not in b_path.read_text(encoding="utf-8")

    a_final_receipt = coordinator.refresh_batch("http-batch-A")
    assert a_final_receipt.final is True
    assert a_final_receipt.counts["delivered"] == 3
    assert a_final_receipt.counts["accepted"] == 2
    assert a_final_receipt.counts["failed"] == 1

    receipt_paths = coordinator.write_receipts(tmp_path)
    assert len(receipt_paths) == 2
    a_path = tmp_path / "receipt-A-http-batch-A.json"
    b_file_path = tmp_path / "receipt-B-http-batch-B.json"
    a_document = json.loads(a_path.read_text(encoding="utf-8"))
    b_document = json.loads(b_file_path.read_text(encoding="utf-8"))

    assert a_document["counts"] == {
        "delivered": 3,
        "accepted": 2,
        "failed": 1,
        "pending": 0,
        "manual_review": 0,
    }
    assert b_document["counts"] == {
        "delivered": 2,
        "accepted": 1,
        "failed": 1,
        "pending": 0,
        "manual_review": 0,
    }
    assert "A-SECRET" not in a_path.read_text(encoding="utf-8")
    assert "B-SECRET" not in b_file_path.read_text(encoding="utf-8")
    assert "indicator--http-a-1" not in b_file_path.read_text(encoding="utf-8")
    assert "indicator--http-b-1" not in a_path.read_text(encoding="utf-8")
    assert "indicator--http-ghost" not in a_path.read_text(encoding="utf-8")

    review_ids = {
        item["object_id"]
        for item in coordinator.manual_reviews.to_dict()["items"]
    }
    assert review_ids == {"indicator--http-ghost", "malware--http-ghost"}
    assert len(responses.calls) == 4


@responses.activate
def test_submission_http_error_is_projected_as_public_receipt(tmp_path):
    responses.add(
        responses.POST,
        OBJECTS_URL,
        body=json.dumps({"message": "Internal validation failure SECRET-422"}),
        status=422,
        content_type=MEDIA_TYPE_TAXII_V21,
    )
    collection = Collection(COLLECTION_URL, collection_info=COLLECTION_INFO)
    coordinator = ReceiptCoordinator()

    with pytest.raises(requests.HTTPError):
        coordinator.submit(
            collection,
            "A",
            objects=[stix_object("indicator--error-1")],
            batch_id="error-batch",
        )

    receipt = coordinator.receipt_for_batch("error-batch")
    assert receipt is not None
    assert receipt.counts["failed"] == 1
    document = receipt.to_dict()
    assert document["items"][0]["reason_code"] == REASON_INVALID_OBJECT
    assert "SECRET-422" not in json.dumps(document)

    paths = coordinator.write_receipts(tmp_path)
    assert len(paths) == 1
    assert "SECRET-422" not in Path(paths[0]).read_text(encoding="utf-8")
