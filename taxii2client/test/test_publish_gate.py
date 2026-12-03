"""Tests for the optional publish gate.

Every test in this module uses :class:`FakeTransport`, a hand-rolled fake of
the ``_HTTPConnection`` adapter surface (``get``/``post``/``delete``/``close``)
injected through the ``conn=`` argument of the real TAXII client objects.
No ``responses`` mock and no network socket is involved.

The headline scenario mirrors the task: the Collection description first
allows writing; one draft is uploaded and queued (the Status stays pending);
the fake server then revokes ``can_write``; the queue is drained and retried;
and the recorded transport traffic plus the routing audit prove that no draft
enters the wrong Collection and no draft is re-submitted.
"""

import json as json_module

import requests

from taxii2client.exceptions import ValidationError
from taxii2client.publish import (
    DRAFT_BLOCKED,
    DRAFT_PENDING_RECEIPT,
    DRAFT_ROUTING_MISMATCH,
    GATE_UNKNOWN,
    GATE_UNWRITABLE,
    GATE_WRITABLE,
    PUBLISH_BLOCKED,
    PUBLISH_COMPLETE,
    PUBLISH_QUEUED,
    PUBLISH_ROUTING_MISMATCH,
    DraftQueue,
    PublishGate,
)
from taxii2client.v21 import Collection, Status

MEDIA_TYPE_STIX_V21 = "application/stix+json;version=2.1"

API_ROOT_URL = "https://taxii-fake.example/api1/"
COLLECTIONS_URL = API_ROOT_URL + "collections/"

TARGET_ID = "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa"
WRONG_ID = "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb"
STATUS_ID = "cccccccc-3333-4333-8333-cccccccccccc"

TARGET_URL = COLLECTIONS_URL + TARGET_ID + "/"
WRONG_URL = COLLECTIONS_URL + WRONG_ID + "/"
TARGET_OBJECTS_URL = TARGET_URL + "objects/"
WRONG_OBJECTS_URL = WRONG_URL + "objects/"
STATUS_URL = API_ROOT_URL + "status/" + STATUS_ID + "/"


def collection_descriptor(collection_id, title, description,
                          can_read, can_write):
    return {
        "id": collection_id,
        "title": title,
        "description": description,
        "can_read": can_read,
        "can_write": can_write,
        "media_types": [MEDIA_TYPE_STIX_V21],
    }


WRITABLE_TARGET = collection_descriptor(
    TARGET_ID,
    "Intel Intake Dropbox",
    "Authorized write target for intelligence drafts.",
    can_read=True,
    can_write=True,
)

READ_ONLY_WRONG = collection_descriptor(
    WRONG_ID,
    "High Value Indicator Collection",
    "Curated, read-only collection of high value indicators.",
    can_read=True,
    can_write=False,
)


def indicator_object(object_id):
    return {
        "type": "indicator",
        "id": object_id,
        "spec_version": "2.1",
        "created": "2026-12-04T00:00:00.000Z",
        "modified": "2026-12-04T00:00:00.000Z",
        "pattern": "[ file:hashes.MD5 = 'd41d8cd98f00b204e9800998ecf8427e' ]",
        "pattern_type": "stix",
        "valid_from": "2026-12-01T00:00:00Z",
    }


def envelope_for(*object_ids):
    return {"objects": [indicator_object(object_id) for object_id in object_ids]}


def pending_status(status_id, object_ids):
    count = len(object_ids)
    return {
        "id": status_id,
        "status": "pending",
        "request_timestamp": "2026-12-04T00:05:00.000Z",
        "total_count": count,
        "success_count": 0,
        "failure_count": 0,
        "pending_count": count,
        "pendings": [{"id": object_id} for object_id in object_ids],
    }


def complete_status(status_id, object_ids):
    return {
        "id": status_id,
        "status": "complete",
        "request_timestamp": "2026-12-04T00:06:00.000Z",
        "total_count": len(object_ids),
        "success_count": len(object_ids),
        "successes": [{"id": object_id} for object_id in object_ids],
        "failure_count": 0,
        "pending_count": 0,
    }


def normalize(url):
    if url is None:
        return None
    return url.split("?", 1)[0].rstrip("/")


class RecordedRequest(object):
    """A request captured by :class:`FakeTransport`."""

    def __init__(self, method, url, headers, params, body):
        self.method = method
        self.url = url
        self.headers = dict(headers or {})
        self.params = params
        self.body = body

    def json_body(self):
        if not self.body:
            return None
        return json_module.loads(self.body.decode("utf-8"))


class FakeTransport(object):
    """In-memory fake of the taxii2client HTTP adapter.

    It implements the subset of the ``_HTTPConnection`` surface used by
    ``_TAXIIEndpoint``/``Collection``/``Status`` (``get``, ``post``,
    ``delete``, ``close``) and records every call so tests can observe exactly
    which Collection received which draft.
    """

    def __init__(self, collections=None, statuses=None, status_id=STATUS_ID,
                 status_builder=None):
        self.requests = []
        self.collections = {
            normalize(url): dict(info) for url, info in (collections or {}).items()
        }
        self.statuses = {
            normalize(url): dict(info) for url, info in (statuses or {}).items()
        }
        self.status_id = status_id
        self.get_error = None
        self.post_error = None
        self.status_builder = status_builder
        self.closed = False

    def _record(self, method, url, headers, params, body):
        recorded = RecordedRequest(method, url, headers, params, body)
        self.requests.append(recorded)
        return recorded

    def get(self, url, headers=None, params=None):
        self._record("GET", url, headers, params, None)
        if self.get_error is not None:
            raise self.get_error
        key = normalize(url)
        if key in self.collections:
            return dict(self.collections[key])
        if key in self.statuses:
            return dict(self.statuses[key])
        raise requests.HTTPError(
            "FakeTransport has no route for GET {!r}".format(url)
        )

    def post(self, url, headers=None, params=None, data=None, json=None):
        if data is None and json is not None:
            data = json_module.dumps(json).encode("utf-8")
        if isinstance(data, str):
            data = data.encode("utf-8")
        self._record("POST", url, headers, params, data)
        if self.post_error is not None:
            raise self.post_error

        key = normalize(url)
        collection_key = key[: -len("/objects")] if key.endswith("/objects") else key
        if collection_key not in self.collections:
            raise requests.HTTPError(
                "FakeTransport has no Collection for POST {!r}".format(url)
            )

        envelope = json_module.loads(data.decode("utf-8")) if data else {"objects": []}
        object_ids = [obj.get("id") for obj in envelope.get("objects", [])]

        if self.status_builder is not None:
            status = self.status_builder(envelope, url, self)
        else:
            status = pending_status(self.status_id, object_ids)

        self.statuses[normalize(API_ROOT_URL + "status/" + status["id"])] = \
            dict(status)
        return dict(status)

    def delete(self, url, headers=None, params=None, **kwargs):
        self._record("DELETE", url, headers, params, None)

    def close(self):
        self.closed = True

    def requests_for(self, method):
        return [recorded for recorded in self.requests
                if recorded.method == method]

    def gets_to(self, url):
        key = normalize(url)
        return [recorded for recorded in self.requests
                if recorded.method == "GET" and normalize(recorded.url) == key]

    def posts_to(self, url):
        key = normalize(url)
        return [recorded for recorded in self.requests
                if recorded.method == "POST" and normalize(recorded.url) == key]

    def revoke_write(self, collection_url):
        self.collections[normalize(collection_url)]["can_write"] = False

    def grant_write(self, collection_url):
        self.collections[normalize(collection_url)]["can_write"] = True


def make_collection(url, transport, info=None):
    return Collection(url, conn=transport, collection_info=info)


def test_gate_uses_already_read_description_without_new_request():
    transport = FakeTransport(collections={TARGET_URL: WRITABLE_TARGET})
    collection = make_collection(TARGET_URL, transport, info=WRITABLE_TARGET)

    gate = PublishGate(collection, refresh_on_check=False)
    decision = gate.assess()

    assert decision.verdict == GATE_WRITABLE
    assert decision.allowed is True
    assert decision.can_write is True
    assert decision.collection_id == TARGET_ID
    # The permission came from the Collection's already-read description.
    assert transport.requests == []
    assert collection._conn is transport


def test_gate_classifies_explicitly_unwritable_and_blocks_post():
    transport = FakeTransport(collections={WRONG_URL: READ_ONLY_WRONG})
    collection = make_collection(WRONG_URL, transport, info=READ_ONLY_WRONG)
    gate = PublishGate(collection)

    decision = gate.assess(refresh=False)
    assert decision.verdict == GATE_UNWRITABLE
    assert decision.allowed is False
    assert decision.can_publish() is False
    assert decision.can_write is False

    result = gate.publish(envelope_for("indicator--blocked-0001"),
                          draft_id="blocked-1")

    assert result.outcome == PUBLISH_BLOCKED
    assert result.blocked is True
    assert result.decision.verdict == GATE_UNWRITABLE
    assert transport.requests_for("POST") == []
    # The publish attempt re-read the description (default policy) and only
    # issued GET requests.
    assert transport.posts_to(WRONG_OBJECTS_URL) == []


def test_gate_reports_state_unconfirmed_on_transport_failure():
    transport = FakeTransport()
    transport.get_error = requests.exceptions.ConnectionError(
        "fake transport: connection refused"
    )
    collection = Collection(TARGET_URL, conn=transport)
    gate = PublishGate(collection)

    decision = gate.assess()

    assert decision.verdict == GATE_UNKNOWN
    assert decision.allowed is False
    assert decision.can_write is None
    assert isinstance(decision.error, requests.RequestException)
    assert decision.can_publish() is False
    # The optional policy knob can opt into proceeding when state is unknown.
    assert decision.can_publish(allow_unknown=True) is True

    result = gate.publish(envelope_for("indicator--unknown-0001"),
                          draft_id="unknown-1")
    assert result.outcome == PUBLISH_BLOCKED
    assert result.decision.verdict == GATE_UNKNOWN
    assert transport.requests_for("POST") == []


def test_gate_reports_state_unconfirmed_on_invalid_description():
    broken_descriptor = {
        "id": TARGET_ID,
        "title": "Broken Collection",
        "can_read": True,
        # ``can_write`` is required by the Collection resource validation.
    }
    transport = FakeTransport(collections={TARGET_URL: broken_descriptor})
    collection = Collection(TARGET_URL, conn=transport)

    decision = PublishGate(collection).assess()

    assert decision.verdict == GATE_UNKNOWN
    assert isinstance(decision.error, ValidationError)
    assert "can_write" in str(decision.error)


def test_queued_upload_is_classified_pending_with_routing_receipt():
    object_id = "indicator--queued-0001-0000-0000-000000000001"
    envelope = envelope_for(object_id)
    transport = FakeTransport(collections={TARGET_URL: WRITABLE_TARGET})
    collection = Collection(TARGET_URL, conn=transport)
    gate = PublishGate(collection)

    result = gate.publish(envelope, draft_id="draft-queued-1",
                          wait_for_completion=False)

    assert result.outcome == PUBLISH_QUEUED
    assert result.accepted is True
    assert isinstance(result.status, Status)
    assert result.status.status == "pending"
    assert bool(result.status) is False
    assert result.status.pending_count == 1
    assert result.status.success_count == 0

    receipt = result.receipt
    assert receipt is not None
    assert receipt.draft_id == "draft-queued-1"
    assert receipt.collection_id == TARGET_ID
    assert normalize(receipt.collection_url) == normalize(TARGET_URL)
    assert receipt.status_id == STATUS_ID
    assert STATUS_ID in receipt.status_url
    assert receipt.status_state == "pending"
    assert receipt.pending_count == 1

    posts = transport.requests_for("POST")
    assert len(posts) == 1
    assert normalize(posts[0].url) == normalize(TARGET_OBJECTS_URL)
    assert posts[0].json_body()["objects"][0]["id"] == object_id


def test_complete_status_is_classified_delivered():
    object_id = "indicator--complete-0001-0000-0000-000000000001"
    transport = FakeTransport(
        collections={TARGET_URL: WRITABLE_TARGET},
        status_builder=lambda envelope, url, adapter: complete_status(
            STATUS_ID, [obj["id"] for obj in envelope["objects"]]
        ),
    )
    gate = PublishGate(Collection(TARGET_URL, conn=transport))

    result = gate.publish(envelope_for(object_id), wait_for_completion=False)

    assert result.outcome == PUBLISH_COMPLETE
    assert result.accepted is True
    assert bool(result.status) is True
    assert result.status.success_count == 1
    assert result.receipt.status_state == "complete"


def test_draft_bound_to_other_collection_is_routing_mismatch():
    transport = FakeTransport(collections={TARGET_URL: WRITABLE_TARGET})
    gate = PublishGate(Collection(TARGET_URL, conn=transport))
    queue = DraftQueue()
    queue.add(
        envelope_for("indicator--misrouted-0001-0000-0000-000000000001"),
        draft_id="draft-misroute",
        target_id=WRONG_ID,
        target_url=WRONG_URL,
    )

    result = gate.publish_draft(queue.get("draft-misroute"))

    assert result.outcome == PUBLISH_ROUTING_MISMATCH
    assert queue.get("draft-misroute").state == DRAFT_ROUTING_MISMATCH
    assert transport.requests_for("POST") == []


def test_revoke_write_after_queue_then_drain_never_misroutes_drafts():
    transport = FakeTransport(collections={
        TARGET_URL: WRITABLE_TARGET,
        WRONG_URL: READ_ONLY_WRONG,
    })

    # The receiver reads the Collection description once and confirms the
    # write permission from that already-read resource.
    target = Collection(TARGET_URL, conn=transport)
    target.refresh()
    assert target.can_write is True

    gate = PublishGate(target)
    queue = DraftQueue()
    draft_object_ids = [
        "indicator--draft-0001-0000-0000-000000000001",
        "indicator--draft-0002-0000-0000-000000000002",
        "indicator--draft-0003-0000-0000-000000000003",
    ]
    for index, object_id in enumerate(draft_object_ids, start=1):
        queue.add(
            envelope_for(object_id),
            draft_id="draft-{}".format(index),
            target_id=TARGET_ID,
            target_url=TARGET_URL,
        )

    # The first draft passes the gate and is uploaded to the intended
    # Collection; the returned Status is still pending (request awaiting the
    # counterpart's receipt).
    first_draft = queue.get("draft-1")
    first_result = gate.publish_draft(first_draft, wait_for_completion=False)
    assert first_result.outcome == PUBLISH_QUEUED
    assert first_draft.state == DRAFT_PENDING_RECEIPT
    assert first_result.status.status == "pending"
    assert bool(first_result.status) is False
    assert first_result.receipt.collection_id == TARGET_ID
    assert first_result.receipt.status_id == STATUS_ID

    assert len(transport.requests_for("POST")) == 1
    assert transport.posts_to(TARGET_OBJECTS_URL)
    assert transport.posts_to(WRONG_OBJECTS_URL) == []
    assert transport.requests_for("POST")[0].json_body()["objects"][0]["id"] \
        == draft_object_ids[0]

    # After the upload is queued, the server revokes the Collection's write
    # eligibility (the Collection Resource now reports can_write=false).
    transport.revoke_write(TARGET_URL)
    assert transport.collections[normalize(TARGET_URL)]["can_write"] is False

    # Following the pending Status only polls the status resource; it never
    # resubmits the draft.
    assert gate.refresh_status(first_result.status) == PUBLISH_QUEUED
    assert first_result.status.pending_count == 1
    assert len(transport.requests_for("POST")) == 1

    # The next queue tick re-checks the description and observes the revoke.
    drain_results = gate.drain(queue, wait_for_completion=False)
    assert [result.outcome for result in drain_results] == [
        PUBLISH_BLOCKED, PUBLISH_BLOCKED
    ]
    assert all(result.decision.verdict == GATE_UNWRITABLE
               for result in drain_results)
    assert all(result.decision.can_write is False for result in drain_results)
    assert queue.get("draft-2").state == DRAFT_BLOCKED
    assert queue.get("draft-3").state == DRAFT_BLOCKED
    # The shared client Collection now holds the revoked description too.
    assert target.can_write is False

    # A later retry tick must keep blocking the drafts instead of routing
    # them to another Collection.
    queue.requeue_blocked()
    retry_results = gate.drain(queue)
    assert len(retry_results) == 2
    assert all(result.outcome == PUBLISH_BLOCKED for result in retry_results)
    assert all(result.decision.verdict == GATE_UNWRITABLE
               for result in retry_results)

    # Observation of the fake transport and the routing audit:
    # exactly one POST ever happened, to the correct Collection, and no draft
    # reached the wrong Collection.
    assert len(transport.requests_for("POST")) == 1
    assert len(transport.posts_to(TARGET_OBJECTS_URL)) == 1
    assert transport.posts_to(WRONG_OBJECTS_URL) == []

    audit = gate.audit(queue)
    assert audit.ok
    assert len(audit.deliveries) == 1
    assert audit.deliveries[0].draft_id == "draft-1"
    assert audit.deliveries[0].collection_id == TARGET_ID
    assert queue.for_target(target_id=WRONG_ID) == []
    assert queue.for_target(target_id=TARGET_ID)

    # The decoy Collection is explicitly read-only.  A gate wrapping it
    # refuses publication as well, so it is not a viable fallback target.
    wrong_collection = Collection(WRONG_URL, conn=transport)
    wrong_gate = PublishGate(wrong_collection)
    wrong_decision = wrong_gate.assess()
    assert wrong_decision.verdict == GATE_UNWRITABLE
    wrong_result = wrong_gate.publish(
        envelope_for("indicator--wrong-collection-attempt-0001"),
        draft_id="wrong-attempt",
    )
    assert wrong_result.outcome == PUBLISH_BLOCKED
    assert transport.posts_to(WRONG_OBJECTS_URL) == []
    assert len(transport.requests_for("POST")) == 1
