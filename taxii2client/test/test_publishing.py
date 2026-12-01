import json
import threading

import pytest
import responses

from taxii2client import MEDIA_TYPE_TAXII_V21
from taxii2client.exceptions import (
    InvalidArgumentsError, QuotaExceededError, TAXIIServiceException,
)
from taxii2client.publishing import (
    FakeTAXIIClient, LocalTransport, Publication, QuotaAwarePublisher,
    _load_envelope,
)
from taxii2client.quota import QuotaManager
from taxii2client.v21 import Collection

SCOPE = "collection-1"


def make_object(obj_id):
    return {
        "type": "indicator",
        "id": obj_id,
        "spec_version": "2.1",
        "created": "2020-01-01T00:00:00.000Z",
        "modified": "2020-01-01T00:00:00.000Z",
    }


@pytest.fixture
def objects():
    return [make_object("indicator--{:02d}".format(index))
            for index in range(6)]


@pytest.fixture
def quota_manager():
    return QuotaManager(default_limit=10, default_window_seconds=3600)


@pytest.fixture
def transport():
    return LocalTransport()


@pytest.fixture
def publisher(transport, quota_manager):
    client = FakeTAXIIClient(SCOPE, transport)
    return QuotaAwarePublisher(client, quota_manager)


def test_envelope_input_formats(objects):
    envelope_dict = {"objects": objects}
    envelope_text = json.dumps(envelope_dict)
    envelope_bin = envelope_text.encode("utf-8")

    assert _load_envelope(envelope_dict) == objects
    assert _load_envelope(envelope_text) == objects
    assert _load_envelope(envelope_bin) == objects
    assert _load_envelope(objects) == objects

    with pytest.raises(TypeError):
        _load_envelope(123)


def test_successful_publish_confirms_reservation(publisher, quota_manager,
                                                 transport, objects):
    result = publisher.publish({"objects": objects})

    assert isinstance(result, Publication)
    assert result.status.status == "complete"
    assert result.accepted_count == 6
    assert result.rejected_count == 0
    assert result.reservation.confirmed == 6
    assert quota_manager.usage(SCOPE) == 6
    assert transport.accepted_ids(SCOPE) == set(
        obj["id"] for obj in objects)


def test_quota_exceeded_never_calls_transport(quota_manager, objects):
    transport = LocalTransport()
    quota_manager.configure_collection(SCOPE, limit=5, window_seconds=3600)
    publisher = QuotaAwarePublisher(
        FakeTAXIIClient(SCOPE, transport), quota_manager)

    with pytest.raises(QuotaExceededError):
        publisher.publish({"objects": objects})

    assert transport.requests == []
    assert quota_manager.usage(SCOPE) == 0


def test_atomic_group_requires_whole_group_to_fit(quota_manager, objects,
                                                  transport):
    quota_manager.configure_collection(SCOPE, limit=3, window_seconds=3600)
    publisher = QuotaAwarePublisher(
        FakeTAXIIClient(SCOPE, transport), quota_manager)
    primary = objects[0]
    dependencies = objects[1:4]

    with pytest.raises(QuotaExceededError):
        publisher.publish(
            {"objects": objects},
            groups=[[primary] + dependencies])

    assert transport.requests == []
    assert quota_manager.usage(SCOPE) == 0


def test_atomic_group_admitted_when_it_fits(quota_manager, objects,
                                            transport):
    quota_manager.configure_collection(SCOPE, limit=6, window_seconds=3600)
    publisher = QuotaAwarePublisher(
        FakeTAXIIClient(SCOPE, transport), quota_manager)
    group = objects[:3]

    result = publisher.publish(
        {"objects": objects}, groups=[group])

    assert result.accepted_count == 6
    assert quota_manager.usage(SCOPE) == 6
    assert len(transport.requests) == 1


def test_invalid_groups_are_rejected(publisher, objects):
    with pytest.raises(InvalidArgumentsError):
        publisher.publish(
            {"objects": objects},
            groups=[[objects[0], make_object("indicator--foreign")]])

    with pytest.raises(InvalidArgumentsError):
        publisher.publish(
            {"objects": objects},
            groups=[[objects[0]], [objects[0]]])

    with pytest.raises(InvalidArgumentsError):
        publisher.publish(
            {"objects": [{"type": "indicator"}]},
            groups=[[{"type": "indicator"}]])


def test_transport_exception_releases_full_reservation(publisher,
                                                       quota_manager,
                                                       objects):
    class ExplodingClient(object):
        id = SCOPE

        def add_objects(self, envelope, **kwargs):
            raise TAXIIServiceException("connection reset")

    failing_publisher = QuotaAwarePublisher(
        ExplodingClient(), quota_manager)

    with pytest.raises(TAXIIServiceException):
        failing_publisher.publish({"objects": objects})

    assert quota_manager.usage(SCOPE) == 0


def test_partial_success_releases_only_rejected_share(quota_manager, objects):
    failing_id = objects[2]["id"]
    transport = LocalTransport(fail_ids={failing_id})
    publisher = QuotaAwarePublisher(
        FakeTAXIIClient(SCOPE, transport), quota_manager)

    result = publisher.publish({"objects": objects})

    assert result.accepted_count == 5
    assert result.rejected_count == 1
    assert result.rejected_ids == [failing_id]
    assert quota_manager.usage(SCOPE) == 5
    assert quota_manager.available(SCOPE) == 5


def test_replay_of_partial_success_changes_quota_once(quota_manager, objects):
    failing_id = objects[2]["id"]
    transport = LocalTransport(fail_ids={failing_id})
    publisher = QuotaAwarePublisher(
        FakeTAXIIClient(SCOPE, transport), quota_manager)

    first = publisher.publish({"objects": objects})
    usage_after_first = quota_manager.usage(SCOPE)
    assert usage_after_first == 5

    # Replay the exact same envelope: accepted objects are skipped, only the
    # previously rejected one is retried and fails again.
    replay = publisher.publish({"objects": objects})

    assert replay.skipped_count == 5
    assert replay.accepted_count == 0
    assert replay.rejected_count == 1
    assert quota_manager.usage(SCOPE) == usage_after_first
    assert len(transport.requests) == 2
    assert len(transport.requests[1]["objects"]) == 1
    # The fake server still holds a single copy of each accepted object.
    assert len(transport.accepted_ids(SCOPE)) == 5


def test_replay_succeeds_after_failure_clears(quota_manager, objects):
    failing_id = objects[2]["id"]
    transport = LocalTransport(fail_ids={failing_id})
    publisher = QuotaAwarePublisher(
        FakeTAXIIClient(SCOPE, transport), quota_manager)

    publisher.publish({"objects": objects})
    assert quota_manager.usage(SCOPE) == 5

    # The partner fixes the object and the transport accepts it on retry.
    transport.fail_ids.clear()
    retry = publisher.publish({"objects": objects})

    assert retry.skipped_count == 5
    assert retry.accepted_count == 1
    assert retry.rejected_count == 0
    assert quota_manager.usage(SCOPE) == 6
    assert len(transport.accepted_ids(SCOPE)) == 6


def test_full_replay_is_a_noop(publisher, quota_manager, transport, objects):
    publisher.publish({"objects": objects})
    usage = quota_manager.usage(SCOPE)

    replay = publisher.publish({"objects": objects})

    assert replay.skipped_count == 6
    assert replay.accepted_count == 0
    assert replay.reservation is None
    assert len(transport.requests) == 1
    assert quota_manager.usage(SCOPE) == usage


def test_asynchronous_rejection_releases_reservation(quota_manager, objects):
    transport = LocalTransport(asynchronous=True)
    publisher = QuotaAwarePublisher(
        FakeTAXIIClient(SCOPE, transport), quota_manager)

    pending = publisher.publish(
        {"objects": objects}, wait_for_completion=False)

    assert pending.status.status == "pending"
    assert pending.reservation.outstanding == 6
    assert quota_manager.usage(SCOPE) == 6

    final_status = transport.reject_pending(pending.status.id)
    settled = publisher.settle(final_status, pending)

    assert settled.accepted_count == 0
    assert settled.rejected_count == 6
    assert quota_manager.usage(SCOPE) == 0
    assert transport.accepted_ids(SCOPE) == set()


def test_asynchronous_partial_acceptance(quota_manager, objects):
    transport = LocalTransport(asynchronous=True)
    publisher = QuotaAwarePublisher(
        FakeTAXIIClient(SCOPE, transport), quota_manager)
    rejected_id = objects[-1]["id"]

    pending = publisher.publish(
        {"objects": objects}, wait_for_completion=False)
    final_status = transport.resolve(
        pending.status.id, fail_ids={rejected_id})
    settled = publisher.settle(final_status, pending)

    assert settled.accepted_count == 5
    assert settled.rejected_count == 1
    assert quota_manager.usage(SCOPE) == 5
    assert rejected_id not in transport.accepted_ids(SCOPE)


def test_group_partial_failure_releases_failed_share(quota_manager, objects):
    # The dependency fails server-side; the primary and the other objects are
    # still accepted, and only the failed object's share is given back.
    failed_dependency = objects[1]["id"]
    transport = LocalTransport(fail_ids={failed_dependency})
    publisher = QuotaAwarePublisher(
        FakeTAXIIClient(SCOPE, transport), quota_manager)
    group = objects[:3]

    result = publisher.publish(
        {"objects": objects}, groups=[group])

    assert result.accepted_count == 5
    assert result.rejected_ids == [failed_dependency]
    assert quota_manager.usage(SCOPE) == 5

    # Replaying retries the dependency alone and, once fixed, takes one slot.
    transport.fail_ids.clear()
    retry = publisher.publish({"objects": objects}, groups=[group])
    assert retry.skipped_count == 5
    assert retry.accepted_count == 1
    assert quota_manager.usage(SCOPE) == 6


def test_shared_pool_async_rejection_releases_every_bucket(objects):
    quota_manager = QuotaManager(
        default_limit=10, default_window_seconds=3600)
    quota_manager.create_shared_pool("shared-pool", limit=10,
                                    window_seconds=3600)
    quota_manager.attach_to_shared_pool(SCOPE, "shared-pool")
    transport = LocalTransport(asynchronous=True)
    publisher = QuotaAwarePublisher(
        FakeTAXIIClient(SCOPE, transport), quota_manager)

    pending = publisher.publish(
        {"objects": objects}, wait_for_completion=False)
    assert quota_manager.usage("shared-pool") == 6

    settled = publisher.settle(
        transport.reject_pending(pending.status.id), pending)

    assert settled.rejected_count == 6
    assert quota_manager.usage(SCOPE) == 0
    assert quota_manager.usage("shared-pool") == 0
    assert quota_manager.available("shared-pool") == 10


def test_cannot_settle_still_pending_status(publisher, objects):
    transport = LocalTransport(asynchronous=True)
    async_publisher = QuotaAwarePublisher(
        FakeTAXIIClient(SCOPE, transport), publisher.quota_manager)
    pending = async_publisher.publish(
        {"objects": objects}, wait_for_completion=False)

    with pytest.raises(InvalidArgumentsError):
        async_publisher.settle(pending.status, pending)


def test_concurrent_publishers_share_pool_without_double_spend(objects):
    quota_manager = QuotaManager(
        default_limit=10, default_window_seconds=3600)
    quota_manager.create_shared_pool("shared-pool", limit=7,
                                    window_seconds=3600)
    quota_manager.attach_to_shared_pool(SCOPE, "shared-pool")
    transport = LocalTransport()

    barrier = threading.Barrier(7)
    outcomes = []

    def worker():
        publisher = QuotaAwarePublisher(
            FakeTAXIIClient(SCOPE, transport), quota_manager)
        barrier.wait()
        try:
            # Seven workers race for exactly seven slots: every worker wins
            # one slot, and an eighth submission must be rejected because no
            # headroom remains.
            publisher.publish({"objects": objects[:1]})
            outcomes.append(True)
        except QuotaExceededError:
            outcomes.append(False)

    threads = [threading.Thread(target=worker) for _ in range(7)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert sum(outcomes) == 7
    assert quota_manager.usage("shared-pool") == 7
    assert quota_manager.usage(SCOPE) == 7

    with pytest.raises(QuotaExceededError):
        QuotaAwarePublisher(
            FakeTAXIIClient(SCOPE, transport), quota_manager
        ).publish({"objects": objects[:1]})


def test_local_transport_is_idempotent_by_object_id(objects):
    transport = LocalTransport()
    client = FakeTAXIIClient(SCOPE, transport)

    client.add_objects({"objects": objects})
    client.add_objects({"objects": objects})

    assert len(transport.requests) == 2
    assert transport.accepted_ids(SCOPE) == set(
        obj["id"] for obj in objects)
    second_status = transport.get_status(
        list(transport._statuses)[-1])
    assert second_status.success_count == 6
    assert second_status.failure_count == 0


COLLECTION_URL = (
    "https://example.com/api1/collections/"
    "e278b87e-0f9b-4c63-a34c-c8f0b3e91acb/")
OBJECTS_URL = COLLECTION_URL + "objects/"

WRITABLE_COLLECTION_INFO = {
    "id": "e278b87e-0f9b-4c63-a34c-c8f0b3e91acb",
    "title": "Writable Collection",
    "can_read": False,
    "can_write": True,
    "media_types": ["application/stix+json;version=2.1"],
}


@responses.activate
def test_wrapper_works_with_real_v21_collection(quota_manager, objects):
    status_response = {
        "id": "350dae03-d2d8-4bd3-bc1d-8160589693e3",
        "status": "complete",
        "total_count": 6,
        "success_count": 6,
        "successes": [{"id": obj["id"]} for obj in objects],
        "failure_count": 0,
        "failures": [],
        "pending_count": 0,
        "pendings": [],
    }
    responses.add(responses.POST, OBJECTS_URL, json=status_response,
                  status=202, content_type=MEDIA_TYPE_TAXII_V21)

    collection = Collection(
        COLLECTION_URL, collection_info=WRITABLE_COLLECTION_INFO)
    publisher = QuotaAwarePublisher(collection, quota_manager)

    result = publisher.publish({"objects": objects})

    assert result.accepted_count == 6
    assert quota_manager.usage(WRITABLE_COLLECTION_INFO["id"]) == 6
    assert len(responses.calls) == 1

    # Replaying through the real collection skips every accepted object and
    # performs no HTTP call at all.
    replay = publisher.publish({"objects": objects})
    assert replay.skipped_count == 6
    assert len(responses.calls) == 1
