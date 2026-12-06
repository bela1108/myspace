import json
from types import SimpleNamespace

import pytest
import responses

from taxii2client import MEDIA_TYPE_TAXII_V21
from taxii2client.purpose import (
    DESTINATION_GENERAL_SAMPLE_INDEX,
    PURPOSE_EVENT_PROCESSING,
    PURPOSE_GENERAL_SAMPLE_LIBRARY,
    ArchiveAdapter,
    CollectionAdapter,
    CollectionBinding,
    CollectionRegistry,
    EntryIdentityError,
    EventStore,
    GeneralSampleIndex,
    IngestionPipeline,
    PaginationAdapter,
    PurposeViolationError,
    canonical_json_bytes,
    sha256_bytes,
)
from taxii2client.v21 import Collection


EVENT_COLLECTION_ID = "event-only-collection"
SAMPLE_COLLECTION_ID = "approved-sample-collection"
EVENT_ENTRY_URL = (
    "https://taxii.example/api1/collections/{}/".format(EVENT_COLLECTION_ID)
)
SAMPLE_ENTRY_URL = (
    "https://taxii.example/api1/collections/{}/".format(SAMPLE_COLLECTION_ID)
)
EVENT_OBJECTS_URL = EVENT_ENTRY_URL + "objects/"
SAMPLE_OBJECTS_URL = SAMPLE_ENTRY_URL + "objects/"

SAME_OBJECT = {
    "type": "indicator",
    "id": "indicator--same-object-bytes",
    "spec_version": "2.1",
    "pattern": "[ file:hashes.MD5 = 'd41d8cd98f00b204e9800998ecf8427e' ]",
}
SAME_BYTES = json.dumps(
    SAME_OBJECT, sort_keys=True, separators=(",", ":")
).encode("utf-8")
SAME_DIGEST = sha256_bytes(SAME_BYTES)


class FakeResponse(object):
    def __init__(self, content=b"", url="", status_code=200, headers=None,
                 history=None, redirect_chain=None):
        if isinstance(content, str):
            content = content.encode("utf-8")
        self.content = content
        self.url = url
        self.status_code = status_code
        self.headers = headers or {}
        self.history = history or []
        self.redirect_chain = redirect_chain or ()
        self._json = None

    def json(self):
        if self._json is None:
            self._json = json.loads(self.content.decode("utf-8"))
        return self._json


class ScriptedTransport(object):
    def __init__(self):
        self.routes = {}
        self.calls = []

    def route(self, url, handler):
        self.routes[url] = handler
        return self

    def get(self, url, headers=None, params=None):
        normalized_params = dict(params or {})
        self.calls.append(
            {"url": url, "headers": headers, "params": normalized_params}
        )
        handler = self.routes[url]
        if callable(handler):
            response = handler(self, url, normalized_params)
        else:
            response = handler
        if isinstance(response, BaseException):
            raise response
        return response


def event_binding():
    return CollectionBinding(
        EVENT_COLLECTION_ID,
        EVENT_ENTRY_URL,
        PURPOSE_EVENT_PROCESSING,
        title="Event-only collection",
    )


def sample_binding():
    return CollectionBinding(
        SAMPLE_COLLECTION_ID,
        SAMPLE_ENTRY_URL,
        PURPOSE_GENERAL_SAMPLE_LIBRARY,
        title="Approved sample collection",
    )


def envelope(objects, more=False, next_cursor=""):
    return json.dumps(
        {"objects": objects, "more": more, "next": next_cursor},
        sort_keys=True,
    ).encode("utf-8")


def test_identical_object_bytes_are_kept_separate_by_product_purpose():
    transport = ScriptedTransport()
    redirected_event_url = EVENT_OBJECTS_URL + "?delivery=redirected"
    event_response = FakeResponse(
        SAME_BYTES,
        url=redirected_event_url,
        history=[
            FakeResponse(
                b"",
                url=EVENT_OBJECTS_URL,
                status_code=302,
                headers={"Location": redirected_event_url},
            )
        ],
    )
    transport.route(EVENT_OBJECTS_URL, event_response)
    transport.route(
        SAMPLE_OBJECTS_URL,
        FakeResponse(SAME_BYTES, url=SAMPLE_OBJECTS_URL),
    )

    pipeline = IngestionPipeline(
        event_store=EventStore(),
        archive=ArchiveAdapter(),
        sample_index=GeneralSampleIndex(),
        registry=CollectionRegistry(),
    )

    event_report = pipeline.ingest_binding(
        event_binding(),
        page_fetcher=lambda params: transport.get(
            EVENT_OBJECTS_URL, params=params
        ),
        requested_url=EVENT_OBJECTS_URL,
    )
    sample_report = pipeline.ingest_binding(
        sample_binding(),
        page_fetcher=lambda params: transport.get(
            SAMPLE_OBJECTS_URL, params=params
        ),
        requested_url=SAMPLE_OBJECTS_URL,
    )

    assert event_report.status == "complete"
    assert sample_report.status == "complete"
    assert event_report.objects_received == 1
    assert sample_report.objects_received == 1
    assert event_report.blocked_index == 1
    assert sample_report.new_samples == 1

    event_receipt = event_report.receipts[0]
    sample_receipt = sample_report.receipts[0]
    assert event_receipt.raw_bytes == SAME_BYTES
    assert sample_receipt.raw_bytes == SAME_BYTES
    assert event_receipt.collection_id == EVENT_COLLECTION_ID
    assert sample_receipt.collection_id == SAMPLE_COLLECTION_ID
    assert event_receipt.purpose == PURPOSE_EVENT_PROCESSING
    assert sample_receipt.purpose == PURPOSE_GENERAL_SAMPLE_LIBRARY
    assert event_receipt.same_entry is True
    assert event_receipt.redirect_chain[0] == EVENT_OBJECTS_URL
    assert event_receipt.final_url == redirected_event_url

    assert len(pipeline.event_store) == 2
    event_replays = pipeline.event_store.replay(
        collection_id=EVENT_COLLECTION_ID
    )
    sample_replays = pipeline.event_store.replay(
        collection_id=SAMPLE_COLLECTION_ID
    )
    assert len(event_replays) == 1
    assert len(sample_replays) == 1
    assert event_replays[0].replay_bytes() == SAME_BYTES
    assert sample_replays[0].replay_bytes() == SAME_BYTES

    assert len(pipeline.sample_index) == 1
    indexed_sample = pipeline.sample_index.samples()[0]
    assert indexed_sample.content_sha256 == SAME_DIGEST
    assert indexed_sample.source_collection_ids == {SAMPLE_COLLECTION_ID}
    assert indexed_sample.source_receipt_ids == [sample_receipt.receipt_id]
    assert event_receipt.receipt_id not in indexed_sample.source_receipt_ids

    material = pipeline.archive.summary(SAME_DIGEST)
    assert material.content_sha256 == SAME_DIGEST
    assert material.purposes == {
        PURPOSE_EVENT_PROCESSING,
        PURPOSE_GENERAL_SAMPLE_LIBRARY,
    }
    assert {usage.collection_id for usage in material.usage_records} == {
        EVENT_COLLECTION_ID,
        SAMPLE_COLLECTION_ID,
    }

    scoped_summaries = pipeline.archive.purpose_scoped_summaries()
    assert set(scoped_summaries) == {
        (PURPOSE_EVENT_PROCESSING, SAME_DIGEST),
        (PURPOSE_GENERAL_SAMPLE_LIBRARY, SAME_DIGEST),
    }
    assert (
        scoped_summaries[(PURPOSE_EVENT_PROCESSING, SAME_DIGEST)][
            "receipt_ids"
        ]
        == [event_receipt.receipt_id]
    )
    assert (
        scoped_summaries[(PURPOSE_GENERAL_SAMPLE_LIBRARY, SAME_DIGEST)][
            "receipt_ids"
        ]
        == [sample_receipt.receipt_id]
    )

    with pytest.raises(PurposeViolationError):
        pipeline.sample_index.add(event_receipt)


def test_later_page_duplicates_are_marked_and_index_is_idempotent():
    first_object = {
        "type": "indicator",
        "id": "indicator--page-one",
        "pattern": "[1]",
    }
    shared_object = {
        "type": "indicator",
        "id": "indicator--shared-later-page",
        "pattern": "[shared]",
    }
    second_object = {
        "type": "indicator",
        "id": "indicator--page-two",
        "pattern": "[2]",
    }
    first_page = envelope([first_object, shared_object], more=True,
                         next_cursor="cursor-2")
    second_page = envelope([shared_object, second_object], more=False)

    def route(transport, url, params):
        if params.get("next") == "cursor-2":
            return FakeResponse(second_page, url=url)
        return FakeResponse(first_page, url=url)

    transport = ScriptedTransport().route(SAMPLE_OBJECTS_URL, route)
    pipeline = IngestionPipeline()
    report = pipeline.ingest_binding(
        sample_binding(),
        page_fetcher=lambda params: transport.get(
            SAMPLE_OBJECTS_URL, params=params
        ),
        page_size=2,
    )

    assert report.status == "complete"
    assert report.pages_processed == 2
    assert report.objects_received == 4
    assert report.duplicate_objects == 1
    assert report.indexed_receipts == 4
    assert report.new_samples == 3
    assert len(pipeline.event_store) == 4
    assert len(pipeline.archive.materials()) == 3
    assert len(pipeline.sample_index) == 3

    shared_digest = sha256_bytes(canonical_json_bytes(shared_object))
    archived_shared = pipeline.archive.summary(shared_digest)
    assert len(archived_shared.receipt_ids) == 2
    indexed_shared = pipeline.sample_index.get(shared_digest)
    assert len(indexed_shared.source_receipt_ids) == 2
    assert indexed_shared.source_collection_ids == {SAMPLE_COLLECTION_ID}


def test_failed_page_is_backfilled_from_recorded_checkpoint():
    first_object = {
        "type": "indicator",
        "id": "indicator--before-gap",
        "pattern": "[before]",
    }
    recovered_object = {
        "type": "indicator",
        "id": "indicator--after-gap",
        "pattern": "[after]",
    }
    first_page = envelope([first_object], more=True, next_cursor="page-2")
    second_page = envelope([recovered_object], more=False)
    page_two_calls = {"count": 0}

    def route(transport, url, params):
        if params.get("next") == "page-2":
            page_two_calls["count"] += 1
            if page_two_calls["count"] == 1:
                return ConnectionError("simulated page failure")
            return FakeResponse(second_page, url=url)
        return FakeResponse(first_page, url=url)

    transport = ScriptedTransport().route(SAMPLE_OBJECTS_URL, route)
    pipeline = IngestionPipeline()
    report = pipeline.ingest_binding(
        sample_binding(),
        page_fetcher=lambda params: transport.get(
            SAMPLE_OBJECTS_URL, params=params
        ),
        page_size=1,
    )

    assert report.status == "partial"
    assert len(pipeline.gaps) == 1
    gap = pipeline.gaps[0]
    assert gap.collection_id == SAMPLE_COLLECTION_ID
    assert gap.page_number == 2
    assert gap.params == {"limit": 1, "next": "page-2"}
    assert gap.attempts == 1
    assert len(pipeline.event_store) == 1
    assert page_two_calls["count"] == 1

    backfill_reports = pipeline.backfill_gaps()
    assert len(backfill_reports) == 1
    assert backfill_reports[0].status == "complete"
    assert gap.resolved is True
    assert gap.attempts == 1
    assert gap.backfill_attempts == 1
    assert page_two_calls["count"] == 2
    assert len(pipeline.event_store) == 2
    assert len(pipeline.sample_index) == 2
    assert [
        receipt.object_id for receipt in pipeline.event_store.receipts()
    ] == ["indicator--before-gap", "indicator--after-gap"]


def test_collection_rename_updates_title_but_not_purpose_binding():
    registry = CollectionRegistry()
    binding = CollectionBinding(
        EVENT_COLLECTION_ID,
        EVENT_ENTRY_URL,
        PURPOSE_EVENT_PROCESSING,
        title="Old Event Collection Title",
    )
    registry.register(binding)
    renamed_collection = SimpleNamespace(
        id=EVENT_COLLECTION_ID,
        url=EVENT_ENTRY_URL,
        title="Renamed Event Processing Collection",
    )

    change = registry.observe(renamed_collection)

    assert change.old_title == "Old Event Collection Title"
    assert change.new_title == "Renamed Event Processing Collection"
    assert binding.title == "Renamed Event Processing Collection"
    assert binding.purpose == PURPOSE_EVENT_PROCESSING
    assert len(binding.name_history) == 1

    transport = ScriptedTransport().route(
        EVENT_OBJECTS_URL, FakeResponse(SAME_BYTES, url=EVENT_OBJECTS_URL)
    )
    pipeline = IngestionPipeline(registry=registry)
    report = pipeline.ingest_binding(
        binding,
        page_fetcher=lambda params: transport.get(
            EVENT_OBJECTS_URL, params=params
        ),
    )

    receipt = report.receipts[0]
    assert receipt.collection_title == "Renamed Event Processing Collection"
    assert receipt.purpose == PURPOSE_EVENT_PROCESSING
    assert report.blocked_index == 1
    assert len(pipeline.sample_index) == 0
    assert binding.name_history[0].source == "collection_metadata_refresh"


def test_offset_pagination_uses_content_range_progress():
    first_object = {"id": "indicator--offset-1", "type": "indicator"}
    second_object = {"id": "indicator--offset-2", "type": "indicator"}
    first_page = json.dumps({"objects": [first_object]}).encode("utf-8")
    second_page = json.dumps({"objects": [second_object]}).encode("utf-8")

    def route(transport, url, params):
        if params.get("start") == 1:
            return FakeResponse(
                second_page,
                url=url,
                headers={"Content-Range": "items 1-1/2"},
            )
        return FakeResponse(
            first_page,
            url=url,
            headers={"Content-Range": "items 0-0/2"},
        )

    transport = ScriptedTransport().route(SAMPLE_OBJECTS_URL, route)
    pipeline = IngestionPipeline()
    report = pipeline.ingest_binding(
        sample_binding(),
        page_fetcher=lambda params: transport.get(
            SAMPLE_OBJECTS_URL, params=params
        ),
        pagination_mode="offset",
        page_size=1,
    )

    assert report.status == "complete"
    assert report.pages_processed == 2
    assert report.objects_received == 2
    assert transport.calls[0]["params"] == {"start": 0, "per_request": 1}
    assert transport.calls[1]["params"] == {"start": 1, "per_request": 1}


def test_redirect_to_unregistered_entry_does_not_inherit_purpose():
    binding = event_binding()
    response = FakeResponse(
        SAME_BYTES,
        url="https://other-taxii.example/collections/other/objects/",
    )
    adapter = PaginationAdapter(
        lambda params: response, binding, requested_url=EVENT_OBJECTS_URL
    )

    with pytest.raises(EntryIdentityError):
        list(adapter.iter_pages())


@responses.activate
def test_real_v21_collection_handoff_preserves_approved_purpose():
    collection_id = "91a7b528-80eb-42ed-a74d-c6fbd5a26116"
    entry_url = (
        "https://example.com/api1/collections/{}/".format(collection_id)
    )
    objects_url = entry_url + "objects/"
    stix_object = {
        "type": "indicator",
        "id": "indicator--252c7c11-daf2-42bd-843b-be65edca9f61",
        "spec_version": "2.1",
        "pattern": "[ file:hashes.MD5 = 'd41d8cd98f00b204e9800998ecf8427e' ]",
    }
    responses.add(
        responses.GET,
        objects_url,
        body=json.dumps({"objects": [stix_object]}).encode("utf-8"),
        status=200,
        content_type=MEDIA_TYPE_TAXII_V21,
    )
    collection = Collection(
        entry_url,
        collection_info={
            "id": collection_id,
            "title": "Real TAXII Collection",
            "can_read": True,
            "can_write": False,
            "media_types": [MEDIA_TYPE_TAXII_V21],
        },
    )

    pipeline = IngestionPipeline()
    adapter = CollectionAdapter(
        collection,
        PURPOSE_GENERAL_SAMPLE_LIBRARY,
        registry=pipeline.registry,
    )
    report = adapter.ingest(pipeline, page_size=10)

    assert report.status == "complete"
    assert report.objects_received == 1
    assert len(pipeline.event_store) == 1
    assert len(pipeline.sample_index) == 1
    receipt = pipeline.event_store.receipts()[0]
    assert receipt.collection_id == collection_id
    assert receipt.purpose == PURPOSE_GENERAL_SAMPLE_LIBRARY
    assert receipt.raw_bytes == canonical_json_bytes(stix_object)
    assert "limit=10" in responses.calls[0].request.url
    assert adapter.binding.title == "Real TAXII Collection"


def test_policy_destination_constants_cover_archive_and_index():
    binding = event_binding()
    assert binding.allows("event_store") is True
    assert binding.allows("archive") is True
    assert binding.allows(DESTINATION_GENERAL_SAMPLE_INDEX) is False

    approved = sample_binding()
    assert approved.allows(DESTINATION_GENERAL_SAMPLE_INDEX) is True
