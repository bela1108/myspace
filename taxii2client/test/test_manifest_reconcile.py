import json

import responses

from taxii2client import MEDIA_TYPE_TAXII_V20, MEDIA_TYPE_TAXII_V21
from taxii2client.reconcile import (
    ManifestBatch,
    ManifestReconciler,
    _canonical_version_key,
    fetch_manifest_batches,
    reconcile_collection_manifests,
    reconcile_manifest,
    reconcile_manifest_batches,
)
from taxii2client.v20 import Collection as Taxii20Collection
from taxii2client.v21 import Collection as Taxii21Collection

STIX21_MEDIA_TYPE = "application/stix+json;version=2.1"
STIX20_MEDIA_TYPE = "application/vnd.oasis.stix+json; version=2.0"

COLLECTION_ID = "manifest-reconciliation-collection"
COLLECTION_URL = "https://intelligence.example/api1/collections/{}/".format(COLLECTION_ID)
MANIFEST_URL = COLLECTION_URL + "manifest/"
COLLECTION_INFO = {
    "id": COLLECTION_ID,
    "title": "Manifest Reconciliation Collection",
    "description": "Fake collection used by client-side reconciliation tests",
    "can_read": True,
    "can_write": False,
    "media_types": [STIX21_MEDIA_TYPE],
}

DUP_ID = "indicator--11111111-1111-4111-8111-111111111111"
ALPHA_ID = "indicator--22222222-2222-4222-8222-222222222222"
SAME_INSTANT_ID = "indicator--33333333-3333-4333-8333-333333333333"
BETA_ID = "indicator--44444444-4444-4444-8444-444444444444"
FINAL_ONLY_ID = "indicator--55555555-5555-4555-8555-555555555555"
BAD_VERSION_ID = "indicator--66666666-6666-4666-8666-666666666666"

DUP_VERSION_A = "2026-01-01T00:00:00.000Z"
DUP_VERSION_B = "2026-01-01T00:00:00Z"
DUP_DATE_ADDED = "2026-01-02T00:00:00Z"
ALPHA_VERSION = "2026-01-01T12:00:00.000Z"
ALPHA_DATE_ADDED = "2026-01-03T00:00:00Z"
SAME_INSTANT_VERSION = "2026-01-01T00:00:00Z"
SAME_INSTANT_DATE_ADDED = "2026-01-02T12:00:00Z"
BETA_VERSION = "2026-01-02T00:00:00Z"
BETA_DATE_ADDED = "2026-01-04T00:00:00Z"
FINAL_ONLY_VERSION = "2026-01-05T00:00:00Z"
FINAL_ONLY_DATE_ADDED = "2026-01-06T00:00:00Z"
BAD_DATE_ADDED = "2026-01-07T00:00:00Z"


def manifest_entry(object_id, version, date_added, media_type=STIX21_MEDIA_TYPE):
    return {
        "id": object_id,
        "version": version,
        "date_added": date_added,
        "media_type": media_type,
    }


BATCH_A = {
    "objects": [
        manifest_entry(DUP_ID, DUP_VERSION_A, DUP_DATE_ADDED),
        manifest_entry(ALPHA_ID, ALPHA_VERSION, ALPHA_DATE_ADDED),
        manifest_entry(SAME_INSTANT_ID, SAME_INSTANT_VERSION, SAME_INSTANT_DATE_ADDED),
    ]
}

BATCH_B = {
    "objects": [
        manifest_entry(DUP_ID, DUP_VERSION_B, DUP_DATE_ADDED),
        manifest_entry(BETA_ID, BETA_VERSION, BETA_DATE_ADDED),
        {
            "type": "indicator",
            "id": BAD_VERSION_ID,
            "date_added": BAD_DATE_ADDED,
        },
    ]
}

FINAL_MANIFEST = {
    "objects": [
        manifest_entry(DUP_ID, DUP_VERSION_B, DUP_DATE_ADDED),
        manifest_entry(ALPHA_ID, ALPHA_VERSION, ALPHA_DATE_ADDED),
        manifest_entry(SAME_INSTANT_ID, SAME_INSTANT_VERSION, SAME_INSTANT_DATE_ADDED),
        manifest_entry(BETA_ID, BETA_VERSION, BETA_DATE_ADDED),
        manifest_entry(FINAL_ONLY_ID, FINAL_ONLY_VERSION, FINAL_ONLY_DATE_ADDED),
    ]
}

BATCH_PAYLOADS = {
    "batch-a": BATCH_A,
    "batch-b": BATCH_B,
}

DUP_KEY = _canonical_version_key(DUP_ID, DUP_VERSION_A)
ALPHA_KEY = _canonical_version_key(ALPHA_ID, ALPHA_VERSION)
SAME_INSTANT_KEY = _canonical_version_key(SAME_INSTANT_ID, SAME_INSTANT_VERSION)
BETA_KEY = _canonical_version_key(BETA_ID, BETA_VERSION)
FINAL_ONLY_KEY = _canonical_version_key(FINAL_ONLY_ID, FINAL_ONLY_VERSION)

CANONICAL_FIELDS = (
    "id",
    "version",
    "version_key",
    "media_type",
    "date_added",
    "server_added_values",
    "version_aliases",
    "batch_ids",
    "observation_count",
    "batch_count",
    "duplicate",
)


def run_v21_order(order):
    with responses.RequestsMock() as rsps:
        for batch_id in order:
            rsps.add(
                responses.GET,
                MANIFEST_URL,
                body=json.dumps(BATCH_PAYLOADS[batch_id]),
                status=200,
                content_type=MEDIA_TYPE_TAXII_V21,
            )
        rsps.add(
            responses.GET,
            MANIFEST_URL,
            body=json.dumps(FINAL_MANIFEST),
            status=200,
            content_type=MEDIA_TYPE_TAXII_V21,
        )

        collection = Taxii21Collection(COLLECTION_URL, collection_info=COLLECTION_INFO)
        result = reconcile_collection_manifests(
            collection,
            [{}, {}],
            final_manifest_request={},
            batch_ids=list(order),
        )

        assert len(rsps.calls) == 3
        assert [call.request.url for call in rsps.calls] == [MANIFEST_URL] * 3
        return result


def canonical_projection(result):
    return [{field: record[field] for field in CANONICAL_FIELDS} for record in result["manifest"]]


def assert_cross_checked(result):
    json.dumps(result)

    assert len(result["observation_order"]) == result["raw_occurrence_count"]
    assert set(result["server_added_times"]) == set(result["manifest_by_key"])

    for report in result["batch_reports"]:
        assert report["source"] == MANIFEST_URL
        for entry in report["entries"]:
            if entry["status"] != "confirmed":
                continue
            record = result["manifest_by_key"][entry["version_key"]]
            assert entry["batch_id"] in record["batch_ids"]
            assert any(observation["sequence"] == entry["sequence"] for observation in record["observations"])

    for record in result["manifest"]:
        assert record["observation_count"] == len(record["observations"])
        assert record["batch_count"] == len(record["batch_ids"])


def assert_batch_reports_preserve_response_order(result):
    batch_a = result["reports_by_batch_id"]["batch-a"]
    batch_b = result["reports_by_batch_id"]["batch-b"]

    assert [entry["id"] for entry in batch_a["entries"]] == [
        DUP_ID,
        ALPHA_ID,
        SAME_INSTANT_ID,
    ]
    assert [entry["position"] for entry in batch_a["entries"]] == [0, 1, 2]
    assert batch_a["confirmed_count"] == 3
    assert batch_a["unconfirmed_count"] == 0
    assert batch_a["unique_keys"] == [DUP_KEY, ALPHA_KEY, SAME_INSTANT_KEY]

    assert [entry["id"] for entry in batch_b["entries"]] == [
        DUP_ID,
        BETA_ID,
        BAD_VERSION_ID,
    ]
    assert [entry["position"] for entry in batch_b["entries"]] == [0, 1, 2]
    assert batch_b["confirmed_count"] == 2
    assert batch_b["unconfirmed_count"] == 1
    assert batch_b["entries"][2]["reason"] == "missing_version"


def test_fake_http_both_orders_cross_check_batch_reports_and_manifest():
    report_ab = run_v21_order(("batch-a", "batch-b"))
    report_ba = run_v21_order(("batch-b", "batch-a"))

    assert_cross_checked(report_ab)
    assert_cross_checked(report_ba)
    assert_batch_reports_preserve_response_order(report_ab)
    assert_batch_reports_preserve_response_order(report_ba)

    assert [report["batch_id"] for report in report_ab["batch_reports"]] == [
        "batch-a",
        "batch-b",
    ]
    assert [report["batch_id"] for report in report_ba["batch_reports"]] == [
        "batch-b",
        "batch-a",
    ]

    assert report_ab["summary"] == {
        "batch_count": 2,
        "raw_occurrence_count": 6,
        "valid_occurrence_count": 5,
        "unique_object_version_count": 4,
        "duplicate_observation_count": 1,
        "unconfirmed_count": 2,
    }
    assert report_ba["summary"] == report_ab["summary"]

    assert [record["id"] for record in report_ab["manifest"]] == [
        DUP_ID,
        SAME_INSTANT_ID,
        ALPHA_ID,
        BETA_ID,
    ]
    assert canonical_projection(report_ab) == canonical_projection(report_ba)
    assert report_ab["final_manifest_comparison"] == (report_ba["final_manifest_comparison"])

    assert [item["version_key"] for item in report_ab["observation_order"]] == [
        DUP_KEY,
        ALPHA_KEY,
        SAME_INSTANT_KEY,
        DUP_KEY,
        BETA_KEY,
        None,
    ]
    assert [item["version_key"] for item in report_ba["observation_order"]] == [
        DUP_KEY,
        BETA_KEY,
        None,
        DUP_KEY,
        ALPHA_KEY,
        SAME_INSTANT_KEY,
    ]
    assert [item["sequence"] for item in report_ab["observation_order"]] == [1, 2, 3, 4, 5, 6]
    assert [item["sequence"] for item in report_ba["observation_order"]] == [1, 2, 3, 4, 5, 6]

    dup_ab = report_ab["manifest_by_key"][DUP_KEY]
    dup_ba = report_ba["manifest_by_key"][DUP_KEY]
    assert dup_ab["version"] == DUP_VERSION_A
    assert dup_ba["version"] == DUP_VERSION_A
    assert dup_ab["date_added"] == DUP_DATE_ADDED
    assert dup_ba["date_added"] == DUP_DATE_ADDED
    assert dup_ab["server_added_values"] == [DUP_DATE_ADDED]
    assert dup_ba["server_added_values"] == [DUP_DATE_ADDED]
    assert dup_ab["observation_count"] == 2
    assert dup_ab["duplicate"] is True
    assert [(item["batch_id"], item["sequence"], item["batch_sequence"]) for item in dup_ab["observations"]] == [("batch-a", 1, 1), ("batch-b", 4, 2)]
    assert [(item["batch_id"], item["sequence"], item["batch_sequence"]) for item in dup_ba["observations"]] == [("batch-b", 1, 1), ("batch-a", 4, 2)]

    bad_ab = next(item for item in report_ab["unresolved_objects"] if item["reason"] == "missing_version")
    bad_ba = next(item for item in report_ba["unresolved_objects"] if item["reason"] == "missing_version")
    assert bad_ab["batch_id"] == "batch-b"
    assert bad_ab["sequence"] == 6
    assert bad_ab["raw_entry"]["id"] == BAD_VERSION_ID
    assert bad_ba["batch_id"] == "batch-b"
    assert bad_ba["sequence"] == 3
    assert bad_ba["raw_entry"]["id"] == BAD_VERSION_ID

    source_unconfirmed = report_ab["source_unconfirmed_objects"]
    assert len(source_unconfirmed) == 1
    assert source_unconfirmed[0]["key"] == FINAL_ONLY_KEY
    assert source_unconfirmed[0]["id"] == FINAL_ONLY_ID
    assert source_unconfirmed[0]["date_added"] == FINAL_ONLY_DATE_ADDED
    comparison = report_ab["final_manifest_comparison"]
    assert comparison["matched_keys"] == sorted([DUP_KEY, ALPHA_KEY, SAME_INSTANT_KEY, BETA_KEY])
    assert comparison["observed_only_keys"] == []
    assert comparison["final_only_keys"] == [FINAL_ONLY_KEY]
    assert comparison["metadata_conflicts"] == []


def test_manifest_batch_and_json_wrapper_are_embeddable_inputs():
    result = reconcile_manifest_batches(
        [
            ManifestBatch(BATCH_A, batch_id="manifest-object"),
            {
                "batch_id": "json-wrapper",
                "manifest": json.dumps(BATCH_B),
            },
        ]
    )

    assert result["batch_count"] == 2
    assert result["batch_reports"][0]["batch_id"] == "manifest-object"
    assert result["batch_reports"][1]["batch_id"] == "json-wrapper"
    assert result["unique_object_version_count"] == 4
    assert result["duplicate_observation_count"] == 1
    assert len(result["unresolved_objects"]) == 1
    assert result["unresolved_objects"][0]["raw_entry"]["id"] == BAD_VERSION_ID


def test_stateful_reconciler_and_singular_alias_match_functional_api():
    functional = reconcile_manifest_batches([BATCH_A, BATCH_B], final_manifest=FINAL_MANIFEST)
    stateful = ManifestReconciler(batches=[BATCH_A, BATCH_B], final_manifest=FINAL_MANIFEST).reconcile()
    aliased = reconcile_manifest([BATCH_A, BATCH_B], final_manifest=FINAL_MANIFEST)

    assert stateful["manifest"] == functional["manifest"]
    assert aliased["manifest"] == functional["manifest"]


def test_taxii20_versions_list_expands_each_version_without_recounting_duplicates():
    collection_id = "taxii20-reconciliation-collection"
    collection_url = "https://taxii20.example/api1/collections/{}/".format(collection_id)
    manifest_url = collection_url + "manifest/"
    collection_info = {
        "id": collection_id,
        "title": "TAXII 2.0 Reconciliation",
        "description": "Fake TAXII 2.0 collection",
        "can_read": True,
        "can_write": False,
        "media_types": [STIX20_MEDIA_TYPE],
    }
    object_id = "indicator--77777777-7777-4777-8777-777777777777"
    versions = [
        "2020-01-01T00:00:00.000Z",
        "2020-01-02T00:00:00.000Z",
    ]
    payload = {
        "objects": [
            {
                "id": object_id,
                "date_added": "2020-01-03T00:00:00Z",
                "versions": versions,
                "media_type": STIX20_MEDIA_TYPE,
            },
            {
                "id": object_id,
                "date_added": "2020-01-03T00:00:00Z",
                "versions": list(versions),
                "media_type": STIX20_MEDIA_TYPE,
            },
        ]
    }

    with responses.RequestsMock() as rsps:
        rsps.add(
            responses.GET,
            manifest_url,
            body=json.dumps(payload),
            status=200,
            content_type=MEDIA_TYPE_TAXII_V20,
        )
        collection = Taxii20Collection(collection_url, collection_info=collection_info)
        batches = fetch_manifest_batches(collection, [{}], batch_ids=["taxii20-batch"])
        result = reconcile_manifest_batches(batches)

        assert len(rsps.calls) == 1
        assert rsps.calls[0].request.url == manifest_url

    assert result["raw_occurrence_count"] == 4
    assert result["valid_occurrence_count"] == 4
    assert result["unique_object_version_count"] == 2
    assert result["duplicate_observation_count"] == 2
    assert [record["version"] for record in result["manifest"]] == versions
    assert [item["version_index"] for item in result["observation_order"]] == [0, 1, 0, 1]
    assert all(record["date_added"] == "2020-01-03T00:00:00Z" for record in result["manifest"])
