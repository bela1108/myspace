"""Tests for the contract metering sidecar.

A fake transport stands in for the HTTP connection so the same object can
be previewed, formally received, and retried through the real Collection
download interface.
"""

import json

import pytest

from taxii2client.metering import (
    PURPOSE_FORMAL, PURPOSE_PREVIEW, RECEIPT_FORMAL, RECEIPT_PREVIEW,
    RECEIPT_RETRY, ConfirmationStore, MeteringSidecar, QuotaExceededError,
    UnattributableReceiptError
)
from taxii2client.v21 import Collection

COLLECTION_ID = "91a7b528-80eb-42ed-a74d-c6fbd5a26116"
COLLECTION_URL = "https://example.com/api1/collections/{}/".format(COLLECTION_ID)
OBJECT_ID = "indicator--252c7c11-daf2-42bd-843b-be65edca9f61"
OTHER_OBJECT_ID = "indicator--6e8bda4d-1b54-4b16-9d6c-0f8a4f2b9c3d"
VERSION = "2026-12-01T00:00:00.000Z"

CONTRACT_A = "contract-alpha"
CONTRACT_B = "contract-beta"


def stix_object(object_id=OBJECT_ID, version=VERSION):
    return {
        "type": "indicator",
        "id": object_id,
        "created": version,
        "modified": version,
        "pattern": "[file:hashes.MD5 = 'd41d8cd98f00b204e9800998ecf8427e']",
        "valid_from": version,
    }


class FakeTransport(object):
    """A fake transport standing in for _HTTPConnection.

    It serves a fixed envelope for every GET and records the requests so
    tests can assert how often the download interface was exercised.
    """

    def __init__(self, envelope):
        self.envelope = envelope
        self.requests = []

    def get(self, url, headers=None, params=None):
        self.requests.append({"url": url, "headers": headers, "params": params})
        return self.envelope

    def close(self):
        pass


def make_collection(transport):
    return Collection(
        COLLECTION_URL,
        conn=transport,
        collection_info={
            "id": COLLECTION_ID,
            "title": "High Value Indicator Collection",
            "can_read": True,
            "can_write": False,
        },
    )


@pytest.fixture
def transport():
    return FakeTransport({"objects": [stix_object()]})


@pytest.fixture
def collection(transport):
    return make_collection(transport)


@pytest.fixture
def sidecar(tmp_path):
    store = ConfirmationStore(str(tmp_path / "confirmations.json"))
    return MeteringSidecar(store)


def test_preview_formal_then_retry_charges_formal_contract_once(sidecar, collection, transport):
    sidecar.register_contract(CONTRACT_A, quota=10)

    # Service trial read / expert preview of the object.
    receipts = sidecar.collect_object(CONTRACT_A, collection, OBJECT_ID, purpose=PURPOSE_PREVIEW)
    assert [r.kind for r in receipts] == [RECEIPT_PREVIEW]
    assert not receipts[0].chargeable

    # Formal receipt of the same object version.
    receipts = sidecar.collect_object(CONTRACT_A, collection, OBJECT_ID, purpose=PURPOSE_FORMAL)
    assert [r.kind for r in receipts] == [RECEIPT_FORMAL]
    assert receipts[0].chargeable

    # Retry of the already-received version.
    receipts = sidecar.collect_object(CONTRACT_A, collection, OBJECT_ID, purpose=PURPOSE_FORMAL)
    assert [r.kind for r in receipts] == [RECEIPT_RETRY]
    assert not receipts[0].chargeable

    # All three flows used the same download interface.
    assert len(transport.requests) == 3
    for request in transport.requests:
        assert request["url"] == COLLECTION_URL + "objects/" + OBJECT_ID + "/"

    # The approval result charges the formal contract exactly once.
    result = sidecar.settle(CONTRACT_A)
    assert result["charged"] == 1
    assert result["versions"] == [(OBJECT_ID, VERSION)]
    assert len(result["authorizations"]) == 1
    assert result["authorizations"][0]["contract_id"] == CONTRACT_A


def test_other_contracts_formal_collection_has_own_authorization(sidecar, collection):
    sidecar.register_contract(CONTRACT_A, quota=10)
    sidecar.register_contract(CONTRACT_B, quota=10)

    sidecar.collect_object(CONTRACT_A, collection, OBJECT_ID, purpose=PURPOSE_FORMAL)
    receipts = sidecar.collect_object(CONTRACT_B, collection, OBJECT_ID, purpose=PURPOSE_FORMAL)

    # The same version under another contract is an independent formal
    # receipt, not a retry of the first contract's.
    assert [r.kind for r in receipts] == [RECEIPT_FORMAL]

    result_a = sidecar.settle(CONTRACT_A)
    result_b = sidecar.settle(CONTRACT_B)
    assert result_a["charged"] == 1
    assert result_b["charged"] == 1
    assert result_b["authorizations"][0]["contract_id"] == CONTRACT_B
    assert result_b["authorizations"][0]["object_id"] == OBJECT_ID


def test_unattributable_receipt_never_touches_another_contract(sidecar, collection, transport):
    sidecar.register_contract(CONTRACT_A, quota=10)
    sidecar.collect_object(CONTRACT_A, collection, OBJECT_ID, purpose=PURPOSE_FORMAL)

    # An unregistered contract cannot be verified, so the receipt is
    # rejected before any download or charge happens.
    with pytest.raises(UnattributableReceiptError):
        sidecar.collect_object("contract-ghost", collection, OBJECT_ID, purpose=PURPOSE_FORMAL)

    assert len(transport.requests) == 1  # only contract A's formal receipt
    result = sidecar.settle(CONTRACT_A)
    assert result["charged"] == 1
    assert sidecar.ledger(CONTRACT_A).remaining_quota == 9


def test_confirmation_points_survive_sidecar_restart(tmp_path, collection):
    store_path = str(tmp_path / "confirmations.json")

    sidecar = MeteringSidecar(ConfirmationStore(store_path))
    sidecar.register_contract(CONTRACT_A, quota=10)
    sidecar.collect_object(CONTRACT_A, collection, OBJECT_ID, purpose=PURPOSE_FORMAL)

    with open(store_path) as f:
        persisted = json.load(f)
    assert persisted == [{
        "contract_id": CONTRACT_A,
        "object_id": OBJECT_ID,
        "version": VERSION,
    }]

    # A restarted sidecar reloads persisted confirmation points, so the
    # same formal receipt is a retry and is not charged twice.
    restarted = MeteringSidecar(ConfirmationStore(store_path))
    restarted.register_contract(CONTRACT_A, quota=10)
    receipts = restarted.collect_object(CONTRACT_A, collection, OBJECT_ID, purpose=PURPOSE_FORMAL)
    assert [r.kind for r in receipts] == [RECEIPT_RETRY]
    assert restarted.settle(CONTRACT_A)["charged"] == 1


def test_batch_collection_meters_each_version(sidecar, collection):
    sidecar.register_contract(CONTRACT_A, quota=10)

    collection._conn.envelope = {
        "objects": [stix_object(), stix_object(OTHER_OBJECT_ID)],
    }
    receipts = sidecar.collect_batch(CONTRACT_A, collection, purpose=PURPOSE_FORMAL)
    assert [r.kind for r in receipts] == [RECEIPT_FORMAL, RECEIPT_FORMAL]
    assert sidecar.settle(CONTRACT_A)["charged"] == 2

    # Re-fetching the same batch yields retries only.
    receipts = sidecar.collect_batch(CONTRACT_A, collection, purpose=PURPOSE_FORMAL)
    assert [r.kind for r in receipts] == [RECEIPT_RETRY, RECEIPT_RETRY]
    assert sidecar.settle(CONTRACT_A)["charged"] == 2


def test_quota_is_not_consumed_by_previews_or_retries(sidecar, collection):
    sidecar.register_contract(CONTRACT_A, quota=1)

    sidecar.collect_object(CONTRACT_A, collection, OBJECT_ID, purpose=PURPOSE_PREVIEW)
    sidecar.collect_object(CONTRACT_A, collection, OBJECT_ID, purpose=PURPOSE_FORMAL)
    sidecar.collect_object(CONTRACT_A, collection, OBJECT_ID, purpose=PURPOSE_FORMAL)
    assert sidecar.ledger(CONTRACT_A).remaining_quota == 0

    # A genuinely new version exceeds the quota instead of borrowing from
    # anywhere else.
    collection._conn.envelope = {"objects": [stix_object(OTHER_OBJECT_ID)]}
    with pytest.raises(QuotaExceededError):
        sidecar.collect_object(CONTRACT_A, collection, OTHER_OBJECT_ID, purpose=PURPOSE_FORMAL)
    assert sidecar.settle(CONTRACT_A)["charged"] == 1


def test_object_without_identifiable_version_is_unattributable(sidecar, collection):
    sidecar.register_contract(CONTRACT_A, quota=10)

    collection._conn.envelope = {"objects": [{"type": "indicator", "id": OBJECT_ID}]}
    with pytest.raises(UnattributableReceiptError):
        sidecar.collect_object(CONTRACT_A, collection, OBJECT_ID, purpose=PURPOSE_FORMAL)
    assert sidecar.settle(CONTRACT_A)["charged"] == 0
