"""Metering sidecar for subscription-contract batch collection.

A subscription contract is metered by the intelligence versions actually
received against it.  Service trial reads, expert previews, and formal
receipts may all go through the very same object download interface
(Collection.get_object / Collection.get_objects), so this module provides
an independent sidecar which sits next to the client and decides, for
every download, whether it was a preview, a formal receipt, or a retry of
an already-received version.

Charging happens at persisted confirmation points only: a formal receipt
is charged to its contract when (and only when) its confirmation point
has been persisted by the confirmation store.  A receipt whose
attribution cannot be verified (e.g. an unknown contract, or an object
without an identifiable version) is rejected and is never allowed to
consume another contract's quota.
"""

import json
import logging
import os

# Module-level logger
log = logging.getLogger(__name__)

# Request purposes: why the caller is downloading.
PURPOSE_PREVIEW = "preview"
PURPOSE_FORMAL = "formal"
PURPOSES = (PURPOSE_PREVIEW, PURPOSE_FORMAL)

# Receipt kinds: how the sidecar classified a download.
RECEIPT_PREVIEW = "preview"
RECEIPT_FORMAL = "formal"
RECEIPT_RETRY = "retry"


class MeteringError(Exception):
    """Base class for metering sidecar errors."""


class UnattributableReceiptError(MeteringError):
    """A receipt's attribution could not be verified.

    Such receipts are rejected outright; they must never be charged to
    another contract's quota.
    """


class QuotaExceededError(MeteringError):
    """A formal receipt would exceed its contract's quota."""


class Receipt(object):
    """The sidecar's classification of one downloaded object version."""

    def __init__(self, contract_id, object_id, version, kind, confirmation=None):
        self.contract_id = contract_id
        self.object_id = object_id
        self.version = version
        self.kind = kind
        self.confirmation = confirmation

    @property
    def chargeable(self):
        """Whether this receipt consumed contract quota."""
        return self.kind == RECEIPT_FORMAL

    def __repr__(self):
        return "Receipt(contract_id={!r}, object_id={!r}, version={!r}, kind={!r})".format(
            self.contract_id, self.object_id, self.version, self.kind
        )


class ConfirmationStore(object):
    """Persists confirmation points, optionally to a JSON file.

    Each confirmation point records that one object version was formally
    received under one contract.  When a path is given, confirmations are
    flushed to disk on every append and reloaded on construction, so a
    restarted sidecar still recognizes previously received versions and
    treats their re-download as a retry rather than a new charge.
    """

    def __init__(self, path=None):
        self.path = path
        self.confirmations = []
        if path and os.path.exists(path):
            with open(path) as f:
                self.confirmations = json.load(f)

    def append(self, confirmation):
        """Persist a confirmation point and return it."""
        self.confirmations.append(confirmation)
        if self.path:
            with open(self.path, "w") as f:
                json.dump(self.confirmations, f, indent=2, sort_keys=True)
        return confirmation


class ContractLedger(object):
    """Per-contract metering state.

    Attributes:
        contract_id (str): The subscription contract this ledger belongs to.
        quota (int): Maximum number of chargeable (formal, first-time)
            receipts, or None for unmetered.
        received_versions (set): (object_id, version) pairs with a
            persisted confirmation point under this contract.
        authorizations (list): Authorization records, one per charge.
    """

    def __init__(self, contract_id, quota=None):
        self.contract_id = contract_id
        self.quota = quota
        self.received_versions = set()
        self.authorizations = []

    @property
    def charged_count(self):
        return len(self.authorizations)

    @property
    def remaining_quota(self):
        if self.quota is None:
            return None
        return self.quota - self.charged_count


class MeteringSidecar(object):
    """Independent metering sidecar for client batch collection.

    The sidecar wraps a collection's normal download interface and
    classifies every received object version based on the versions
    already known (persisted) for the contract and the purpose of the
    request:

    - PURPOSE_PREVIEW: service trial reads and expert previews.  Never
      chargeable and never persisted.
    - PURPOSE_FORMAL: formal receipt.  Chargeable at a persisted
      confirmation point the first time a version is received; a repeat
      of an already-confirmed version is a retry and is not charged
      again.
    """

    def __init__(self, store=None):
        self.store = store or ConfirmationStore()
        self._ledgers = {}
        # Replay persisted confirmation points so restarts don't double
        # charge previously received versions.
        for confirmation in self.store.confirmations:
            ledger = self._ledgers.setdefault(
                confirmation["contract_id"],
                ContractLedger(confirmation["contract_id"]),
            )
            self._record_charge(ledger, confirmation)

    def register_contract(self, contract_id, quota=None):
        """Register a subscription contract and return its ledger."""
        ledger = self._ledgers.get(contract_id)
        if ledger is None:
            ledger = self._ledgers[contract_id] = ContractLedger(contract_id, quota)
        elif quota is not None:
            ledger.quota = quota
        return ledger

    def ledger(self, contract_id):
        """Return the ledger for a registered contract."""
        return self._require_ledger(contract_id)

    def collect_object(self, contract_id, collection, obj_id,
                       purpose=PURPOSE_FORMAL, version=None, **filter_kwargs):
        """Download one object via the collection and meter the receipt.

        Returns a list of Receipts, one per object version in the
        envelope.
        """
        ledger = self._require_ledger(contract_id)
        envelope = collection.get_object(obj_id, **filter_kwargs)
        return [
            self._meter(ledger, obj, purpose, explicit_version=version)
            for obj in envelope.get("objects", [])
        ]

    def collect_batch(self, contract_id, collection, purpose=PURPOSE_FORMAL,
                      **filter_kwargs):
        """Download a batch of objects and meter each received version.

        Returns a list of Receipts, one per object in the envelope.
        """
        ledger = self._require_ledger(contract_id)
        envelope = collection.get_objects(**filter_kwargs)
        return [
            self._meter(ledger, obj, purpose)
            for obj in envelope.get("objects", [])
        ]

    def settle(self, contract_id):
        """Produce the approval/settlement result for a contract.

        The result reflects persisted confirmation points only: previews
        and retries never appear as charges.
        """
        ledger = self._require_ledger(contract_id)
        return {
            "contract_id": ledger.contract_id,
            "charged": ledger.charged_count,
            "versions": sorted(ledger.received_versions),
            "authorizations": list(ledger.authorizations),
        }

    def _require_ledger(self, contract_id):
        ledger = self._ledgers.get(contract_id)
        if ledger is None:
            raise UnattributableReceiptError(
                "Receipt cannot be attributed: unknown contract {!r}".format(contract_id)
            )
        return ledger

    def _meter(self, ledger, obj, purpose, explicit_version=None):
        if purpose not in PURPOSES:
            raise MeteringError("Unknown request purpose: {!r}".format(purpose))

        object_id = obj.get("id")
        version = explicit_version or obj.get("modified")
        if not object_id or not version:
            raise UnattributableReceiptError(
                "Receipt cannot be attributed: object lacks an id or version"
            )

        if purpose == PURPOSE_PREVIEW:
            return Receipt(ledger.contract_id, object_id, version, RECEIPT_PREVIEW)

        key = (object_id, version)
        if key in ledger.received_versions:
            return Receipt(ledger.contract_id, object_id, version, RECEIPT_RETRY)

        if ledger.remaining_quota is not None and ledger.remaining_quota <= 0:
            raise QuotaExceededError(
                "Contract {!r} has no remaining quota for {!r}".format(
                    ledger.contract_id, object_id
                )
            )

        # Charge at the persisted confirmation point.
        confirmation = self.store.append({
            "contract_id": ledger.contract_id,
            "object_id": object_id,
            "version": version,
        })
        self._record_charge(ledger, confirmation)
        return Receipt(
            ledger.contract_id, object_id, version, RECEIPT_FORMAL,
            confirmation=confirmation,
        )

    @staticmethod
    def _record_charge(ledger, confirmation):
        ledger.received_versions.add(
            (confirmation["object_id"], confirmation["version"])
        )
        ledger.authorizations.append({
            "contract_id": confirmation["contract_id"],
            "object_id": confirmation["object_id"],
            "version": confirmation["version"],
            "sequence": len(ledger.authorizations) + 1,
        })
