"""Transactional confirmation semantics for Cuckoo capacity edges.

The Cuckoo filter remains the compact candidate membership structure.  The
exact ConfirmationLedger is the authoritative set of acknowledged members.
A key is committed to the ledger only after the candidate backend accepts it;
a later rejection, failed expansion, or mode switch never removes an already
confirmed key.
"""

from __future__ import annotations

import hashlib
import sys
from dataclasses import dataclass
from enum import Enum
from typing import Any

from probables.cuckoo.cuckoo import CuckooFilter
from probables.exceptions import CuckooFilterFullError, ProbablesBaseException
from probables.hashes import KeyT

AUTO_EXPAND = "auto_expand"
FIXED_REJECT = "fixed_reject"
VALID_CAPACITY_MODES = (AUTO_EXPAND, FIXED_REJECT)

CONFIRMED = "confirmed"
DUPLICATE = "duplicate"
REJECTED = "rejected"
DEFERRED = "deferred"
FAILED = "failed"
ACCEPTED_STATUSES = frozenset({CONFIRMED, DUPLICATE})


class CapacityCommitError(ProbablesBaseException):
    """Raised when an explicit capacity transition cannot be committed."""


class InvalidCapacityModeError(CapacityCommitError):
    """Raised when an unknown capacity mode is requested."""


class CapacityMode(str, Enum):
    """Supported capacity policies for a confirmation registry."""

    AUTO_EXPAND = AUTO_EXPAND
    FIXED_REJECT = FIXED_REJECT


@dataclass(frozen=True, slots=True)
class RegistrationReceipt:
    """Result of one registration attempt."""

    sequence: int
    key: KeyT
    status: str
    mode: str
    capacity_before: int
    capacity_after: int
    confirmed_before: int
    confirmed_after: int
    deferred_id: str | None = None
    error_type: str | None = None
    error_message: str | None = None

    @property
    def accepted(self) -> bool:
        """Whether the key is part of the confirmed set after the call."""
        return self.status in ACCEPTED_STATUSES


@dataclass(frozen=True, slots=True)
class CapacityControlEvent:
    """A capacity mode or migration event that can affect the candidate."""

    sequence: int
    kind: str
    mode_before: str | None
    mode_after: str | None
    capacity_before: int
    capacity_after: int
    confirmed_count: int
    error_type: str | None = None
    error_message: str | None = None


@dataclass(frozen=True, slots=True)
class ReconciliationReport:
    """Comparison between the exact ledger, an oracle, and candidate recall."""

    confirmed_count: int
    oracle_count: int | None
    ledger_matches_oracle: bool
    missing_candidate: tuple[KeyT, ...]
    missing_from_registry: tuple[KeyT, ...]
    extra_in_registry: tuple[KeyT, ...]
    digest: str

    @property
    def ok(self) -> bool:
        """True when every confirmed member is retained and matches the oracle."""
        return (
            self.ledger_matches_oracle
            and not self.missing_candidate
            and not self.missing_from_registry
            and not self.extra_in_registry
        )


@dataclass(frozen=True, slots=True)
class DeferredRegistration:
    """A normal registration waiting for a capacity transition to finish."""

    request_id: str
    key: KeyT
    sequence: int


def normalize_capacity_mode(mode: CapacityMode | str) -> str:
    """Return the stable string value for a supported capacity mode."""
    if isinstance(mode, CapacityMode):
        return mode.value
    if mode in VALID_CAPACITY_MODES:
        return mode
    msg = f"Unknown capacity mode: {mode!r}; expected one of {VALID_CAPACITY_MODES}"
    raise InvalidCapacityModeError(msg)


def _sort_key(key: KeyT) -> tuple[str, str]:
    return type(key).__name__, repr(key)


def approximate_bytes(obj: Any, seen: set[int] | None = None) -> int:
    """Estimate the retained Python object graph size without external packages."""
    if seen is None:
        seen = set()
    object_id = id(obj)
    if object_id in seen:
        return 0
    seen.add(object_id)

    total = sys.getsizeof(obj)
    if isinstance(obj, dict):
        for key, value in obj.items():
            total += approximate_bytes(key, seen)
            total += approximate_bytes(value, seen)
    elif isinstance(obj, (list, tuple, set, frozenset)):
        for item in obj:
            total += approximate_bytes(item, seen)
    if hasattr(obj, "__dict__"):
        for value in vars(obj).values():
            total += approximate_bytes(value, seen)
    for klass in type(obj).__mro__:
        slots = getattr(klass, "__slots__", ())
        if isinstance(slots, str):
            slots = (slots,)
        for slot_name in slots:
            if isinstance(slot_name, str) and hasattr(obj, slot_name):
                total += approximate_bytes(getattr(obj, slot_name), seen)
    return total


def estimate_cuckoo_bytes(filter_obj: CuckooFilter) -> int:
    """Estimate the main Cuckoo bucket and fingerprint object footprint."""
    return approximate_bytes(filter_obj)


class ConfirmationLedger:
    """Exact, append-committed registry of confirmed member keys."""

    __slots__ = ("_commit_sequences", "_next_sequence")

    def __init__(self) -> None:
        self._commit_sequences: dict[KeyT, int] = {}
        self._next_sequence = 0

    def commit(self, key: KeyT) -> tuple[int, bool]:
        """Commit a newly accepted key; duplicate keys keep their sequence."""
        existing = self._commit_sequences.get(key)
        if existing is not None:
            return existing, False
        self._next_sequence += 1
        sequence = self._next_sequence
        self._commit_sequences[key] = sequence
        return sequence, True

    def __contains__(self, key: KeyT) -> bool:
        return key in self._commit_sequences

    def __len__(self) -> int:
        return len(self._commit_sequences)

    def sequence(self, key: KeyT) -> int:
        """Return the original commit sequence for a confirmed key."""
        return self._commit_sequences[key]

    def keys(self) -> frozenset[KeyT]:
        """Return an immutable snapshot of all confirmed keys."""
        return frozenset(self._commit_sequences.keys())

    def digest(self) -> str:
        """Return a deterministic digest of the exact confirmed set."""
        digest = hashlib.sha256()
        newline = bytes((10,))
        for key in sorted(self._commit_sequences, key=_sort_key):
            digest.update(repr(key).encode("utf-8"))
            digest.update(newline)
        return digest.hexdigest()

    def estimated_bytes(self) -> int:
        """Estimate the ledger dictionary, key, and sequence footprint."""
        return approximate_bytes(self._commit_sequences)


class CapacityCommitRegistry:
    """Coordinate a Cuckoo candidate filter with an exact confirmation ledger.

    Args:
        capacity: Initial number of Cuckoo bins when creating a filter.
        bucket_size: Number of fingerprint slots in each bin.
        max_swaps: Maximum Cuckoo relocations before a placement fails.
        expansion_rate: Multiplier used by Cuckoo expansion.
        mode: auto_expand or fixed_reject.
        finger_size: Fingerprint byte size for a newly created Cuckoo filter.
        hash_function: Optional deterministic hash function for the filter.
        cuckoo_filter: Existing filter or test double to wrap.
        ledger: Existing exact ledger to use as the confirmation source.
    """

    __slots__ = (
        "_filter",
        "_ledger",
        "_mode",
        "_deferred",
        "_events",
        "_receipt_sequence",
        "_control_sequence",
        "_deferred_sequence",
        "_registration_requests",
        "_new_commitments",
        "_duplicates",
        "_rejections",
        "_failures",
        "_deferred_total",
        "_last_receipt",
    )

    def __init__(
        self,
        capacity: int = 64,
        bucket_size: int = 2,
        max_swaps: int = 64,
        expansion_rate: int = 2,
        mode: CapacityMode | str = AUTO_EXPAND,
        finger_size: int = 4,
        hash_function: Any | None = None,
        cuckoo_filter: CuckooFilter | None = None,
        ledger: ConfirmationLedger | None = None,
    ) -> None:
        if cuckoo_filter is None:
            cuckoo_filter = CuckooFilter(
                capacity=capacity,
                bucket_size=bucket_size,
                max_swaps=max_swaps,
                expansion_rate=expansion_rate,
                auto_expand=mode in (AUTO_EXPAND, CapacityMode.AUTO_EXPAND),
                finger_size=finger_size,
                hash_function=hash_function,
            )
        self._filter = cuckoo_filter
        self._ledger = ledger if ledger is not None else ConfirmationLedger()
        self._mode = normalize_capacity_mode(mode)
        self._filter.auto_expand = self._mode == AUTO_EXPAND

        self._deferred: dict[KeyT, DeferredRegistration] = {}
        self._events: list[CapacityControlEvent] = []
        self._receipt_sequence = 0
        self._control_sequence = 0
        self._deferred_sequence = 0
        self._registration_requests = 0
        self._new_commitments = 0
        self._duplicates = 0
        self._rejections = 0
        self._failures = 0
        self._deferred_total = 0
        self._last_receipt: RegistrationReceipt | None = None

    @property
    def cuckoo_filter(self) -> CuckooFilter:
        """The compact candidate membership structure."""
        return self._filter

    @property
    def ledger(self) -> ConfirmationLedger:
        """The exact confirmed-membership ledger."""
        return self._ledger

    @property
    def mode(self) -> str:
        """Current capacity policy."""
        return self._mode

    @property
    def capacity(self) -> int:
        """Current number of Cuckoo bins."""
        return self._filter.capacity

    @property
    def bucket_size(self) -> int:
        """Number of slots per Cuckoo bin."""
        return self._filter.bucket_size

    @property
    def confirmed_count(self) -> int:
        """Number of distinct confirmed members."""
        return len(self._ledger)

    @property
    def deferred_count(self) -> int:
        """Number of registrations waiting in the FIFO deferral queue."""
        return len(self._deferred)

    @property
    def events(self) -> tuple[CapacityControlEvent, ...]:
        """Immutable snapshot of capacity control and failure events."""
        return tuple(self._events)

    @property
    def last_receipt(self) -> RegistrationReceipt | None:
        """The most recent registration receipt."""
        return self._last_receipt

    def _next_receipt_sequence(self) -> int:
        self._receipt_sequence += 1
        return self._receipt_sequence

    def _record_event(
        self,
        kind: str,
        *,
        mode_before: str | None = None,
        mode_after: str | None = None,
        capacity_before: int | None = None,
        capacity_after: int | None = None,
        error: BaseException | None = None,
    ) -> CapacityControlEvent:
        self._control_sequence += 1
        event = CapacityControlEvent(
            sequence=self._control_sequence,
            kind=kind,
            mode_before=self._mode if mode_before is None else mode_before,
            mode_after=self._mode if mode_after is None else mode_after,
            capacity_before=self._filter.capacity if capacity_before is None else capacity_before,
            capacity_after=self._filter.capacity if capacity_after is None else capacity_after,
            confirmed_count=len(self._ledger),
            error_type=None if error is None else type(error).__name__,
            error_message=None if error is None else str(error),
        )
        self._events.append(event)
        return event

    def set_mode(self, mode: CapacityMode | str) -> CapacityControlEvent | None:
        """Switch between automatic expansion and fixed-capacity rejection."""
        new_mode = normalize_capacity_mode(mode)
        old_mode = self._mode
        if old_mode == new_mode:
            return None
        capacity_before = self._filter.capacity
        self._mode = new_mode
        self._filter.auto_expand = new_mode == AUTO_EXPAND
        return self._record_event(
            "mode_changed",
            mode_before=old_mode,
            mode_after=new_mode,
            capacity_before=capacity_before,
            capacity_after=capacity_before,
        )

    def is_at_edge(self, load_factor_threshold: float = 0.90) -> bool:
        """Whether the candidate load factor has reached the edge threshold."""
        return self._filter.load_factor() >= load_factor_threshold

    def defer(self, key: KeyT, request_id: str | None = None) -> RegistrationReceipt:
        """Queue a normal registration until a capacity transition is flushed."""
        sequence = self._next_receipt_sequence()
        capacity = self.capacity
        confirmed_count = self.confirmed_count

        if key in self._ledger:
            self._duplicates += 1
            receipt = RegistrationReceipt(
                sequence=sequence,
                key=key,
                status=DUPLICATE,
                mode=self._mode,
                capacity_before=capacity,
                capacity_after=capacity,
                confirmed_before=confirmed_count,
                confirmed_after=confirmed_count,
            )
            self._last_receipt = receipt
            return receipt

        if key in self._deferred:
            request = self._deferred[key]
            receipt = RegistrationReceipt(
                sequence=sequence,
                key=key,
                status=DEFERRED,
                mode=self._mode,
                capacity_before=capacity,
                capacity_after=capacity,
                confirmed_before=confirmed_count,
                confirmed_after=confirmed_count,
                deferred_id=request.request_id,
            )
            self._last_receipt = receipt
            return receipt

        self._deferred_sequence += 1
        deferred_id = request_id or f"deferred-{self._deferred_sequence}"
        request = DeferredRegistration(request_id=deferred_id, key=key, sequence=sequence)
        self._deferred[key] = request
        self._deferred_total += 1
        receipt = RegistrationReceipt(
            sequence=sequence,
            key=key,
            status=DEFERRED,
            mode=self._mode,
            capacity_before=capacity,
            capacity_after=capacity,
            confirmed_before=confirmed_count,
            confirmed_after=confirmed_count,
            deferred_id=deferred_id,
        )
        self._last_receipt = receipt
        return receipt

    def register(
        self,
        key: KeyT,
        *,
        defer_at_edge: bool = False,
        edge_load_factor: float = 0.90,
    ) -> RegistrationReceipt:
        """Register one key and return an explicit status receipt.

        Failed and rejected calls return a receipt instead of raising so that
        adjacent legal requests can continue.  Explicit expansion failures are
        also recorded as control events.
        """
        if defer_at_edge and self.is_at_edge(edge_load_factor):
            return self.defer(key)

        sequence = self._next_receipt_sequence()
        capacity_before = self.capacity
        confirmed_before = self.confirmed_count
        self._registration_requests += 1

        if key in self._ledger:
            self._duplicates += 1
            receipt = RegistrationReceipt(
                sequence=sequence,
                key=key,
                status=DUPLICATE,
                mode=self._mode,
                capacity_before=capacity_before,
                capacity_after=capacity_before,
                confirmed_before=confirmed_before,
                confirmed_after=confirmed_before,
            )
            self._last_receipt = receipt
            return receipt

        try:
            self._filter.add(key)
        except CuckooFilterFullError as exc:
            if self._mode == FIXED_REJECT:
                status = REJECTED
                self._rejections += 1
            else:
                status = FAILED
                self._failures += 1
                self._record_event(
                    "capacity_action_failed",
                    capacity_before=capacity_before,
                    capacity_after=self.capacity,
                    error=exc,
                )
            receipt = RegistrationReceipt(
                sequence=sequence,
                key=key,
                status=status,
                mode=self._mode,
                capacity_before=capacity_before,
                capacity_after=self.capacity,
                confirmed_before=confirmed_before,
                confirmed_after=confirmed_before,
                error_type=type(exc).__name__,
                error_message=str(exc),
            )
            self._last_receipt = receipt
            return receipt
        except Exception as exc:  # noqa: BLE001 - service boundary reports action state
            self._failures += 1
            self._record_event(
                "capacity_action_failed",
                capacity_before=capacity_before,
                capacity_after=self.capacity,
                error=exc,
            )
            receipt = RegistrationReceipt(
                sequence=sequence,
                key=key,
                status=FAILED,
                mode=self._mode,
                capacity_before=capacity_before,
                capacity_after=self.capacity,
                confirmed_before=confirmed_before,
                confirmed_after=confirmed_before,
                error_type=type(exc).__name__,
                error_message=str(exc),
            )
            self._last_receipt = receipt
            return receipt

        self._ledger.commit(key)
        confirmed_after = self.confirmed_count
        capacity_after = self.capacity
        if capacity_after != capacity_before:
            self._record_event(
                "expanded",
                capacity_before=capacity_before,
                capacity_after=capacity_after,
            )
        self._new_commitments += 1
        receipt = RegistrationReceipt(
            sequence=sequence,
            key=key,
            status=CONFIRMED,
            mode=self._mode,
            capacity_before=capacity_before,
            capacity_after=capacity_after,
            confirmed_before=confirmed_before,
            confirmed_after=confirmed_after,
        )
        self._last_receipt = receipt
        return receipt

    def flush_deferred(self, limit: int | None = None) -> list[RegistrationReceipt]:
        """Process FIFO deferred registrations after a capacity transition."""
        receipts: list[RegistrationReceipt] = []
        while self._deferred and (limit is None or len(receipts) < limit):
            key = next(iter(self._deferred))
            self._deferred.pop(key)
            receipts.append(self.register(key))
        return receipts

    def expand(self) -> CapacityControlEvent:
        """Expand the candidate Cuckoo structure with rollback protection."""
        capacity_before = self.capacity
        try:
            self._filter.expand()
        except Exception as exc:
            self._failures += 1
            self._record_event(
                "expansion_failed",
                capacity_before=capacity_before,
                capacity_after=self.capacity,
                error=exc,
            )
            raise CapacityCommitError("Cuckoo capacity expansion failed; the confirmed ledger was retained") from exc
        return self._record_event(
            "expanded",
            capacity_before=capacity_before,
            capacity_after=self.capacity,
        )

    def is_confirmed(self, key: KeyT) -> bool:
        """Return the authoritative exact-ledger confirmation state."""
        return key in self._ledger

    def check_candidate(self, key: KeyT) -> bool:
        """Query the compact probabilistic candidate structure."""
        return self._filter.check(key)

    def confirmed_keys(self) -> frozenset[KeyT]:
        """Return the exact confirmed set."""
        return self._ledger.keys()

    def reconcile(self, expected: Any | None = None) -> ReconciliationReport:
        """Compare the ledger with an offline oracle and candidate recall."""
        ledger_keys = self._ledger.keys()
        expected_keys = frozenset(ledger_keys if expected is None else expected)
        ledger_set = set(ledger_keys)

        missing_from_registry = tuple(sorted(expected_keys - ledger_set, key=_sort_key))
        extra_in_registry = tuple(sorted(ledger_set - expected_keys, key=_sort_key))
        missing_candidate = tuple(sorted((key for key in ledger_keys if not self._filter.check(key)), key=_sort_key))

        return ReconciliationReport(
            confirmed_count=len(ledger_keys),
            oracle_count=None if expected is None else len(expected_keys),
            ledger_matches_oracle=ledger_keys == expected_keys,
            missing_candidate=missing_candidate,
            missing_from_registry=missing_from_registry,
            extra_in_registry=extra_in_registry,
            digest=self._ledger.digest(),
        )

    def estimated_state_bytes(self) -> int:
        """Estimate the retained confirmation, queue, and event state size."""
        return self._ledger.estimated_bytes() + approximate_bytes(self._deferred) + approximate_bytes(self._events)

    def stats(self) -> dict[str, Any]:
        """Return a serializable snapshot of capacity and commitment counters."""
        return {
            "mode": self._mode,
            "capacity": self.capacity,
            "bucket_size": self.bucket_size,
            "structure_slots": self.capacity * self.bucket_size,
            "structure_stored": self._filter.elements_added,
            "load_factor": self._filter.load_factor(),
            "confirmed_count": self.confirmed_count,
            "deferred_count": self.deferred_count,
            "event_count": len(self._events),
            "registration_requests": self._registration_requests,
            "new_commitments": self._new_commitments,
            "duplicates": self._duplicates,
            "rejections": self._rejections,
            "failures": self._failures,
            "expansions": sum(event.kind == "expanded" for event in self._events),
            "ledger_bytes": self._ledger.estimated_bytes(),
            "added_state_bytes": self.estimated_state_bytes(),
            "structure_bytes": estimate_cuckoo_bytes(self._filter),
        }
