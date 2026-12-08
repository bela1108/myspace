"""Exact receipt ledger with a compact, safely removable approximate index.

The ledger is the authoritative source for receipt eligibility.  The counting
quotient filter is only an advisory compact index; revocations for unknown
identifiers and repeated deliveries never touch it.
"""

from __future__ import annotations

import contextlib
import json
import math
import os
import sys
import tempfile
import threading
from base64 import b64decode, b64encode
from collections.abc import Iterable
from pathlib import Path
from typing import IO, Any

from probables.exceptions import ProbablesBaseException
from probables.quotientfilter import CountingQuotientFilter

_FORMAT = "pyprobables.receipt-registry"
_VERSION = 1
_ACTIVE = 1
_REVOKED = 2


class ReceiptRegistryError(ProbablesBaseException):
    """Raised when receipt registry arguments or persisted data are invalid."""


class ReceiptState:
    """Lifecycle states stored in the exact receipt ledger."""

    ACTIVE = _ACTIVE
    REVOKED = _REVOKED


class ReceiptRegistry:
    """Register receipts and process idempotent revocation deliveries.

    Args:
        capacity: Expected number of registered receipts.  It is used to choose
            a compact quotient-filter size when an explicit quotient is absent.
        quotient: Fixed quotient-filter quotient.  When omitted, the index starts
            small and expands as needed; compaction may shrink it after churn.
        window_size: Optional current batch/window size retained for reporting.
        hash_function: Hash function accepted by :class:`CountingQuotientFilter`.

    The public validity methods always consult the exact ledger.  The approximate
    index is therefore allowed to have hash collisions without causing a valid
    receipt to become invisible.
    """

    __slots__ = (
        "_lock",
        "_ledger",
        "_index",
        "_expected_receipts",
        "_requested_quotient",
        "_window_size",
        "_window",
        "_active_count",
        "_unknown_revocations",
        "_duplicate_revocations",
        "_compactions",
        "_hash_function",
    )

    def __init__(
        self,
        capacity: int | None = None,
        *,
        expected_receipts: int | None = None,
        expected_elements: int | None = None,
        est_elements: int | None = None,
        max_receipts: int | None = None,
        initial_capacity: int | None = None,
        quotient: int | None = None,
        window_size: int | None = None,
        hash_function=None,
        **_options: Any,
    ) -> None:
        candidates = (
            capacity,
            expected_receipts,
            expected_elements,
            est_elements,
            max_receipts,
            initial_capacity,
        )
        resolved_capacity = next((value for value in candidates if value is not None), 100_000)
        if isinstance(resolved_capacity, bool) or not isinstance(resolved_capacity, int):
            raise ReceiptRegistryError("capacity must be a positive integer")
        if resolved_capacity <= 0:
            raise ReceiptRegistryError("capacity must be a positive integer")
        if window_size is not None and (
            isinstance(window_size, bool) or not isinstance(window_size, int) or window_size <= 0
        ):
            raise ReceiptRegistryError("window_size must be a positive integer")

        self._expected_receipts = resolved_capacity
        self._requested_quotient = quotient
        self._window_size = window_size
        self._hash_function = hash_function
        self._lock = threading.RLock()
        self._ledger: dict[Any, int] = {}
        self._window = 0
        self._active_count = 0
        self._unknown_revocations = 0
        self._duplicate_revocations = 0
        self._compactions = 0
        self._index = self._new_index(None)

    @property
    def active_count(self) -> int:
        """Number of receipts currently admissible."""
        return self._active_count

    @property
    def registered_count(self) -> int:
        """Number of distinct receipt identifiers ever registered."""
        return len(self._ledger)

    @property
    def revoked_count(self) -> int:
        """Number of registered receipts with a durable revocation."""
        return len(self._ledger) - self._active_count

    @property
    def unknown_revocation_count(self) -> int:
        """Number of revocation deliveries for identifiers absent from the ledger."""
        return self._unknown_revocations

    @property
    def duplicate_revocation_count(self) -> int:
        """Number of repeated deliveries for an already revoked receipt."""
        return self._duplicate_revocations

    @property
    def window(self) -> int:
        """Current monotonically advancing batch/window generation."""
        return self._window

    @property
    def index(self) -> CountingQuotientFilter:
        """The compact approximate index used as an advisory structure."""
        return self._index

    def __len__(self) -> int:
        return self._active_count

    def __contains__(self, receipt_id: Any) -> bool:
        return self.is_valid(receipt_id)

    def register(self, receipt_id: Any) -> bool:
        """Register a receipt application.

        Returns ``True`` for a newly active receipt and ``False`` for a duplicate
        active registration or a replay of an identifier already revoked.
        Replaying a registration never clears a durable revocation.
        """
        with self._lock:
            state = self._ledger.get(receipt_id)
            if state == _ACTIVE:
                return False
            if state == _REVOKED:
                return False

            self._ledger[receipt_id] = _ACTIVE
            self._active_count += 1
            self._index.add(self._index_key(receipt_id))
            return True

    add = register
    enroll = register
    issue = register
    record = register

    def revoke(self, receipt_id: Any) -> bool:
        """Process one revocation delivery.

        Returns ``True`` only when an active registered receipt transitions to
        revoked.  Unknown identifiers and duplicate deliveries return ``False``
        and do not modify the index or any other receipt.
        """
        with self._lock:
            state = self._ledger.get(receipt_id)
            if state is None:
                self._unknown_revocations += 1
                return False
            if state == _REVOKED:
                self._duplicate_revocations += 1
                return False

            self._ledger[receipt_id] = _REVOKED
            self._active_count -= 1
            self._index.remove(self._index_key(receipt_id))
            self._maybe_compact_locked()
            return True

    revoke_receipt = revoke
    cancel = revoke
    delete = revoke
    remove = revoke

    def revoke_delivery(self, receipt_id: Any) -> str:
        """Return the idempotent delivery outcome: ``revoked``, ``already_revoked``,
        or ``unknown``.
        """
        applied = self.revoke(receipt_id)
        if applied:
            return "revoked"
        if self.is_revoked(receipt_id):
            return "already_revoked"
        return "unknown"

    def is_valid(self, receipt_id: Any) -> bool:
        """Return whether the exact ledger currently accepts the receipt."""
        with self._lock:
            return self._ledger.get(receipt_id) == _ACTIVE

    def is_active(self, receipt_id: Any) -> bool:
        """Alias for :meth:`is_valid`."""
        return self.is_valid(receipt_id)

    valid = is_valid
    check = is_valid
    seen = is_valid

    def is_registered(self, receipt_id: Any) -> bool:
        """Return whether the identifier has ever been entered in the ledger."""
        with self._lock:
            return receipt_id in self._ledger

    def is_revoked(self, receipt_id: Any) -> bool:
        """Return whether the exact ledger records a revocation for the identifier."""
        with self._lock:
            return self._ledger.get(receipt_id) == _REVOKED

    def state(self, receipt_id: Any) -> int | None:
        """Return :data:`ReceiptState.ACTIVE`, :data:`ReceiptState.REVOKED`, or ``None``."""
        with self._lock:
            return self._ledger.get(receipt_id)

    def active_ids(self) -> list[Any]:
        """Return a snapshot of all currently admissible receipt identifiers."""
        with self._lock:
            return [key for key, state in self._ledger.items() if state == _ACTIVE]

    def seen_ids(self) -> set[Any]:
        """Return the set of currently admissible receipt identifiers."""
        return set(self.active_ids())

    def revoked_ids(self) -> list[Any]:
        """Return a snapshot of all revoked receipt identifiers."""
        with self._lock:
            return [key for key, state in self._ledger.items() if state == _REVOKED]

    def replay(self, events: Iterable[tuple[str, Any] | dict[str, Any]]) -> None:
        """Replay ``(operation, receipt_id)`` pairs or event dictionaries."""
        for event in events:
            if isinstance(event, dict):
                operation = event.get("type", event.get("op", event.get("operation")))
                receipt_id = event.get("id", event.get("receipt_id", event.get("key")))
            else:
                try:
                    operation, receipt_id = event
                except (TypeError, ValueError) as exc:
                    raise ReceiptRegistryError("each replay event must be (operation, receipt_id)") from exc

            if operation is None:
                raise ReceiptRegistryError("replay event is missing an operation")
            normalized = str(operation).lower()
            if normalized in {"register", "add", "enroll", "issue", "record", "registration"}:
                self.register(receipt_id)
            elif normalized in {"revoke", "revocation", "revoked", "remove", "cancel", "delete"}:
                self.revoke(receipt_id)
            else:
                raise ReceiptRegistryError(f"unknown receipt operation: {operation!r}")

    def advance_window(self, window_id: int | None = None) -> int:
        """Advance the bounded batch/window generation and return its new value."""
        with self._lock:
            if window_id is None:
                self._window += 1
            else:
                if isinstance(window_id, bool) or not isinstance(window_id, int):
                    raise ReceiptRegistryError("window_id must be an integer")
                self._window = max(self._window, window_id)
            return self._window

    rotate_window = advance_window

    def prune_history(self) -> int:
        """Compact the advisory index; the exact revocation ledger is never pruned."""
        with self._lock:
            self._compact_locked()
            return self._window

    def compact_index(self) -> int:
        """Rebuild the compact index for the current active receipts."""
        with self._lock:
            self._compact_locked()
            return self.index_memory_bytes()

    def index_memory_bytes(self) -> int:
        """Allocated bytes in the quotient filter remainder array and metadata bitsets."""
        index = self._index
        total = sys.getsizeof(index._filter)
        for attribute_name in ("_is_occupied", "_is_continuation", "_is_shifted"):
            metadata = getattr(index, attribute_name)
            total += sys.getsizeof(metadata._bitarray)
        return total

    def auxiliary_memory_bytes(self) -> int:
        """Allocated bytes for small scalar counters and the re-entrant lock."""
        return sys.getsizeof(self._lock) + sum(
            sys.getsizeof(value)
            for value in (
                self._window,
                self._active_count,
                self._unknown_revocations,
                self._duplicate_revocations,
                self._compactions,
            )
        )

    def memory_bytes(self) -> int:
        """Compact index plus auxiliary state accounted for by this registry."""
        return self.index_memory_bytes() + self.auxiliary_memory_bytes()

    def bytes_per_active_receipt(self) -> float | None:
        """Compact memory divided by the current active receipt count."""
        if self._active_count == 0:
            return None
        return self.memory_bytes() / self._active_count

    def stats(self) -> dict[str, Any]:
        """Return a small JSON-safe operational and memory report."""
        memory = self.memory_bytes()
        return {
            "capacity": self._expected_receipts,
            "active": self._active_count,
            "registered": len(self._ledger),
            "revoked": len(self._ledger) - self._active_count,
            "unknown_revocations": self._unknown_revocations,
            "duplicate_revocations": self._duplicate_revocations,
            "window": self._window,
            "index_quotient": self._index.quotient,
            "index_slots": self._index.size,
            "index_bytes": self.index_memory_bytes(),
            "auxiliary_bytes": self.auxiliary_memory_bytes(),
            "memory_bytes": memory,
            "bytes_per_active_receipt": (memory / self._active_count if self._active_count else None),
            "compactions": self._compactions,
        }

    def to_dict(self) -> dict[str, Any]:
        """Serialize the exact ledger and configuration to a JSON-safe dictionary."""
        return {
            "format": _FORMAT,
            "version": _VERSION,
            "config": {
                "capacity": self._expected_receipts,
                "quotient": self._requested_quotient,
                "window_size": self._window_size,
            },
            "window": self._window,
            "counters": {
                "unknown_revocations": self._unknown_revocations,
                "duplicate_revocations": self._duplicate_revocations,
                "compactions": self._compactions,
            },
            "records": [[self._encode_key(key), state] for key, state in self._ledger.items()],
        }

    def to_json(self) -> str:
        """Serialize the registry to compact JSON text."""
        return json.dumps(self.to_dict(), ensure_ascii=False, separators=(",", ":"))

    def save(self, destination: str | Path | IO[str]) -> None:
        """Atomically save the exact ledger to a JSON file or text stream."""
        payload = self.to_json()
        if hasattr(destination, "write"):
            destination.write(payload)
            return

        path = Path(destination)
        path.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary_name, path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(temporary_name)
            raise

    dump = save
    save_to_file = save

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ReceiptRegistry:
        """Restore a registry produced by :meth:`to_dict`."""
        if not isinstance(data, dict) or data.get("format") != _FORMAT:
            raise ReceiptRegistryError("unsupported receipt registry snapshot")
        if data.get("version") != _VERSION:
            raise ReceiptRegistryError("unsupported receipt registry snapshot version")

        config = data.get("config") or {}
        registry = cls(
            capacity=config.get("capacity", 100_000),
            quotient=config.get("quotient"),
            window_size=config.get("window_size"),
        )
        registry._window = int(data.get("window", 0))
        counters = data.get("counters") or {}
        registry._unknown_revocations = int(counters.get("unknown_revocations", 0))
        registry._duplicate_revocations = int(counters.get("duplicate_revocations", 0))
        registry._compactions = int(counters.get("compactions", 0))

        for encoded_key, state in data.get("records", []):
            key = cls._decode_key(encoded_key)
            if state not in (_ACTIVE, _REVOKED):
                raise ReceiptRegistryError("invalid receipt state in snapshot")
            registry._ledger[key] = state
            if state == _ACTIVE:
                registry._active_count += 1

        registry._index = registry._new_index(registry._active_count)
        for key, state in registry._ledger.items():
            if state == _ACTIVE:
                registry._index.add(registry._index_key(key))
        return registry

    @classmethod
    def from_json(cls, text: str | bytes | bytearray) -> ReceiptRegistry:
        """Restore a registry from JSON text produced by :meth:`to_json`."""
        if isinstance(text, (bytes, bytearray)):
            text = bytes(text).decode("utf-8")
        return cls.from_dict(json.loads(text))

    @classmethod
    def load(cls, source: str | Path | bytes | IO[str]) -> ReceiptRegistry:
        """Load a registry from a snapshot path, JSON text, bytes, or text stream."""
        if isinstance(source, (str, os.PathLike)):
            path = Path(source)
            if path.is_file():
                return cls.from_json(path.read_text(encoding="utf-8"))
            return cls.from_json(os.fspath(source))
        if isinstance(source, (bytes, bytearray)):
            return cls.from_json(source)
        if hasattr(source, "read"):
            return cls.from_json(source.read())
        raise ReceiptRegistryError("unsupported receipt registry source")

    from_file = load
    load_from_file = load

    def _new_index(self, active_count: int | None) -> CountingQuotientFilter:
        if self._requested_quotient is not None:
            quotient = self._requested_quotient
        elif active_count is None:
            quotient = self._quotient_for_count(self._expected_receipts)
        else:
            quotient = self._quotient_for_count(active_count)
        return CountingQuotientFilter(
            quotient=quotient,
            auto_expand=True,
            hash_function=self._hash_function,
        )

    @staticmethod
    def _quotient_for_count(active_count: int) -> int:
        if active_count <= 0:
            return 3
        quotient = math.ceil(math.log2(max(1.0, active_count / 0.85)))
        return max(3, min(30, quotient))

    @staticmethod
    def _index_key(receipt_id: Any) -> str | bytes:
        if isinstance(receipt_id, str):
            return receipt_id
        if isinstance(receipt_id, bytes):
            return receipt_id
        return f"{type(receipt_id).__name__}:{receipt_id!r}"

    @staticmethod
    def _encode_key(receipt_id: Any) -> Any:
        if isinstance(receipt_id, bytes):
            return {"__probables_bytes__": b64encode(receipt_id).decode("ascii")}
        if isinstance(receipt_id, (str, int, float, bool, type(None))):
            return receipt_id
        raise ReceiptRegistryError("receipt identifiers must be scalar JSON values or bytes")

    @staticmethod
    def _decode_key(value: Any) -> Any:
        if isinstance(value, dict) and set(value) == {"__probables_bytes__"}:
            return b64decode(value["__probables_bytes__"])
        return value

    def _compact_locked(self) -> None:
        active_keys = [key for key, state in self._ledger.items() if state == _ACTIVE]
        replacement = self._new_index(len(active_keys))
        for key in active_keys:
            replacement.add(self._index_key(key))
        self._index = replacement
        self._compactions += 1

    def _maybe_compact_locked(self) -> None:
        if self._active_count <= 0:
            if self._index.quotient != 3:
                self._index = self._new_index(0)
                self._compactions += 1
            return
        if self.index_memory_bytes() <= 32 * self._active_count:
            return
        self._compact_locked()


ReceiptLedger = ReceiptRegistry
ReceiptTable = ReceiptRegistry
ReceiptIndexRegistry = ReceiptRegistry
RevocableReceiptRegistry = ReceiptRegistry
ReceiptDedupRegistry = ReceiptRegistry
__all__ = [
    "ReceiptRegistry",
    "ReceiptRegistryError",
    "ReceiptState",
    "ReceiptLedger",
    "ReceiptTable",
    "ReceiptIndexRegistry",
    "RevocableReceiptRegistry",
    "ReceiptDedupRegistry",
]
