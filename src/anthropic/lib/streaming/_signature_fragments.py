from __future__ import annotations

from typing import Any

from ..._models import BaseModel
from ..._exceptions import AnthropicError

__all__ = [
    "SignatureFragmentAssembler",
    "SignatureFragmentAssemblyError",
    "SignatureFragmentStatus",
    "signature_fragment_metadata",
]


class SignatureFragmentAssemblyError(AnthropicError):
    """A signature fragment stream cannot be reassembled into one encoding."""

    def __init__(
        self,
        message: str,
        *,
        block_index: int | None = None,
        missing_sequences: tuple[int, ...] = (),
        conflict_sequences: tuple[int, ...] = (),
    ) -> None:
        super().__init__(message)
        self.block_index = block_index
        self.missing_sequences = missing_sequences
        self.conflict_sequences = conflict_sequences


class SignatureFragmentStatus(BaseModel):
    block_index: int
    complete: bool
    received_fragments: int
    next_sequence: int
    expected_fragments: int | None
    missing_sequences: tuple[int, ...]
    duplicate_sequences: tuple[int, ...]
    conflict_sequences: tuple[int, ...]
    pending_bytes: int
    signature: str


class SignatureFragmentAssembler:
    """Reassemble the fragments of one thinking block's signature encoding.

    Unnumbered fragments are consecutive wire deltas and are appended in arrival
    order. Numbered fragments may arrive out of order. Identical replays are
    idempotent, while a different payload for an accepted sequence is rejected.
    """

    def __init__(
        self,
        *,
        block_index: int = 0,
        expected_fragments: int | None = None,
    ) -> None:
        self.block_index = block_index
        self.expected_fragments = expected_fragments
        self._committed = bytearray()
        self._pending: dict[int, bytes] = {}
        self._duplicate_sequences: list[int] = []
        self._conflict_sequences: list[int] = []
        self._received_fragments = 0
        self._next_sequence = 0
        self._pending_bytes = 0

    @property
    def signature(self) -> str:
        return self._committed.decode("utf-8")

    @property
    def raw_bytes(self) -> bytes:
        return bytes(self._committed)

    def append_ordered(self, fragment: str | bytes) -> str:
        data = _coerce_fragment_bytes(fragment)
        self._committed.extend(data)
        self._received_fragments += 1
        self._next_sequence += 1
        return self.signature

    def receive(
        self,
        sequence: int,
        fragment: str | bytes,
        *,
        expected_fragments: int | None = None,
        last: bool = False,
    ) -> str:
        if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 0:
            raise TypeError("signature fragment sequence must be a non-negative integer")

        data = _coerce_fragment_bytes(fragment)
        self._set_expected_fragments(expected_fragments)
        if last:
            self._set_expected_fragments(sequence + 1)

        if self.expected_fragments is not None and sequence >= self.expected_fragments:
            raise SignatureFragmentAssemblyError(
                f"Signature fragment sequence {sequence} is outside the expected range 0..{self.expected_fragments - 1}.",
                block_index=self.block_index,
                conflict_sequences=(sequence,),
            )

        if sequence < self._next_sequence:
            if sequence not in self._duplicate_sequences:
                self._duplicate_sequences.append(sequence)
            return self.signature

        previous = self._pending.get(sequence)
        if previous is not None:
            if previous == data:
                if sequence not in self._duplicate_sequences:
                    self._duplicate_sequences.append(sequence)
                return self.signature

            self._conflict_sequences.append(sequence)
            raise SignatureFragmentAssemblyError(
                f"Signature fragment {sequence} was replayed with different bytes; the confirmed encoding is unchanged.",
                block_index=self.block_index,
                conflict_sequences=(sequence,),
            )

        self._received_fragments += 1

        if sequence == self._next_sequence:
            self._committed.extend(data)
            self._next_sequence += 1
            self._flush_pending()
        elif sequence > self._next_sequence:
            self._pending[sequence] = data
            self._pending_bytes += len(data)

        return self.signature

    def finish(self) -> bytes:
        status = self.report()
        if not status.complete:
            raise SignatureFragmentAssemblyError(
                "Signature fragment stream is incomplete; missing sequences: "
                + ", ".join(str(sequence) for sequence in status.missing_sequences),
                block_index=self.block_index,
                missing_sequences=status.missing_sequences,
                conflict_sequences=status.conflict_sequences,
            )
        return bytes(self._committed)

    def finish_text(self) -> str:
        return self.finish().decode("utf-8")

    def report(self) -> SignatureFragmentStatus:
        missing = self._missing_sequences()
        return SignatureFragmentStatus(
            block_index=self.block_index,
            complete=not missing and not self._pending and not self._conflict_sequences,
            received_fragments=self._received_fragments,
            next_sequence=self._next_sequence,
            expected_fragments=self.expected_fragments,
            missing_sequences=missing,
            duplicate_sequences=tuple(self._duplicate_sequences),
            conflict_sequences=tuple(self._conflict_sequences),
            pending_bytes=self._pending_bytes,
            signature=self.signature,
        )

    def _set_expected_fragments(self, expected_fragments: int | None) -> None:
        if expected_fragments is None:
            return
        if expected_fragments <= 0:
            raise ValueError("expected_fragments must be a positive integer")
        if self.expected_fragments is None:
            self.expected_fragments = expected_fragments
        elif self.expected_fragments != expected_fragments:
            raise ValueError("conflicting signature fragment counts were supplied")

    def _flush_pending(self) -> None:
        while self._next_sequence in self._pending:
            chunk = self._pending.pop(self._next_sequence)
            self._pending_bytes -= len(chunk)
            self._committed.extend(chunk)
            self._next_sequence += 1

    def _missing_sequences(self) -> tuple[int, ...]:
        upper = self.expected_fragments
        if upper is None and self._pending:
            upper = max(self._pending) + 1
        if upper is None:
            return ()
        return tuple(sequence for sequence in range(self._next_sequence, upper) if sequence not in self._pending)


def signature_fragment_metadata(delta: Any) -> tuple[int, dict[str, Any]] | None:
    """Read optional sequence metadata carried by a proxy-enriched signature delta."""
    extras = getattr(delta, "model_extra", None)
    if not isinstance(extras, dict):
        return None

    sequence = _first_integer(extras, ("signature_sequence", "fragment_sequence", "sequence", "segment", "seq"))
    if sequence is None:
        return None

    options: dict[str, Any] = {}
    expected = _first_integer(
        extras,
        ("signature_fragment_count", "fragment_count", "total_fragments", "expected_fragments", "total", "count"),
    )
    if expected is not None:
        options["expected_fragments"] = expected

    last = extras.get("last", extras.get("final", extras.get("is_last")))
    if isinstance(last, bool):
        options["last"] = last

    return sequence, options


def _first_integer(values: dict[str, Any], names: tuple[str, ...]) -> int | None:
    for name in names:
        value = values.get(name)
        if isinstance(value, bool):
            continue
        if isinstance(value, int):
            return value
        if isinstance(value, str):
            try:
                return int(value)
            except ValueError:
                continue
    return None


def _coerce_fragment_bytes(fragment: str | bytes) -> bytes:
    if isinstance(fragment, str):
        return fragment.encode("utf-8")
    if isinstance(fragment, bytes):
        return fragment
    raise TypeError(f"signature fragment must be str or bytes, got {type(fragment).__name__}")
