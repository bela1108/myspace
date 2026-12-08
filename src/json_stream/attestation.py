"""
Byte-faithful attestation for JSON documents consumed from a stream.

Offline approval must be traceable to the *exact* original bytes of an
attachment, never to a re-serialised or parsed value.  Two JSON documents
that are semantically equal (different escaping, key ordering, whitespace or
key casing) are still distinct materials and therefore get independent
witnesses, byte ranges, digests and signature conclusions.

A :class:`WitnessStream` observes every byte the tokenizer pulls from the
underlying stream.  Tokenizers may read ahead past the end of a document and
then park the cursor back on the exact boundary, so the witness keeps a
monotonic high-water mark of observed bytes, a monotonic mark of sealed bytes
and a rolling tail window bounded by one read-ahead chunk.  Confirmed prefix
bytes are folded into a running hash and discarded, which keeps the streaming
append state small and makes chunked and one-shot digests identical.
"""
import hashlib
import io
from dataclasses import dataclass, field
from typing import BinaryIO, Callable, Dict, Iterator, List, Optional, Tuple

from json_stream import load_many
from json_stream.select_tokenizer import default_tokenizer

__all__ = [
    'WitnessStream',
    'ByteRange',
    'AttestationRecord',
    'AttestationResult',
    'attest_stream',
    'attest_bytes',
    'verify_record',
    'canonical_display',
]

HashFactory = Callable[[], "hashlib._Hash"]


@dataclass(frozen=True)
class ByteRange:
    """Half-open byte range ``[start, end)`` of one material in the stream."""

    start: int
    end: int

    @property
    def length(self) -> int:
        return self.end - self.start

    def slice(self, data: bytes) -> bytes:
        return data[self.start:self.end]

    def as_dict(self) -> Dict[str, int]:
        return {'start': self.start, 'end': self.end, 'length': self.length}


@dataclass(frozen=True)
class AttestationRecord:
    """
    Independent witness conclusion for one JSON material.

    ``digest`` covers only the exact original bytes in ``byte_range``.
    Materials that parse to an equal value keep separate records and, when
    their bytes differ, separate digests and signatures.
    """

    index: int
    byte_range: ByteRange
    digest_algorithm: str
    digest: str
    parsed: object
    raw_bytes: Optional[bytes] = None
    signature: Optional[bytes] = field(default=None, compare=False)

    @property
    def signed_digest(self) -> str:
        return self.digest

    def as_dict(self) -> Dict[str, object]:
        return {
            'index': self.index,
            'byte_range': self.byte_range.as_dict(),
            'digest_algorithm': self.digest_algorithm,
            'digest': self.digest,
            'signature': None if self.signature is None else self.signature.hex(),
        }


@dataclass(frozen=True)
class AttestationResult:
    """Summary of an attested stream and every record found in it."""

    digest_algorithm: str
    stream_digest: str
    total_length: int
    records: Tuple[AttestationRecord, ...]

    def __iter__(self) -> Iterator[AttestationRecord]:
        return iter(self.records)

    def __len__(self) -> int:
        return len(self.records)


class WitnessStream:
    """
    Seekable binary wrapper that witnesses raw bytes with bounded memory.

    Re-reads after a tokenizer parks its cursor are recognised through a
    monotonic high-water mark and never hashed twice.  In the default mode the
    witness retains only a rolling tail window bounded by one read-ahead chunk
    plus constant-size hash state, so memory is independent of document and
    stream size.  With ``retain_bytes=True`` every observed byte is additionally
    accumulated, which trades the memory bound for exact in-memory materials.
    """

    def __init__(
        self,
        stream: BinaryIO,
        hash_factory: HashFactory = hashlib.sha256,
        *,
        retain_bytes: bool = False,
    ):
        self._stream = stream
        self._hash_factory = hash_factory
        self._retain_bytes = retain_bytes
        self._stream_hash = hash_factory()
        self._high_water_mark = 0
        self._confirmed_mark = 0
        self._window_parts: List[Tuple[int, bytes]] = []
        self._window_length = 0
        self._max_read_size = 0
        self._retained_parts: List[Tuple[int, bytes]] = []
        self._document_start = 0
        self._document_hash: Optional["hashlib._Hash"] = None
        self._document_prefix_mark = 0
        if not self.seekable():
            raise ValueError(
                'Byte-faithful attestation requires a seekable binary stream so '
                'the tokenizer can park on exact document boundaries'
            )

    def read(self, size: int = -1) -> bytes:
        chunk = self._stream.read(size)
        if chunk:
            self._observe(chunk)
        return chunk

    def seek(self, *args):
        return self._stream.seek(*args)

    def tell(self) -> int:
        return self._stream.tell()

    def seekable(self) -> bool:
        return _safe_call(self._stream, 'seekable', False)

    def _observe(self, chunk: bytes) -> None:
        if not isinstance(chunk, (bytes, bytearray, memoryview)):
            raise TypeError(
                'WitnessStream only wraps binary streams; got %s' % type(chunk).__name__
            )
        chunk = bytes(chunk)
        start = self._stream.tell() - len(chunk)
        if start < 0:
            raise RuntimeError('Witness observed a read outside the stream origin')
        end = start + len(chunk)
        if end <= self._high_water_mark:
            return  # re-read of already witnessed bytes after a park/seek
        if start < self._high_water_mark:
            offset = self._high_water_mark - start
            chunk = chunk[offset:]
            start = self._high_water_mark
        self._stream_hash.update(chunk)
        self._high_water_mark = end
        self._window_parts.append((start, chunk))
        self._window_length += len(chunk)
        self._max_read_size = max(self._max_read_size, len(chunk))
        if self._retained_parts is not None:
            self._retained_parts.append((start, chunk))
        self._fold_and_trim()

    def _fold_and_trim(self) -> None:
        """Fold backtrack-safe prefix bytes into the open document hash."""
        if self._document_hash is None:
            safe_end = self._confirmed_mark
        else:
            # A park can backtrack at most one read window.  Bytes older than
            # that cannot be re-claimed, so they are final for this document.
            latest_start = self._high_water_mark - self._max_read_size
            safe_end = max(
                self._document_prefix_mark,
                min(latest_start, self._high_water_mark),
            )
            for piece in self._iter_window(self._document_prefix_mark, safe_end):
                self._document_hash.update(piece)
            self._document_prefix_mark = safe_end
        self._trim_window(safe_end)

    def _trim_window(self, keep_from: int) -> None:
        kept: List[Tuple[int, bytes]] = []
        for part_start, part in self._window_parts:
            part_end = part_start + len(part)
            if part_end <= keep_from:
                self._window_length -= len(part)
                continue
            if part_start < keep_from:
                offset = keep_from - part_start
                self._window_length -= offset
                part = part[offset:]
                part_start = keep_from
            kept.append((part_start, part))
        self._window_parts = kept

    def begin_document(self) -> int:
        """Open a document witness and return its absolute start offset."""
        if self._document_hash is not None:
            raise RuntimeError('Cannot begin a document while another one is open')
        self._document_start = self._confirmed_mark
        self._document_prefix_mark = self._document_start
        self._document_hash = self._hash_factory()
        return self._document_start

    def cancel_document(self) -> None:
        """Drop an open witness when the stream ended without another document."""
        self._document_hash = None

    def end_document(self, index: int, parsed: object) -> AttestationRecord:
        """Seal the open document at the current parked boundary."""
        if self._document_hash is None:
            raise RuntimeError('No open document to finalise')
        end = self._stream.tell()
        if end < self._document_start:
            raise RuntimeError('Document end precedes an already sealed byte')
        if end > self._high_water_mark:
            raise RuntimeError('Document end points at bytes never observed')
        tail = b''.join(self._iter_window(self._document_prefix_mark, end))
        digest = self._document_hash.copy()
        digest.update(tail)
        digest_hex = digest.hexdigest()
        if self._retain_bytes:
            raw_bytes = b''.join(self._iter_retained(self._document_start, end))
            if self._hash_factory(raw_bytes).hexdigest() != digest_hex:
                raise RuntimeError('Streaming digest diverged from exact byte digest')
        else:
            raw_bytes = None
        self._retained_parts = self._trim_retained(end)
        record = AttestationRecord(
            index=index,
            byte_range=ByteRange(self._document_start, end),
            digest_algorithm=self._stream_hash.name,
            digest=digest_hex,
            parsed=parsed,
            raw_bytes=raw_bytes,
        )
        self._confirmed_mark = end
        self._document_hash = None
        self._trim_window(end)
        return record

    def _iter_window(self, start: int, end: int) -> Iterator[bytes]:
        for part_start, part in self._window_parts:
            part_end = part_start + len(part)
            if part_end <= start:
                continue
            if part_start >= end:
                break
            lo = max(0, start - part_start)
            hi = min(len(part), end - part_start)
            yield part[lo:hi]

    def _iter_retained(self, start: int, end: int) -> Iterator[bytes]:
        for part_start, part in self._retained_parts:
            part_end = part_start + len(part)
            if part_end <= start:
                continue
            if part_start >= end:
                break
            lo = max(0, start - part_start)
            hi = min(len(part), end - part_start)
            yield part[lo:hi]

    def _trim_retained(self, keep_from: int) -> List[Tuple[int, bytes]]:
        kept: List[Tuple[int, bytes]] = []
        for part_start, part in self._retained_parts:
            part_end = part_start + len(part)
            if part_end <= keep_from:
                continue
            if part_start < keep_from:
                offset = keep_from - part_start
                part = part[offset:]
                part_start = keep_from
            kept.append((part_start, part))
        return kept

    @property
    def position(self) -> int:
        return self._stream.tell()

    @property
    def high_water_mark(self) -> int:
        return self._high_water_mark

    @property
    def confirmed_mark(self) -> int:
        return self._confirmed_mark

    @property
    def pending_buffer_size(self) -> int:
        return self._window_length

    @property
    def stream_digest(self) -> str:
        return self._stream_hash.hexdigest()

    @property
    def digest_algorithm(self) -> str:
        return self._stream_hash.name

    def __getattr__(self, name):
        return getattr(self._stream, name)


def _safe_call(obj, name, default):
    attr = getattr(obj, name, None)
    if attr is None:
        return default
    return attr()


def _park_cursor(document) -> None:
    tokenizer = getattr(document, 'tokenizer', None)
    park = getattr(tokenizer, 'park_cursor', None)
    if park is not None:
        park()


def attest_stream(
    stream: BinaryIO,
    *,
    hash_factory: HashFactory = hashlib.sha256,
    tokenizer=default_tokenizer,
    signer: Optional[Callable[[AttestationRecord], bytes]] = None,
    retain_bytes: bool = False,
) -> Iterator[AttestationRecord]:
    """
    Yield one :class:`AttestationRecord` per JSON document in ``stream``.

    Each record is yielded after its final byte has been consumed and the
    cursor parked, before the next document is parsed.  Hashing observes raw
    stream bytes only, so re-chunking the input never changes a digest.
    ``signer`` receives each sealed record and returns a signature over the
    record's digest; the signature conclusion stays per-record.
    """
    if isinstance(stream, WitnessStream):
        witness = stream
    else:
        witness = WitnessStream(stream, hash_factory=hash_factory, retain_bytes=retain_bytes)
    documents = load_many(witness, tokenizer=tokenizer, correct_cursor=True)
    index = 0
    while True:
        witness.begin_document()
        try:
            document = next(documents)
        except StopIteration:
            witness.cancel_document()
            return
        parsed = document.read_all()
        _park_cursor(document)
        record = witness.end_document(index, parsed)
        index += 1
        if signer is not None:
            signature = signer(record)
            record = AttestationRecord(
                index=record.index,
                byte_range=record.byte_range,
                digest_algorithm=record.digest_algorithm,
                digest=record.digest,
                parsed=record.parsed,
                raw_bytes=record.raw_bytes,
                signature=signature,
            )
        yield record


def attest_bytes(
    data: bytes,
    *,
    hash_factory: HashFactory = hashlib.sha256,
    tokenizer=default_tokenizer,
    signer: Optional[Callable[[AttestationRecord], bytes]] = None,
    retain_bytes: bool = False,
) -> AttestationResult:
    """Attest every JSON document contained in a single byte string."""
    stream = io.BytesIO(data)
    records = tuple(
        attest_stream(
            stream,
            hash_factory=hash_factory,
            tokenizer=tokenizer,
            signer=signer,
            retain_bytes=retain_bytes,
        )
    )
    return AttestationResult(
        digest_algorithm=hash_factory().name,
        stream_digest=hash_factory(data).hexdigest(),
        total_length=len(data),
        records=records,
    )


def verify_record(record: AttestationRecord, data: bytes) -> bool:
    """
    Re-hash the exact bytes claimed by ``record`` and compare the digest.

    ``data`` is the full original attachment; the record's byte range selects
    the relevant material.  Returns ``True`` only when the recomputed digest
    matches the witness conclusion stored on the record.
    """
    claimed = record.byte_range.slice(data)
    if record.raw_bytes is not None and claimed != record.raw_bytes:
        return False
    actual = hashlib.new(record.digest_algorithm, claimed).hexdigest()
    return actual == record.digest


def canonical_display(value: object) -> str:
    """
    Stable display string for parsed values.

    Semantically equal JSON materials may share a display while keeping
    independent raw-byte witnesses; this helper never feeds a digest or
    signature.
    """
    import json

    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
