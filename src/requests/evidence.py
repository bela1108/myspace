"""
requests.evidence
~~~~~~~~~~~~~~~~~

Quarantine-backed streaming evidence with optional source verification.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import shutil
import tempfile
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO, Protocol, cast

from .exceptions import EvidenceStateError, SourceVerificationError
from .structures import CaseInsensitiveDict

if TYPE_CHECKING:
    from .models import Response


DEFAULT_EVIDENCE_CHUNK_SIZE: int = 10 * 1024

__all__ = (
    "DigestVerifier",
    "EvidenceEvent",
    "EvidenceState",
    "SourceVerifier",
    "StreamEvidence",
)


class SourceVerifier(Protocol):
    """A source constraint applied while bytes are streamed.

    A verifier is reset when consumption starts, receives every body chunk,
    and is asked to verify the accumulated state once the body is complete.
    Early close deliberately does not call ``verify()`` because the missing
    suffix cannot be audited.
    """

    bytes_verified: int

    def reset(self) -> None: ...

    def update(self, chunk: bytes) -> None: ...

    def verify(self) -> None: ...


class DigestVerifier:
    """Verify streamed bytes against an expected hexadecimal digest."""

    def __init__(self, algorithm: str = "sha256", expected: str | bytes = "") -> None:
        self.algorithm = algorithm.lower().replace("-", "")
        try:
            self._hash = hashlib.new(self.algorithm)
        except ValueError as exc:
            raise ValueError(f"unsupported digest algorithm: {algorithm}") from exc

        if isinstance(expected, bytes):
            expected = expected.decode("ascii")
        self.expected = expected.strip().lower()
        if not self.expected:
            raise ValueError("expected digest must not be empty")
        if len(self.expected) != self._hash.digest_size * 2:
            raise ValueError(
                f"expected {self.algorithm} digest must be "
                f"{self._hash.digest_size * 2} hexadecimal characters"
            )
        try:
            bytes.fromhex(self.expected)
        except ValueError as exc:
            raise ValueError("expected digest must be hexadecimal") from exc

        self.bytes_verified = 0

    @property
    def digest(self) -> str:
        """The digest accumulated so far, as hexadecimal text."""

        return self._hash.hexdigest()

    def reset(self) -> None:
        self._hash = hashlib.new(self.algorithm)
        self.bytes_verified = 0

    def update(self, chunk: bytes) -> None:
        self._hash.update(chunk)
        self.bytes_verified += len(chunk)

    def verify(self) -> None:
        actual = self._hash.hexdigest()
        if hmac.compare_digest(actual, self.expected):
            return
        raise SourceVerificationError(
            f"{self.algorithm} digest mismatch: expected {self.expected}, got {actual}",
            expected=self.expected,
            actual=actual,
            algorithm=self.algorithm,
        )


class EvidenceState(str, Enum):
    """Lifecycle of a :class:`StreamEvidence` instance."""

    RECEIVED = "received"
    READING = "reading"
    VERIFIED = "verified"
    ARCHIVED = "archived"
    CLOSED = "closed"
    FAILED = "failed"


@dataclass(frozen=True)
class EvidenceEvent:
    """An auditable transition in the evidence lifecycle."""

    stage: str
    offset: int
    detail: Mapping[str, Any] = field(default_factory=dict)


class StreamEvidence:
    """Consume a streaming response into an isolated, verifiable evidence file.

    The response headers are recorded first. Body chunks are then written to
    a quarantine file instead of an open output location. Only a complete
    body that satisfies the configured source constraint is promoted to the
    requested destination. An early close, a truncated transfer, or a failed
    verification therefore leaves the quarantine readable but publishes
    nothing.

    The object is intentionally single-pass. It records offsets in the
    quarantine so a caller can inspect the bytes read before an interruption
    and resume at the position the failed attempt did not audit.
    """

    def __init__(
        self,
        response: Response,
        destination: str | os.PathLike[str] | None = None,
        *,
        expected_digest: str | bytes | None = None,
        digest_algorithm: str = "sha256",
        verifier: SourceVerifier | None = None,
        expected_length: int | None = None,
        quarantine_dir: str | os.PathLike[str] | None = None,
        chunk_size: int = DEFAULT_EVIDENCE_CHUNK_SIZE,
        prefix: bytes | None = None,
        on_headers: Callable[[StreamEvidence], None] | None = None,
        on_close: Callable[[StreamEvidence], None] | None = None,
        on_archive: Callable[[StreamEvidence], None] | None = None,
    ) -> None:
        if response.raw is None:
            raise EvidenceStateError(
                "a response without a raw stream cannot be archived"
            )
        if expected_digest is not None and verifier is not None:
            raise ValueError("pass either expected_digest or verifier, not both")
        if expected_length is not None and expected_length < 0:
            raise ValueError("expected_length must be non-negative")
        if not isinstance(chunk_size, int) or chunk_size <= 0:
            raise ValueError("chunk_size must be a positive integer")

        self._response = response
        self._destination = Path(destination) if destination is not None else None
        self._chunk_size = chunk_size
        self._expected_length = expected_length
        self._on_headers = on_headers
        self._on_close = on_close
        self._on_archive = on_archive

        if verifier is None and expected_digest is not None:
            verifier = DigestVerifier(digest_algorithm, expected_digest)
        self._verifier = verifier

        self._headers: CaseInsensitiveDict[str] = CaseInsensitiveDict(
            response.headers or {}
        )
        self._status_code = response.status_code
        self._url = response.url

        self._state = EvidenceState.RECEIVED
        self._headers_confirmed = True
        self._iteration_started = False
        self._complete = False
        self._verified = False
        self._published = False
        self._closed = False
        self._closed_early = False
        self._close_reason: str | None = None
        self._error: BaseException | None = None
        self._bytes_read = 0
        self._bytes_verified = 0
        self._published_path: Path | None = None
        self._resumed_from_offset = 0
        self._events: list[EvidenceEvent] = []
        self._quarantine_file: BinaryIO | None = None
        self._resources_released = False

        if quarantine_dir is None:
            self._quarantine_dir = Path(tempfile.mkdtemp(prefix="requests-evidence-"))
            self._owns_quarantine_dir = True
        else:
            self._quarantine_dir = Path(quarantine_dir)
            self._quarantine_dir.mkdir(parents=True, exist_ok=True)
            self._owns_quarantine_dir = False

        fd, name = tempfile.mkstemp(
            prefix="stream-", suffix=".part", dir=str(self._quarantine_dir)
        )
        self._quarantine_path = Path(name)
        self._quarantine_file = os.fdopen(fd, "wb")

        self._record("headers", {"status_code": self._status_code, "url": self._url})
        self._verifier_primed = False
        if prefix:
            if self._verifier is not None:
                self._verifier.reset()
            self._write_prefix(prefix)
            self._verifier_primed = True
        if self._on_headers is not None:
            self._on_headers(self)

    # ------------------------------------------------------------------
    # Observable lifecycle
    # ------------------------------------------------------------------

    @property
    def response(self) -> Response:
        return self._response

    @property
    def headers(self) -> CaseInsensitiveDict[str]:
        """A snapshot of the response headers confirmed before iteration."""

        return CaseInsensitiveDict(self._headers)

    @property
    def headers_confirmed(self) -> bool:
        return self._headers_confirmed

    @property
    def iteration_started(self) -> bool:
        return self._iteration_started

    @property
    def complete(self) -> bool:
        return self._complete

    @property
    def verified(self) -> bool:
        return self._verified

    @property
    def published(self) -> bool:
        return self._published

    @property
    def archive_committed(self) -> bool:
        return self._published

    @property
    def committed(self) -> bool:
        return self._published

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def closed_early(self) -> bool:
        return self._closed_early

    @property
    def close_reason(self) -> str | None:
        return self._close_reason

    @property
    def error(self) -> BaseException | None:
        return self._error

    @property
    def state(self) -> EvidenceState:
        return self._state

    @property
    def bytes_read(self) -> int:
        return self._bytes_read

    @property
    def bytes_verified(self) -> int:
        return self._bytes_verified

    @property
    def digest(self) -> str | None:
        return cast(str | None, getattr(self._verifier, "digest", None))

    @property
    def quarantine_dir(self) -> Path:
        return self._quarantine_dir

    @property
    def quarantine_path(self) -> Path:
        return self._quarantine_path

    @property
    def archive_path(self) -> Path | None:
        return self._destination

    @property
    def destination(self) -> Path | None:
        return self._destination

    @property
    def published_path(self) -> Path | None:
        return self._published_path

    @property
    def resume_offset(self) -> int:
        """First byte not yet covered by a successful source verification."""

        return 0 if self._verified else self._bytes_read

    @property
    def unverified_offset(self) -> int:
        return self.resume_offset

    @property
    def resumed_from_offset(self) -> int:
        return self._resumed_from_offset

    @property
    def events(self) -> tuple[EvidenceEvent, ...]:
        return tuple(self._events)

    def resume_headers(self) -> dict[str, str]:
        """Range headers for fetching only the unaudited suffix."""

        offset = self.resume_offset
        return {"Range": f"bytes={offset}-"} if offset else {}

    def resume_token(self) -> dict[str, Any]:
        """Portable description of the point an interrupted transfer reached."""

        return {
            "offset": self.resume_offset,
            "quarantine_path": str(self._quarantine_path),
            "headers": dict(self._headers),
        }

    # ------------------------------------------------------------------
    # Quarantine reads
    # ------------------------------------------------------------------

    def read_fragment(self, start: int = 0, end: int | None = None) -> bytes:
        """Read bytes already captured in quarantine, before publication."""

        if start < 0:
            raise ValueError("start must be non-negative")
        total = self._bytes_read
        if end is None:
            end = total
        if end < start:
            raise ValueError("end must not be less than start")
        end = min(end, total)
        self._flush_quarantine()
        with self._quarantine_path.open("rb") as handle:
            handle.seek(start)
            return handle.read(end - start)

    @property
    def quarantine_bytes(self) -> bytes:
        return self.read_fragment()

    def iter_quarantine(
        self, chunk_size: int = DEFAULT_EVIDENCE_CHUNK_SIZE
    ) -> Iterator[bytes]:
        """Replay captured bytes without touching the public archive path."""

        if not isinstance(chunk_size, int) or chunk_size <= 0:
            raise ValueError("chunk_size must be a positive integer")
        start = 0
        while start < self._bytes_read:
            end = min(start + chunk_size, self._bytes_read)
            yield self.read_fragment(start, end)
            start = end

    # ------------------------------------------------------------------
    # Consumption
    # ------------------------------------------------------------------

    def __enter__(self) -> StreamEvidence:
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def __iter__(self) -> Iterator[bytes]:
        return self.iter_chunks()

    def iter_chunks(self) -> Iterator[bytes]:
        if self._iteration_started:
            raise EvidenceStateError("evidence stream has already been iterated")
        if self._closed:
            raise EvidenceStateError("evidence stream is already closed")

        self._iteration_started = True
        self._state = EvidenceState.READING
        self._record("iteration", {"start": self._bytes_read})

        if self._verifier is not None and not self._verifier_primed:
            self._verifier.reset()

        try:
            for chunk in self._response.iter_content(chunk_size=self._chunk_size):
                if not chunk:
                    continue
                self._append(chunk)
                yield chunk
        except GeneratorExit:
            self._finish("early", EvidenceState.CLOSED)
            raise
        except BaseException as exc:
            self._finish("error", EvidenceState.FAILED, exc)
            raise
        else:
            self._complete = True
            try:
                self._verify_complete_body()
            except BaseException as exc:
                self._finish("verification_failed", EvidenceState.FAILED, exc)
                raise
            if self._destination is not None:
                try:
                    self._publish()
                except BaseException as exc:
                    self._finish("archive_failed", EvidenceState.FAILED, exc)
                    raise
            self._finish(
                "complete",
                EvidenceState.ARCHIVED if self._published else EvidenceState.VERIFIED,
            )
        finally:
            self._release_resources()

    def close(self) -> None:
        """Stop consumption and keep the unaudited quarantine available."""

        if not self._closed:
            if self._complete:
                state = (
                    EvidenceState.ARCHIVED
                    if self._published
                    else EvidenceState.VERIFIED
                )
                self._finish("complete", state)
            else:
                self._finish("early", EvidenceState.CLOSED)
        self._release_resources()

    def consume(self) -> None:
        """Read the whole body, running verification and publication."""

        for _ in self.iter_chunks():
            pass

    def discard_quarantine(self) -> None:
        """Remove the isolated copy after it is no longer needed."""

        self._release_resources()
        self._quarantine_path.unlink(missing_ok=True)
        if self._owns_quarantine_dir:
            try:
                self._quarantine_dir.rmdir()
            except OSError:
                pass

    @classmethod
    def resume_from(
        cls,
        previous: StreamEvidence,
        response: Response,
        destination: str | os.PathLike[str] | None = None,
        **kwargs: Any,
    ) -> StreamEvidence:
        """Continue with a response carrying the suffix beyond ``resume_offset``.

        The caller is responsible for requesting the same source version from
        the recorded offset. The quarantine prefix is included in the final
        digest so the resumed archive is verified as one object.
        """

        offset = previous.resume_offset
        if offset == 0:
            raise EvidenceStateError(
                "the previous evidence stream has no unaudited bytes"
            )
        prefix = previous.read_fragment(0, offset)
        evidence = cls(response, destination, prefix=prefix, **kwargs)
        evidence._resumed_from_offset = offset
        return evidence

    # ------------------------------------------------------------------
    # Internal state transitions
    # ------------------------------------------------------------------

    def _append(self, chunk: bytes) -> None:
        handle = self._quarantine_file
        if handle is None:
            raise EvidenceStateError("quarantine file is not available")
        handle.write(chunk)
        self._bytes_read += len(chunk)
        if self._verifier is not None:
            self._verifier.update(chunk)

    def _write_prefix(self, prefix: bytes) -> None:
        handle = self._quarantine_file
        if handle is None:
            raise EvidenceStateError("quarantine file is not available")
        handle.write(prefix)
        self._bytes_read += len(prefix)
        if self._verifier is not None:
            self._verifier.update(prefix)

    def _verify_complete_body(self) -> None:
        if (
            self._expected_length is not None
            and self._bytes_read != self._expected_length
        ):
            raise SourceVerificationError(
                f"expected {self._expected_length} bytes, received {self._bytes_read}",
                expected=str(self._expected_length),
                actual=str(self._bytes_read),
                algorithm="length",
            )
        if self._verifier is not None:
            self._verifier.verify()
        self._verified = True
        self._bytes_verified = self._bytes_read
        self._state = EvidenceState.VERIFIED
        self._record(
            "verify",
            {
                "algorithm": getattr(self._verifier, "algorithm", None),
                "digest": self.digest,
                "expected_length": self._expected_length,
            },
        )

    def _publish(self) -> None:
        assert self._destination is not None
        destination = self._destination
        destination.parent.mkdir(parents=True, exist_ok=True)
        self._flush_quarantine()

        fd, temporary_name = tempfile.mkstemp(
            prefix=f".{destination.name}.", suffix=".tmp", dir=str(destination.parent)
        )
        temporary = Path(temporary_name)
        try:
            with (
                os.fdopen(fd, "wb") as output,
                self._quarantine_path.open("rb") as source,
            ):
                shutil.copyfileobj(source, output)
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, destination)
        except BaseException:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass
            raise

        self._published = True
        self._published_path = destination
        self._state = EvidenceState.ARCHIVED
        self._record("archive", {"path": str(destination)})
        if self._on_archive is not None:
            self._on_archive(self)

    def _finish(
        self,
        reason: str,
        state: EvidenceState,
        error: BaseException | None = None,
    ) -> None:
        if self._closed:
            return
        self._closed = True
        self._close_reason = reason
        self._closed_early = reason == "early"
        self._error = error
        self._state = state
        if not self._verified:
            self._bytes_verified = 0
        self._record("close", {"reason": reason})
        self._release_resources()
        if self._on_close is not None:
            self._on_close(self)

    def _release_resources(self) -> None:
        if self._resources_released:
            return
        self._resources_released = True
        self._flush_quarantine()
        if self._quarantine_file is not None:
            self._quarantine_file.close()
            self._quarantine_file = None
        try:
            self._response.close()
        except Exception:
            pass

    def _flush_quarantine(self) -> None:
        if self._quarantine_file is not None:
            self._quarantine_file.flush()

    def _record(self, stage: str, detail: Mapping[str, Any]) -> None:
        self._events.append(EvidenceEvent(stage, self._bytes_read, dict(detail)))
