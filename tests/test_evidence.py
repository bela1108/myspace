import hashlib

import pytest

import requests
from requests.evidence import DigestVerifier, EvidenceState, StreamEvidence
from requests.exceptions import (
    ChunkedEncodingError,
    EvidenceStateError,
    SourceVerificationError,
)
from requests.structures import CaseInsensitiveDict


class ChunkedRaw:
    def __init__(self, chunks, error=None):
        self.chunks = list(chunks)
        self.error = error
        self.closed = False
        self.released = 0

    def stream(self, chunk_size, decode_content=True):
        yield from self.chunks
        if self.error is not None:
            raise self.error

    def close(self):
        self.closed = True

    def release_conn(self):
        self.released += 1


def make_response(chunks, error=None, headers=None):
    response = requests.Response()
    response.status_code = 200
    response.headers = CaseInsensitiveDict(headers or {})
    response.raw = ChunkedRaw(chunks, error=error)
    return response


def test_complete_stream_is_verified_and_archived_once(tmp_path):
    data = b"partner-result-" * 32
    digest = hashlib.sha256(data).hexdigest()
    open_dir = tmp_path / "open"
    quarantine_dir = tmp_path / "quarantine"
    open_dir.mkdir()

    response = make_response([data[:11], data[11:37], data[37:]])
    with response.iter_evidence(
        open_dir / "evidence.bin",
        expected_digest=digest,
        quarantine_dir=quarantine_dir,
        chunk_size=11,
    ) as evidence:
        received_chunks = []
        for chunk in evidence:
            assert not (open_dir / "evidence.bin").exists()
            received_chunks.append(chunk)
        received = b"".join(received_chunks)

    assert received == data
    assert evidence.headers_confirmed is True
    assert evidence.iteration_started is True
    assert evidence.complete is True
    assert evidence.verified is True
    assert evidence.archive_committed is True
    assert evidence.closed is True
    assert evidence.closed_early is False
    assert evidence.close_reason == "complete"
    assert evidence.bytes_read == len(data)
    assert evidence.bytes_verified == len(data)
    assert evidence.quarantine_bytes == data
    assert evidence.read_fragment(9, 21) == data[9:21]
    assert evidence.published_path == open_dir / "evidence.bin"
    assert [path.name for path in open_dir.iterdir()] == ["evidence.bin"]
    assert (open_dir / "evidence.bin").read_bytes() == data

    stages = [event.stage for event in evidence.events]
    assert stages == ["headers", "iteration", "verify", "archive", "close"]


def test_truncated_transfer_keeps_only_quarantine_evidence(tmp_path):
    data = b"complete-result-from-the-partner"
    digest = hashlib.sha256(data).hexdigest()
    open_dir = tmp_path / "open"
    quarantine_dir = tmp_path / "quarantine"
    open_dir.mkdir()

    truncated = make_response(
        [b"complete-result", b"-from"], error=ChunkedEncodingError("truncated")
    )
    evidence = truncated.iter_evidence(
        open_dir / "evidence.bin",
        expected_digest=digest,
        quarantine_dir=quarantine_dir,
    )
    with pytest.raises(ChunkedEncodingError):
        evidence.consume()

    assert evidence.state is EvidenceState.FAILED
    assert evidence.complete is False
    assert evidence.verified is False
    assert evidence.closed is True
    assert evidence.closed_early is False
    assert evidence.error is not None
    assert evidence.read_fragment() == b"complete-result-from"
    assert evidence.resume_offset == len(b"complete-result-from")
    assert evidence.unverified_offset == evidence.resume_offset
    assert evidence.resume_headers() == {
        "Range": f"bytes={len(b'complete-result-from')}-"
    }
    # The prefix did not fill the body, so a suffix request is still needed.
    assert evidence.resume_token()["offset"] == len(b"complete-result-from")
    assert [path.name for path in open_dir.iterdir()] == []
    assert sorted(path.name for path in quarantine_dir.iterdir()) == [
        evidence.quarantine_path.name
    ]

    complete = make_response([data[len(b"complete-result-from") :]])
    resumed = StreamEvidence.resume_from(
        evidence,
        complete,
        open_dir / "evidence.bin",
        expected_digest=digest,
        quarantine_dir=tmp_path / "resume-quarantine",
    )
    with resumed as stream:
        assert b"".join(stream) == data[len(b"complete-result-from") :]

    assert resumed.complete is True
    assert resumed.verified is True
    assert resumed.resumed_from_offset == evidence.resume_offset
    assert (open_dir / "evidence.bin").read_bytes() == data
    assert [path.name for path in open_dir.iterdir()] == ["evidence.bin"]


def test_early_close_is_observable_and_keeps_quarantine(tmp_path):
    data = b"abcdefghijklmnopqrstuvwxyz"
    open_dir = tmp_path / "open"
    quarantine_dir = tmp_path / "quarantine"
    open_dir.mkdir()

    response = make_response([data[:8], data[8:16], data[16:]])
    with response.iter_evidence(
        open_dir / "evidence.bin",
        expected_digest=hashlib.sha256(data).hexdigest(),
        quarantine_dir=quarantine_dir,
    ) as evidence:
        for _chunk in evidence:
            break

    assert evidence.closed is True
    assert evidence.closed_early is True
    assert evidence.complete is False
    assert evidence.verified is False
    assert evidence.published is False
    assert evidence.close_reason == "early"
    assert response.raw.closed is True
    assert evidence.read_fragment() == data[:8]
    assert evidence.resume_offset == 8
    assert evidence.resume_headers() == {"Range": "bytes=8-"}
    assert [path.name for path in open_dir.iterdir()] == []


def test_digest_mismatch_does_not_publish(tmp_path):
    data = b"tampered"
    open_dir = tmp_path / "open"
    quarantine_dir = tmp_path / "quarantine"
    open_dir.mkdir()

    response = make_response([data])
    evidence = response.iter_evidence(
        open_dir / "evidence.bin",
        expected_digest=hashlib.sha256(b"different").hexdigest(),
        quarantine_dir=quarantine_dir,
    )
    with pytest.raises(SourceVerificationError):
        evidence.consume()

    assert evidence.state is EvidenceState.FAILED
    assert evidence.complete is True
    assert evidence.verified is False
    assert evidence.closed_early is False
    assert evidence.close_reason == "verification_failed"
    assert evidence.read_fragment() == data
    assert evidence.resume_offset == len(data)
    assert [path.name for path in open_dir.iterdir()] == []


def test_iter_content_accepts_optional_source_verifier():
    data = b"streamed-body"
    verifier = DigestVerifier("sha256", hashlib.sha256(data).hexdigest())
    response = make_response([data[:4], data[4:]])
    assert b"".join(response.iter_content(4, verify=verifier)) == data

    wrong = DigestVerifier("sha256", hashlib.sha256(b"other").hexdigest())
    response = make_response([data])
    with pytest.raises(SourceVerificationError):
        list(response.iter_content(4, verify=wrong))


def test_verifier_is_not_finalized_after_early_close():
    data = b"first-second-third"
    verifier = DigestVerifier("sha256", hashlib.sha256(data).hexdigest())
    response = make_response([b"first-", b"second-", b"third"])
    chunks = response.iter_content(7, verify=verifier)
    assert next(chunks) == b"first-"
    chunks.close()
    assert verifier.bytes_verified == len(b"first-")


def test_stream_evidence_cannot_be_iterated_twice(tmp_path):
    response = make_response([b"body"])
    evidence = response.iter_evidence(quarantine_dir=tmp_path / "quarantine")
    assert evidence.consume() is None
    with pytest.raises(EvidenceStateError):
        list(evidence.iter_chunks())
