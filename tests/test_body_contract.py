"""Offline tests for the PreparedRequest body delivery contract.

These tests never touch the network: a recording stand-in adapter plays
the role of the offline transport adapter that approved files are handed
to, and shows exactly what a first delivery and a re-prepared delivery
(copy / redirect) each get for every BodyContract.
"""

import io

import pytest

from requests import BodyContract, Request, Session
from requests.adapters import BaseAdapter
from requests.exceptions import UnrewindableBodyError
from requests.models import Response
from requests.structures import CaseInsensitiveDict

PAYLOAD = b"approved file contents"


class NonRewindableBody:
    """File-like stand-in that cannot report or reset its position."""

    def __init__(self, chunks):
        self._chunks = [
            chunk if isinstance(chunk, bytes) else chunk.encode("utf-8")
            for chunk in chunks
        ]

    def read(self, size=-1):
        data = b"".join(self._chunks)
        self._chunks = []
        return data

    def tell(self):
        raise OSError("underlying stream is not seekable")

    def seek(self, offset, whence=0):
        raise OSError("underlying stream is not seekable")

    def __iter__(self):
        return self

    def __next__(self):
        if not self._chunks:
            raise StopIteration
        return self._chunks.pop(0)


def drain(body):
    """Read a prepared body exactly the way a transport adapter would."""
    if body is None:
        return b""
    if isinstance(body, bytes):
        return body
    if isinstance(body, str):
        return body.encode("utf-8")
    read = getattr(body, "read", None)
    if read is not None:
        data = read()
        return data.encode("utf-8") if isinstance(data, str) else data
    return b"".join(
        chunk.encode("utf-8") if isinstance(chunk, str) else chunk for chunk in body
    )


def make_response(request, status_code=200, location=None):
    response = Response()
    response.status_code = status_code
    response.url = request.url
    response.headers = CaseInsensitiveDict()
    if location is not None:
        response.headers["Location"] = location
    response.raw = object()  # no _original_response: cookie extraction no-ops
    response.request = request
    response._content = b""
    response._content_consumed = True
    return response


class RecordingAdapter(BaseAdapter):
    """Offline transport adapter recording every delivered body."""

    def __init__(self):
        super().__init__()
        self.deliveries = []

    def send(self, request, **kwargs):
        self.deliveries.append(drain(request.body))
        return make_response(request)

    def close(self):
        pass


class RedirectOnceAdapter(RecordingAdapter):
    """Answers the first delivery with a redirect, the rest with 200."""

    def __init__(self, location, status_code=307):
        super().__init__()
        self.location = location
        self.status_code = status_code

    def send(self, request, **kwargs):
        self.deliveries.append(drain(request.body))
        if len(self.deliveries) == 1:
            return make_response(
                request, status_code=self.status_code, location=self.location
            )
        return make_response(request)


def prepare(data):
    return Request("POST", "http://offline.test/upload", data=data).prepare()


def make_session(adapter):
    session = Session()
    session.mount("http://", adapter)
    return session


class TestContractInference:
    def test_bytes_body_is_reproducible(self):
        prepared = prepare(PAYLOAD)
        assert prepared.body_contract == BodyContract.REPRODUCIBLE

    def test_stream_body_is_one_shot(self):
        prepared = prepare(NonRewindableBody([PAYLOAD]))
        assert prepared.body_contract == BodyContract.ONE_SHOT

    def test_prepare_body_resets_contract(self):
        prepared = prepare(NonRewindableBody([PAYLOAD]))
        prepared.handoff_body()
        prepared.prepare_body(PAYLOAD, None)
        assert prepared.body_contract == BodyContract.REPRODUCIBLE


class TestFirstAndSecondDelivery:
    def test_reproducible_body_delivers_identically_twice(self):
        adapter = RecordingAdapter()
        session = make_session(adapter)
        prepared = prepare(PAYLOAD)

        session.send(prepared)
        session.send(prepared)

        assert adapter.deliveries == [PAYLOAD, PAYLOAD]

    def test_one_shot_body_delivers_once_then_nothing(self):
        adapter = RecordingAdapter()
        session = make_session(adapter)
        prepared = prepare(NonRewindableBody([PAYLOAD]))

        session.send(prepared)
        session.send(prepared)

        assert adapter.deliveries == [PAYLOAD, b""]

    def test_frozen_one_shot_body_delivers_identically_twice(self):
        adapter = RecordingAdapter()
        session = make_session(adapter)
        prepared = prepare(NonRewindableBody([PAYLOAD]))

        assert prepared.freeze_body() == BodyContract.REPRODUCIBLE
        assert prepared.body == PAYLOAD
        assert prepared.headers["Content-Length"] == str(len(PAYLOAD))
        assert "Transfer-Encoding" not in prepared.headers

        session.send(prepared)
        session.send(prepared)

        assert adapter.deliveries == [PAYLOAD, PAYLOAD]

    def test_freeze_generator_body(self):
        prepared = prepare(chunk for chunk in (b"approved ", b"file"))
        assert prepared.body_contract == BodyContract.ONE_SHOT

        prepared.freeze_body()

        assert prepared.body == b"approved file"
        assert prepared.headers["Content-Length"] == "13"
        assert "Transfer-Encoding" not in prepared.headers


class TestFreezeProtectsApprovedPosition:
    def test_freeze_captures_content_before_other_code_advances(self):
        stream = io.BytesIO(PAYLOAD)
        prepared = prepare(stream)
        prepared.freeze_body()

        # Other code keeps moving the approved file object after the freeze.
        stream.seek(3)
        assert stream.read(4) == b"rove"

        adapter = RecordingAdapter()
        make_session(adapter).send(prepared)

        assert adapter.deliveries == [PAYLOAD]

    def test_without_freeze_delivery_reflects_advanced_position(self):
        stream = io.BytesIO(PAYLOAD)
        prepared = prepare(stream)

        # Other code advances the approved file object after authorization.
        assert stream.read(9) == b"approved "

        adapter = RecordingAdapter()
        make_session(adapter).send(prepared)

        assert adapter.deliveries == [b"file contents"]


class TestCopy:
    def test_copy_shares_frozen_body_and_contract(self):
        prepared = prepare(NonRewindableBody([PAYLOAD]))
        prepared.freeze_body()

        clone = prepared.copy()

        assert clone.body_contract == BodyContract.REPRODUCIBLE
        assert clone.body == PAYLOAD

        adapter = RecordingAdapter()
        session = make_session(adapter)
        session.send(prepared)
        session.send(clone)

        assert adapter.deliveries == [PAYLOAD, PAYLOAD]

    def test_copy_of_one_shot_body_shares_the_source(self):
        prepared = prepare(NonRewindableBody([PAYLOAD]))
        clone = prepared.copy()

        assert clone.body_contract == BodyContract.ONE_SHOT

        adapter = RecordingAdapter()
        session = make_session(adapter)
        session.send(prepared)
        session.send(clone)

        # Both copies read from the same consumable source.
        assert adapter.deliveries == [PAYLOAD, b""]

    def test_copy_preserves_caller_managed_contract(self):
        prepared = prepare(NonRewindableBody([PAYLOAD]))
        prepared.handoff_body()

        clone = prepared.copy()

        assert clone.body_contract == BodyContract.CALLER_MANAGED
        assert clone._body_position is None


class TestCallerManaged:
    def test_handoff_marks_contract_and_disables_rewind(self):
        prepared = prepare(NonRewindableBody([PAYLOAD]))
        assert prepared._body_position is not None  # failed tell() marker

        assert prepared.handoff_body() == BodyContract.CALLER_MANAGED
        assert prepared.body_contract == BodyContract.CALLER_MANAGED
        assert prepared._body_position is None

    def test_freeze_leaves_caller_managed_body_untouched(self):
        source = NonRewindableBody([PAYLOAD])
        prepared = prepare(source)
        prepared.handoff_body()

        assert prepared.freeze_body() == BodyContract.CALLER_MANAGED
        assert prepared.body is source

    def test_caller_managed_delivery_follows_the_object(self):
        source = NonRewindableBody([PAYLOAD])
        prepared = prepare(source)
        prepared.handoff_body()

        # Other code advances the object after authorization.
        assert source.read() == PAYLOAD
        source._chunks = [b"replacement"]

        adapter = RecordingAdapter()
        session = make_session(adapter)
        session.send(prepared)
        session.send(prepared)

        assert adapter.deliveries == [b"replacement", b""]


class TestRedirects:
    def test_redirect_replays_frozen_body(self):
        adapter = RedirectOnceAdapter("http://offline.test/other")
        session = make_session(adapter)
        prepared = prepare(NonRewindableBody([PAYLOAD]))
        prepared.freeze_body()

        response = session.send(prepared)

        assert response.status_code == 200
        assert adapter.deliveries == [PAYLOAD, PAYLOAD]

    def test_redirect_with_unrewindable_body_raises(self):
        adapter = RedirectOnceAdapter("http://offline.test/other")
        session = make_session(adapter)
        prepared = prepare(NonRewindableBody([PAYLOAD]))

        with pytest.raises(UnrewindableBodyError):
            session.send(prepared)

    def test_redirect_with_caller_managed_body_skips_rewind(self):
        adapter = RedirectOnceAdapter("http://offline.test/other")
        session = make_session(adapter)
        prepared = prepare(NonRewindableBody([PAYLOAD]))
        prepared.handoff_body()

        response = session.send(prepared)

        # Requests stays hands-off: no rewind error, and the re-prepared
        # delivery gets whatever the caller's object still yields.
        assert response.status_code == 200
        assert adapter.deliveries == [PAYLOAD, b""]
