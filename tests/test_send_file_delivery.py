from __future__ import annotations

import collections.abc as cabc
import typing as t

import pytest

from werkzeug.datastructures import ContentRange
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.shared_data import SharedDataMiddleware
from werkzeug.test import create_environ
from werkzeug.test import run_wsgi_app


class ServerFileWrapper:
    """Stand-in for ``environ["wsgi.file_wrapper"]`` supplied by a server."""

    def __init__(self, file: t.IO[bytes], block_size: int) -> None:
        self.file = file
        self.block_size = block_size

    def __iter__(self) -> cabc.Iterator[bytes]:
        while True:
            data = self.file.read(self.block_size)

            if not data:
                return

            yield data

    def close(self) -> None:
        self.file.close()


class DeliveryLedger:
    """Track byte coverage from what a response actually emitted.

    A sign-off must be based on the bytes read by the client, not on the
    status code or on a ``Content-Length``/``Content-Range`` claim. Conditional
    misses (304), failed preconditions (412), and unsatisfiable ranges (416)
    must never add coverage, even if their error body contains bytes.
    """

    def __init__(self, source: bytes) -> None:
        self.source = source
        self.covered: list[tuple[int, int]] = []
        self.empty_2xx = 0
        self.rejected = 0

    def record(self, status: str, headers: dict[str, str], body: bytes) -> None:
        code = int(status.split(" ", 1)[0])

        if code in {304, 412, 416}:
            self.rejected += 1
            return

        if code == 206:
            content_range = ContentRange.from_header(headers.get("Content-Range"))
            start = content_range.start
            stop = content_range.stop
            assert content_range.units == "bytes"
            assert start is not None and stop is not None
            assert content_range.length == len(self.source)
            assert int(headers.get("Content-Length", len(body))) == len(body)
            assert len(body) == stop - start
            assert body == self.source[start:stop]
            self.covered.append((start, stop))
            return

        assert code == 200, status
        assert "Content-Range" not in headers

        if not body:
            self.empty_2xx += 1
            return

        assert body == self.source
        self.covered.append((0, len(body)))

    def ranges(self) -> list[tuple[int, int]]:
        merged: list[list[int]] = []

        for start, stop in sorted(self.covered):
            if not merged or start > merged[-1][1]:
                merged.append([start, stop])
            else:
                merged[-1][1] = max(merged[-1][1], stop)

        return [(start, stop) for start, stop in merged]

    def can_sign(self) -> bool:
        if not self.source:
            return True

        return self.ranges() == [(0, len(self.source))]


def deliver(
    app: SharedDataMiddleware,
    path: str = "/asset",
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    file_wrapper: bool = True,
) -> tuple[str, dict[str, str], bytes]:
    environ = create_environ(path, method=method, headers=headers)

    if file_wrapper:
        environ["wsgi.file_wrapper"] = ServerFileWrapper

    try:
        app_iter, status, header_list = run_wsgi_app(app, environ)
    except HTTPException as e:
        response = e.get_response()
        return response.status, dict(response.headers), response.get_data()

    try:
        body = b"".join(app_iter)
    finally:
        if (close := getattr(app_iter, "close", None)) is not None:
            close()

    return status, dict(header_list), body


def make_app(file_path: t.Any) -> SharedDataMiddleware:
    def not_found(environ, start_response):
        start_response("404 NOT FOUND", [("Content-Type", "text/plain")])
        return [b"NOT FOUND"]

    return SharedDataMiddleware(not_found, {"/asset": str(file_path)})


@pytest.mark.parametrize("file_wrapper", [False, True])
def test_full_and_two_conditional_ranges_cover_file(tmp_path, file_wrapper):
    source = b"0123456789"
    file_path = tmp_path / "asset.bin"
    file_path.write_bytes(source)
    app = make_app(file_path)

    status, headers, body = deliver(app, file_wrapper=file_wrapper)
    assert status == "200 OK"
    ledger = DeliveryLedger(source)
    ledger.record(status, headers, body)
    assert ledger.can_sign()

    etag = headers["ETag"]
    ledger = DeliveryLedger(source)
    status, headers, body = deliver(
        app, headers={"Range": "bytes=0-4", "If-Range": etag}, file_wrapper=file_wrapper
    )
    assert status == "206 Partial Content"
    assert headers["Content-Range"] == "bytes 0-4/10"
    ledger.record(status, headers, body)
    assert not ledger.can_sign()

    status, headers, body = deliver(
        app, headers={"Range": "bytes=5-9", "If-Range": etag}, file_wrapper=file_wrapper
    )
    assert status == "206 Partial Content"
    assert headers["Content-Range"] == "bytes 5-9/10"
    ledger.record(status, headers, body)
    assert ledger.can_sign()


def test_empty_conditional_and_precondition_responses_do_not_count(tmp_path):
    source = b"0123456789"
    file_path = tmp_path / "asset.bin"
    file_path.write_bytes(source)
    app = make_app(file_path)
    ledger = DeliveryLedger(source)

    status, headers, body = deliver(app)
    assert status == "200 OK"
    etag = headers["ETag"]

    status, headers, body = deliver(app, headers={"If-None-Match": etag})
    assert status == "304 Not Modified"
    assert body == b""
    ledger.record(status, headers, body)
    assert not ledger.can_sign()
    assert ledger.rejected == 1

    status, headers, body = deliver(app, headers={"If-Match": '"stale"'})
    assert status == "412 Precondition Failed"
    ledger.record(status, headers, body)
    assert not ledger.can_sign()
    assert ledger.rejected == 2

    status, headers, body = deliver(app, method="HEAD")
    assert status == "200 OK"
    assert body == b""
    ledger.record(status, headers, body)
    assert not ledger.can_sign()
    assert ledger.empty_2xx == 1


def test_unsatisfiable_and_zero_length_ranges(tmp_path):
    source = b"0123456789"
    file_path = tmp_path / "asset.bin"
    file_path.write_bytes(source)
    app = make_app(file_path)
    ledger = DeliveryLedger(source)

    status, headers, body = deliver(app, headers={"Range": "bytes=20-30"})
    assert status == "416 Requested Range Not Satisfiable"
    assert headers["Content-Range"] == "bytes */10"
    ledger.record(status, headers, body)
    assert not ledger.can_sign()

    empty_path = tmp_path / "empty.bin"
    empty_path.write_bytes(b"")
    empty_app = make_app(empty_path)
    empty_ledger = DeliveryLedger(b"")

    status, headers, body = deliver(empty_app, headers={"Range": "bytes=0-4"})
    assert status == "200 OK"
    assert headers["Content-Length"] == "0"
    assert body == b""
    empty_ledger.record(status, headers, body)
    assert empty_ledger.can_sign()


def test_ledger_rejects_mismatched_claims():
    source = b"0123456789"

    ledger = DeliveryLedger(source)
    with pytest.raises(AssertionError):
        ledger.record(
            "206 Partial Content", {"Content-Range": "bytes 0-3/10"}, b"012"
        )

    with pytest.raises(AssertionError):
        ledger.record(
            "206 Partial Content", {"Content-Range": "bytes 0-3/10"}, b"013"
        )

    with pytest.raises(AssertionError):
        ledger.record("200 OK", {}, b"012")
