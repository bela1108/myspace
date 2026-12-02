from __future__ import annotations

import gzip
import http.client as httplib
import io
import typing

import pytest

from test.test_response import MockChunkedEncodingResponse, MockSock

from urllib3.exceptions import ResponseIntegrityError
from urllib3.response import HTTPResponse


class FakePool:
    def __init__(self) -> None:
        self.puts: list[typing.Any] = []

    def _put_conn(self, conn: typing.Any) -> None:
        self.puts.append(conn)


class FakeConnection:
    def __init__(self) -> None:
        self.closed_count = 0

    def close(self) -> None:
        self.closed_count += 1


def response(
    body: typing.Any,
    *,
    headers: typing.Mapping[str, str] | None = None,
    check: typing.Callable[..., typing.Any] | None = None,
    preload_content: bool = False,
) -> tuple[HTTPResponse, FakePool, FakeConnection]:
    pool = FakePool()
    conn = FakeConnection()
    resp = HTTPResponse(
        body,
        headers=headers,
        preload_content=preload_content,
        pool=pool,  # type: ignore[arg-type]
        connection=conn,  # type: ignore[arg-type]
        integrity_check=check,
    )
    return resp, pool, conn


def test_full_read_runs_check_once_and_reuses_connection() -> None:
    calls: list[HTTPResponse] = []
    resp, pool, conn = response(
        io.BytesIO(b"abc"),
        headers={"content-length": "3"},
        check=lambda r: calls.append(r) or True,
    )

    assert resp.read() == b"abc"
    assert resp.read() == b""
    assert calls == [resp]
    assert pool.puts == [conn]


def test_preloaded_response_is_checked_before_return() -> None:
    calls: list[HTTPResponse] = []
    resp, pool, conn = response(
        io.BytesIO(b"abc"),
        headers={"content-length": "3"},
        check=lambda r: calls.append(r) or True,
        preload_content=True,
    )

    assert resp.data == b"abc"
    assert calls == [resp]
    assert pool.puts == [conn]


def test_early_close_does_not_accept_or_reuse_connection() -> None:
    calls: list[HTTPResponse] = []
    resp, pool, conn = response(
        io.BytesIO(b"abcdef"),
        headers={"content-length": "6"},
        check=lambda r: calls.append(r) or True,
    )

    assert resp.read(2) == b"ab"
    resp.close()
    resp.release_conn()
    assert calls == []
    assert pool.puts == [None]
    assert conn.closed_count == 1


def test_failed_check_discards_once_and_raises_protocol_error() -> None:
    calls: list[HTTPResponse] = []
    resp, pool, conn = response(
        io.BytesIO(b"abc"),
        headers={"content-length": "3"},
        check=lambda r: calls.append(r) or False,
    )

    with pytest.raises(ResponseIntegrityError):
        resp.read()

    resp.close()
    resp.release_conn()
    assert calls == [resp]
    assert pool.puts == [None]
    assert conn.closed_count == 1


def test_chunked_read_is_checked_after_trailers() -> None:
    chunks = [b"foo", b"bar"]
    original = httplib.HTTPResponse(MockSock)  # type: ignore[arg-type]
    original.chunked = True
    original.chunk_left = None
    original.fp = MockChunkedEncodingResponse(chunks)  # type: ignore[assignment]
    calls: list[HTTPResponse] = []

    resp, pool, conn = response(
        original,
        headers={"transfer-encoding": "chunked"},
        check=lambda r: calls.append(r) or True,
    )

    assert list(resp.stream()) == chunks
    assert calls == [resp]
    assert pool.puts == [conn]


def test_check_waits_for_decoder_to_finish() -> None:
    raw = gzip.compress(b"hello world")
    calls: list[HTTPResponse] = []
    resp, pool, conn = response(
        io.BytesIO(raw),
        headers={
            "content-length": str(len(raw)),
            "content-encoding": "gzip",
        },
        check=lambda r: calls.append(r) or True,
    )

    parts = []
    while data := resp.read1(2):
        parts.append(data)

    assert b"".join(parts) == b"hello world"
    assert calls == [resp]
    assert pool.puts == [conn]
