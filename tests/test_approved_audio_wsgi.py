"""Standard-library WSGI tests for approved-range audio delivery.

The headline scenario drives the application through the WSGI protocol and a
real ``wsgiref`` threaded server:

* two separately approved byte intervals are each read successfully (206);
* a request spanning the unapproved gap between them is rejected (403);
* the delivery ledger records exactly two authorizations and one rejection;
* repeated retries and concurrent reads only bump hit counters, never add
  audit records.

The tests use only the Python standard library WSGI stack for transport
(``wsgiref`` + ``http.client`` + ``threading``); pytest is only the runner.
``python tests/test_approved_audio_wsgi.py`` also runs the checks directly.
"""

from __future__ import annotations

import collections.abc as cabc
import http.client
import io
import json
import sys
import threading
import traceback
import typing as t
from contextlib import contextmanager
from pathlib import Path
from socketserver import ThreadingMixIn
from tempfile import TemporaryDirectory
from wsgiref.simple_server import make_server
from wsgiref.simple_server import WSGIRequestHandler
from wsgiref.simple_server import WSGIServer

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from approved_audio import ALLOW  # noqa: E402
from approved_audio import ApprovalRegistry  # noqa: E402
from approved_audio import ApprovedRangeDelivery  # noqa: E402
from approved_audio import compute_content_version  # noqa: E402
from approved_audio import DeliveryLedger  # noqa: E402
from approved_audio import DENY  # noqa: E402

try:  # pragma: no cover - runner-only import
    from _pytest.outcomes import Skipped as _PytestSkipped
except ImportError:  # pragma: no cover
    _PytestSkipped = ()  # type: ignore[assignment,misc]

URL_PATH = "/audio/review.wav"
ENTITY_ID = "review-audio"
FILE_SIZE = 120

#: Two approved intervals with an unapproved gap ``[24, 48)``.
APPROVAL_A = (0, 24)
APPROVAL_B = (48, 72)
GAP = (24, 48)
SPANNING = (0, 72)  # Range header bytes=0-71 crosses the gap.


def audio_bytes(size: int = FILE_SIZE, seed: int = 31) -> bytes:
    return bytes((index * seed + 7) & 0xFF for index in range(size))


def range_header(interval: tuple[int, int]) -> str:
    start, end = interval
    return f"bytes={start}-{end - 1}"


def header_value(headers: cabc.Mapping[str, str], name: str) -> str | None:
    lowered = name.lower()
    for key, value in headers.items():
        if key.lower() == lowered:
            return value
    return None


@contextmanager
def temporary_workspace() -> cabc.Iterator[Path]:
    with TemporaryDirectory(prefix="approved-audio-test-") as directory:
        yield Path(directory)


class World(t.NamedTuple):
    root: Path
    audio_path: Path
    data: bytes
    notes: bytes
    version: str
    registry: ApprovalRegistry
    ledger: DeliveryLedger
    app: ApprovedRangeDelivery


def build_world(
    root: Path,
    *,
    size: int = FILE_SIZE,
    chunk_size: int = 64,
    open_file: t.Callable[[Path], t.IO[bytes]] | None = None,
) -> World:
    audio_path = root / "review_audio.wav"
    data = audio_bytes(size)
    audio_path.write_bytes(data)

    notes = b"Review notes: only the opening and interview segments are approved.\n"
    (root / "review_notes.txt").write_bytes(notes)

    version = compute_content_version(audio_path)
    registry = ApprovalRegistry()
    registry.grant(
        "approval-a",
        ENTITY_ID,
        version,
        APPROVAL_A[0],
        APPROVAL_A[1],
        reviewer="reviewer-chen",
        note="opening segment",
    )
    registry.grant(
        "approval-b",
        ENTITY_ID,
        version,
        APPROVAL_B[0],
        APPROVAL_B[1],
        reviewer="reviewer-chen",
        note="interview segment",
    )

    ledger = DeliveryLedger()
    app = ApprovedRangeDelivery(
        audio_path,
        registry,
        ledger,
        entity_id=ENTITY_ID,
        url_path=URL_PATH,
        mimetype="audio/wav",
        chunk_size=chunk_size,
        open_file=open_file,
    )
    return World(
        root=root,
        audio_path=audio_path,
        data=data,
        notes=notes,
        version=version,
        registry=registry,
        ledger=ledger,
        app=app,
    )


# ---------------------------------------------------------------------------
# Direct WSGI transport (stdlib WSGI protocol, no sockets required)
# ---------------------------------------------------------------------------


class WsgiResponse(t.NamedTuple):
    status: int
    headers: dict[str, str]
    body: bytes


def build_environ(
    path: str, headers: cabc.Mapping[str, str], method: str = "GET"
) -> dict[str, t.Any]:
    environ: dict[str, t.Any] = {
        "REQUEST_METHOD": method,
        "SCRIPT_NAME": "",
        "PATH_INFO": path,
        "QUERY_STRING": "",
        "CONTENT_TYPE": "",
        "CONTENT_LENGTH": "0",
        "SERVER_NAME": "review.test",
        "SERVER_PORT": "80",
        "wsgi.version": (1, 0),
        "wsgi.url_scheme": "http",
        "wsgi.input": io.BytesIO(b""),
        "wsgi.errors": io.StringIO(),
        "wsgi.multithread": True,
        "wsgi.multiprocess": False,
        "wsgi.run_once": False,
    }
    for name, value in headers.items():
        environ["HTTP_" + name.upper().replace("-", "_")] = value
    return environ


def wsgi_open(
    app: t.Callable[..., cabc.Iterable[bytes]],
    *,
    path: str = URL_PATH,
    headers: cabc.Mapping[str, str] | None = None,
    method: str = "GET",
) -> tuple[int, dict[str, str], cabc.Iterable[bytes]]:
    environ = build_environ(path, headers or {}, method)
    captured: dict[str, t.Any] = {}

    def start_response(
        status: str,
        response_headers: list[tuple[str, str]],
        exc_info: t.Any = None,
    ) -> None:
        captured["status"] = status
        captured["headers"] = dict(response_headers)

    app_iter = app(environ, start_response)
    status_code = int(captured["status"].split(" ", 1)[0])
    return status_code, captured["headers"], app_iter


def wsgi_call(
    app: t.Callable[..., cabc.Iterable[bytes]],
    *,
    path: str = URL_PATH,
    headers: cabc.Mapping[str, str] | None = None,
    method: str = "GET",
) -> WsgiResponse:
    status, response_headers, app_iter = wsgi_open(
        app, path=path, headers=headers, method=method
    )
    try:
        body = b"".join(app_iter)
    finally:
        close = getattr(app_iter, "close", None)
        if callable(close):
            close()
    return WsgiResponse(status, response_headers, body)


# ---------------------------------------------------------------------------
# Headline scenario over the raw WSGI protocol
# ---------------------------------------------------------------------------


def test_two_approved_ranges_succeed_and_gap_is_rejected() -> None:
    with temporary_workspace() as root:
        world = build_world(root)

        first = wsgi_call(world.app, headers={"Range": range_header(APPROVAL_A)})
        assert first.status == 206, first.body
        assert header_value(first.headers, "Content-Range") == (
            f"bytes {APPROVAL_A[0]}-{APPROVAL_A[1] - 1}/{FILE_SIZE}"
        )
        assert header_value(first.headers, "Accept-Ranges") == "bytes"
        assert header_value(first.headers, "ETag") == f'"{world.version}"'
        assert first.body == world.data[APPROVAL_A[0] : APPROVAL_A[1]]

        second = wsgi_call(world.app, headers={"Range": range_header(APPROVAL_B)})
        assert second.status == 206, second.body
        assert header_value(second.headers, "Content-Range") == (
            f"bytes {APPROVAL_B[0]}-{APPROVAL_B[1] - 1}/{FILE_SIZE}"
        )
        assert second.body == world.data[APPROVAL_B[0] : APPROVAL_B[1]]

        crossed = wsgi_call(world.app, headers={"Range": range_header(SPANNING)})
        assert crossed.status == 403, crossed.body
        assert header_value(crossed.headers, "Content-Range") is None
        rejection = json.loads(crossed.body)
        assert rejection["reason"] == "coverage_gap"
        assert rejection["missing_ranges"] == [[GAP[0], GAP[1]]]

        # Browser retries the same fragments; records must not grow.
        for _ in range(3):
            retry_a = wsgi_call(world.app, headers={"Range": range_header(APPROVAL_A)})
            assert retry_a.status == 206
            assert retry_a.body == world.data[APPROVAL_A[0] : APPROVAL_A[1]]
        for _ in range(2):
            retry_b = wsgi_call(world.app, headers={"Range": range_header(APPROVAL_B)})
            assert retry_b.status == 206
            assert retry_b.body == world.data[APPROVAL_B[0] : APPROVAL_B[1]]

        counts = world.ledger.counts()
        assert counts == {ALLOW: 2, DENY: 1}, counts

        allow_records = world.ledger.decisions(ALLOW)
        deny_records = world.ledger.decisions(DENY)

        assert [record.approval_ids for record in allow_records] == [
            ("approval-a",),
            ("approval-b",),
        ]
        assert [(record.start, record.end) for record in allow_records] == [
            APPROVAL_A,
            APPROVAL_B,
        ]
        # One initial read plus the retries: A hit 4 times, B hit 3 times.
        assert [record.hits for record in allow_records] == [4, 3]

        assert len(deny_records) == 1
        denial = deny_records[0]
        assert (denial.start, denial.end) == SPANNING
        assert denial.reason == "coverage_gap"
        assert denial.status == 403

        # Every authorization is traceable to an approval covering its span.
        approvals_by_id = {
            approval.approval_id: approval
            for approval in world.registry.approvals_for(ENTITY_ID, world.version)
        }
        for record in allow_records:
            assert record.version == world.version
            for approval_id in record.approval_ids:
                approval = approvals_by_id[approval_id]
                assert approval.covers(record.start, record.end)


def test_seek_inside_approval_is_delivered_and_traced() -> None:
    with temporary_workspace() as root:
        world = build_world(root)
        seek = wsgi_call(world.app, headers={"Range": "bytes=5-10"})
        assert seek.status == 206
        assert header_value(seek.headers, "Content-Range") == "bytes 5-10/120"
        assert seek.body == world.data[5:11]

        record = world.ledger.decisions(ALLOW)[0]
        assert (record.start, record.end) == (5, 11)
        assert record.approval_ids == ("approval-a",)


def test_non_target_files_keep_existing_behavior() -> None:
    with temporary_workspace() as root:
        world = build_world(root)

        plain = wsgi_call(world.app, path="/review_notes.txt")
        assert plain.status == 200
        assert plain.body == world.notes
        assert header_value(plain.headers, "Content-Type").startswith("text/plain")

        # The fallback retains Werkzeug's ordinary range support.
        ranged = wsgi_call(
            world.app, path="/review_notes.txt", headers={"Range": "bytes=0-4"}
        )
        assert ranged.status == 206
        assert ranged.body == world.notes[:5]
        assert header_value(ranged.headers, "Content-Range") == (
            f"bytes 0-4/{len(world.notes)}"
        )

        missing = wsgi_call(world.app, path="/does-not-exist.bin")
        assert missing.status == 404

        # Traffic to non-target files never enters the approval ledger.
        assert world.ledger.counts() == {ALLOW: 0, DENY: 0}


def test_out_of_bounds_range_uses_standard_416() -> None:
    with temporary_workspace() as root:
        world = build_world(root)
        result = wsgi_call(world.app, headers={"Range": "bytes=999-1000"})
        assert result.status == 416
        assert header_value(result.headers, "Content-Range") == "bytes */120"
        assert world.ledger.counts() == {ALLOW: 0, DENY: 0}


def test_entity_version_binds_approvals_and_conditional_entries() -> None:
    with temporary_workspace() as root:
        world = build_world(root)

        # A matching strong validator enables the conditional entry -> 304.
        not_modified = wsgi_call(
            world.app,
            headers={
                "Range": range_header(APPROVAL_A),
                "If-None-Match": f'"{world.version}"',
            },
        )
        assert not_modified.status == 304
        assert not_modified.body == b""

        # If-Range with the current ETag is honored for a range retry.
        if_range_ok = wsgi_call(
            world.app,
            headers={
                "Range": range_header(APPROVAL_A),
                "If-Range": f'"{world.version}"',
            },
        )
        assert if_range_ok.status == 206
        assert if_range_ok.body == world.data[APPROVAL_A[0] : APPROVAL_A[1]]

        # A stale If-Range makes the range be ignored; the full span is not
        # fully approved, so the policy rejects it.
        stale_if_range = wsgi_call(
            world.app,
            headers={"Range": range_header(APPROVAL_A), "If-Range": '"stale-etag"'},
        )
        assert stale_if_range.status == 403
        assert json.loads(stale_if_range.body)["reason"] == "coverage_gap"

        # Changing the entity bytes creates a new version; old approvals no
        # longer authorize anything.
        world.audio_path.write_bytes(audio_bytes(FILE_SIZE, seed=97))
        new_version = compute_content_version(world.audio_path)
        assert new_version != world.version

        changed = wsgi_call(world.app, headers={"Range": range_header(APPROVAL_A)})
        assert changed.status == 403
        assert json.loads(changed.body)["reason"] == "no_approval_for_version"

        # Granting the same intervals for the new version restores delivery.
        world.registry.grant(
            "approval-a-v2", ENTITY_ID, new_version, APPROVAL_A[0], APPROVAL_A[1]
        )
        restored = wsgi_call(world.app, headers={"Range": range_header(APPROVAL_A)})
        assert restored.status == 206
        assert (
            restored.body
            == audio_bytes(FILE_SIZE, seed=97)[APPROVAL_A[0] : APPROVAL_A[1]]
        )


def test_concurrent_wsgi_calls_keep_ledger_exact() -> None:
    with temporary_workspace() as root:
        world = build_world(root)
        errors: list[BaseException] = []

        def read_interval(index: int) -> None:
            try:
                if index % 2 == 0:
                    result = wsgi_call(
                        world.app, headers={"Range": range_header(APPROVAL_A)}
                    )
                    assert result.status == 206
                    assert result.body == world.data[APPROVAL_A[0] : APPROVAL_A[1]]
                else:
                    result = wsgi_call(
                        world.app, headers={"Range": range_header(APPROVAL_B)}
                    )
                    assert result.status == 206
                    assert result.body == world.data[APPROVAL_B[0] : APPROVAL_B[1]]
            except BaseException as exc:  # pragma: no cover - collected below
                errors.append(exc)

        threads = [threading.Thread(target=read_interval, args=(i,)) for i in range(12)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)

        assert not errors, errors
        spanning = wsgi_call(world.app, headers={"Range": range_header(SPANNING)})
        assert spanning.status == 403

        counts = world.ledger.counts()
        assert counts == {ALLOW: 2, DENY: 1}, counts
        allow_records = world.ledger.decisions(ALLOW)
        assert [record.hits for record in allow_records] == [6, 6]


class _SpyFile:
    """Minimal binary file wrapper that records closure."""

    def __init__(self, handle: t.IO[bytes]) -> None:
        self._handle = handle
        self.closed = False

    def read(self, size: int = -1) -> bytes:
        return self._handle.read(size)

    def close(self) -> None:
        self.closed = True
        self._handle.close()


def test_mid_stream_close_marks_session_and_closes_file() -> None:
    with temporary_workspace() as root:
        size = 20_000
        audio_path = root / "large_audio.wav"
        data = audio_bytes(size, seed=13)
        audio_path.write_bytes(data)
        version = compute_content_version(audio_path)

        registry = ApprovalRegistry()
        registry.grant("large-a", ENTITY_ID, version, 0, 8_000)
        registry.grant("large-b", ENTITY_ID, version, 12_000, 16_000)
        ledger = DeliveryLedger()
        spies: list[_SpyFile] = []

        def open_spy(path: Path) -> t.IO[bytes]:
            spy = _SpyFile(path.open("rb"))
            spies.append(spy)
            return t.cast(t.IO[bytes], spy)

        app = ApprovedRangeDelivery(
            audio_path,
            registry,
            ledger,
            entity_id=ENTITY_ID,
            url_path=URL_PATH,
            chunk_size=1024,
            open_file=open_spy,
        )

        status, headers, app_iter = wsgi_open(app, headers={"Range": "bytes=0-4095"})
        assert status == 206
        assert header_value(headers, "Content-Range") == "bytes 0-4095/20000"

        first_chunk = next(app_iter)
        assert len(first_chunk) == 1024  # one configured buffer chunk
        assert spies and spies[0].closed is False

        # Client goes away after reading the first chunk: WSGI close() fires.
        app_iter.close()

        session = ledger.sessions[-1]
        assert session.state == "closed_early"
        assert session.bytes_delivered == 1024
        assert spies[0].closed is True

        # The authorization record is not duplicated or removed by the close.
        assert ledger.counts() == {ALLOW: 1, DENY: 0}
        assert ledger.decisions(ALLOW)[0].hits == 1

        # A retry after the aborted transfer works normally.
        retry = wsgi_call(app, headers={"Range": "bytes=0-4095"})
        assert retry.status == 206
        assert retry.body == data[0:4096]
        assert ledger.counts() == {ALLOW: 1, DENY: 0}
        assert ledger.decisions(ALLOW)[0].hits == 2
        assert any(session.state == "completed" for session in ledger.sessions)


# ---------------------------------------------------------------------------
# Real stdlib WSGI server over loopback TCP (skipped where bind is blocked)
# ---------------------------------------------------------------------------


class ThreadingWSGIServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True
    allow_reuse_address = True


class QuietWSGIRequestHandler(WSGIRequestHandler):
    def log_message(self, fmt: str, *args: t.Any) -> None:
        return None

    def log_error(self, fmt: str, *args: t.Any) -> None:
        return None


@contextmanager
def tcp_server(
    app: t.Callable[..., cabc.Iterable[bytes]],
) -> cabc.Iterator[ThreadingWSGIServer]:
    try:
        server = make_server(
            "127.0.0.1",
            0,
            app,
            server_class=ThreadingWSGIServer,
            handler_class=QuietWSGIRequestHandler,
        )
    except PermissionError as exc:  # Sandboxed shells may deny loopback bind.
        pytest.skip(f"loopback WSGI server bind is not permitted: {exc}")

    thread = threading.Thread(
        target=server.serve_forever, name="approved-audio-wsgi", daemon=True
    )
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=10)


def http_request(
    port: int, path: str, headers: cabc.Mapping[str, str] | None = None
) -> WsgiResponse:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        connection.request("GET", path, headers=dict(headers or {}))
        response = connection.getresponse()
        body = response.read()
        return WsgiResponse(
            response.status,
            {name: value for name, value in response.getheaders()},
            body,
        )
    finally:
        connection.close()


def test_tcp_wsgi_two_grants_two_reads_one_rejection() -> None:
    with temporary_workspace() as root:
        world = build_world(root)

        with tcp_server(world.app) as server:
            port = int(server.server_address[1])

            first = http_request(port, URL_PATH, {"Range": range_header(APPROVAL_A)})
            assert first.status == 206
            assert header_value(first.headers, "Content-Range") == (
                f"bytes {APPROVAL_A[0]}-{APPROVAL_A[1] - 1}/{FILE_SIZE}"
            )
            assert first.body == world.data[APPROVAL_A[0] : APPROVAL_A[1]]

            second = http_request(port, URL_PATH, {"Range": range_header(APPROVAL_B)})
            assert second.status == 206
            assert second.body == world.data[APPROVAL_B[0] : APPROVAL_B[1]]

            crossed = http_request(port, URL_PATH, {"Range": range_header(SPANNING)})
            assert crossed.status == 403
            assert json.loads(crossed.body)["reason"] == "coverage_gap"

            for _ in range(2):
                retry_a = http_request(
                    port, URL_PATH, {"Range": range_header(APPROVAL_A)}
                )
                assert retry_a.status == 206
                assert retry_a.body == world.data[APPROVAL_A[0] : APPROVAL_A[1]]
            for _ in range(2):
                retry_b = http_request(
                    port, URL_PATH, {"Range": range_header(APPROVAL_B)}
                )
                assert retry_b.status == 206

            # Concurrent browser-style reads over real sockets.
            errors: list[BaseException] = []

            def concurrent_read(index: int) -> None:
                try:
                    interval = APPROVAL_A if index % 2 == 0 else APPROVAL_B
                    result = http_request(
                        port, URL_PATH, {"Range": range_header(interval)}
                    )
                    assert result.status == 206
                    assert result.body == world.data[interval[0] : interval[1]]
                except BaseException as exc:  # pragma: no cover - reported below
                    errors.append(exc)

            workers = [
                threading.Thread(target=concurrent_read, args=(i,)) for i in range(6)
            ]
            for worker in workers:
                worker.start()
            for worker in workers:
                worker.join(timeout=10)

            assert not errors, errors

        counts = world.ledger.counts()
        assert counts == {ALLOW: 2, DENY: 1}, counts
        allow_records = world.ledger.decisions(ALLOW)
        assert [record.approval_ids for record in allow_records] == [
            ("approval-a",),
            ("approval-b",),
        ]
        # A: 1 core + 2 retries + 3 concurrent = 6; B identical.
        assert [record.hits for record in allow_records] == [6, 6]
        assert len(world.ledger.decisions(DENY)) == 1


def _run_direct() -> int:
    test_functions = sorted(
        (
            (name, func)
            for name, func in globals().items()
            if name.startswith("test_") and callable(func)
        ),
        key=lambda item: item[0],
    )
    passed = 0
    failed = 0
    skipped = 0

    for name, func in test_functions:
        try:
            func()
        except _PytestSkipped as exc:
            skipped += 1
            print(f"SKIP  {name}: {exc}")
        except Exception:
            failed += 1
            print(f"FAIL  {name}")
            traceback.print_exc()
        else:
            passed += 1
            print(f"PASS  {name}")

    print(f"\n{passed} passed, {failed} failed, {skipped} skipped")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(_run_direct())
