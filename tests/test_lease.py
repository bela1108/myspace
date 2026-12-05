from __future__ import annotations

import json
import threading
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from typing import Any

import anyio
import pytest

from starlette.applications import Starlette
from starlette.lease import LeasePool, RotationOutcome, RotationState
from starlette.requests import Request
from starlette.responses import JSONResponse, StreamingResponse
from starlette.routing import Route
from tests.types import TestClientFactory


class Handle:
    def __init__(self, name: str, path: str | None = None) -> None:
        self.name = name
        self.path = path
        self.close_count = 0

    def close(self) -> None:
        self.close_count += 1


def test_leases_are_borrowed_from_the_approved_handle_and_close_once() -> None:
    handle = Handle("approved")
    pool = LeasePool(handle)

    with pool.borrow() as borrowed:
        assert borrowed is handle
        assert handle.close_count == 0

    assert handle.close_count == 0
    pool.close()
    assert handle.close_count == 1
    pool.close()
    assert handle.close_count == 1


@pytest.mark.anyio
async def test_rotation_retires_old_handle_after_its_last_borrower() -> None:
    old = Handle("old", "private/old.pem")
    new = Handle("new", "private/new.pem")
    pool = LeasePool(old)

    with pool.borrow() as borrowed:
        assert borrowed is old
        outcome = await pool.rotate(new, validate=lambda candidate: candidate.name == "new")
        assert outcome is RotationOutcome.INSTALLED
        assert old.close_count == 0

        with pool.borrow() as replacement:
            assert replacement is new

    assert old.close_count == 1
    assert new.close_count == 0
    await pool.aclose()
    assert old.close_count == 1
    assert new.close_count == 1


@pytest.mark.anyio
async def test_rejected_candidate_is_never_borrowed_and_stays_private() -> None:
    old = Handle("old")
    candidate = Handle("candidate", "/private/rotation/candidate.pem")
    pool = LeasePool(old)

    def reject(handle: Handle) -> bool:
        raise RuntimeError(f"candidate not approved: {handle.path}")

    with pool.borrow() as borrowed:
        assert borrowed is old
        outcome = await pool.rotate(candidate, validate=reject)
        assert outcome is RotationOutcome.FAILED
        assert borrowed is old

    health = pool.health()
    assert health == {"status": "ok", "available": True, "rotation": RotationState.FAILED.value}
    assert "/private/rotation/candidate.pem" not in json.dumps(health)

    rejected = pool.failed_candidates
    assert [failure.candidate for failure in rejected] == [candidate]
    assert "/private/rotation/candidate.pem" in str(rejected[0].error)
    assert candidate.close_count == 0

    pool.acknowledge_failures()
    assert candidate.close_count == 1
    assert pool.health()["rotation"] == RotationState.IDLE.value
    await pool.aclose()
    assert old.close_count == 1
    assert candidate.close_count == 1


@pytest.mark.anyio
async def test_request_between_rotation_start_and_validation_still_gets_old_handle() -> None:
    old = Handle("old")
    candidate = Handle("candidate", "/private/rotation/candidate.pem")
    pool = LeasePool(old)
    validation_started = anyio.Event()
    finish_validation = anyio.Event()
    outcome: RotationOutcome | None = None

    async def validate(handle: Handle) -> bool:
        validation_started.set()
        await finish_validation.wait()
        return False

    async def rotate() -> None:
        nonlocal outcome
        outcome = await pool.rotate(candidate, validate=validate)

    async with anyio.create_task_group() as task_group:
        task_group.start_soon(rotate)
        await validation_started.wait()
        assert pool.health()["rotation"] == RotationState.PENDING.value
        assert candidate.path not in json.dumps(pool.health())

        with pool.borrow() as borrowed:
            assert borrowed is old

        finish_validation.set()

    assert outcome is RotationOutcome.FAILED
    with pool.borrow() as borrowed:
        assert borrowed is old
    assert candidate.close_count == 0
    await pool.aclose()
    assert old.close_count == 1
    assert candidate.close_count == 1


def _streaming_app(
    *,
    pool: LeasePool[Handle],
    release: threading.Event,
    rotate_candidate: Handle | None = None,
    rotate_validate: Any = None,
) -> Starlette:
    @asynccontextmanager
    async def lifespan(app: Starlette) -> AsyncGenerator[dict[str, LeasePool[Handle]], None]:
        try:
            yield {"signer_pool": pool}
        finally:
            await pool.aclose()

    async def health(request: Request) -> JSONResponse:
        return JSONResponse(request.state.signer_pool.health())

    async def sign_once(request: Request) -> JSONResponse:
        async with request.state.signer_pool.borrow() as handle:
            return JSONResponse({"handle": handle.name})

    async def sign(request: Request) -> StreamingResponse:
        async def body() -> AsyncGenerator[bytes, None]:
            async with request.state.signer_pool.borrow() as handle:
                yield f"begin:{handle.name}".encode()
                if request.query_params.get("forever"):
                    await anyio.sleep_forever()
                await anyio.to_thread.run_sync(release.wait, 10)
                yield f"end:{handle.name}".encode()

        return StreamingResponse(body())

    routes = [
        Route("/health", health),
        Route("/sign-once", sign_once),
        Route("/sign", sign),
    ]

    if rotate_candidate is not None and rotate_validate is not None:

        async def rotate_slow(request: Request) -> StreamingResponse:
            async def body() -> AsyncGenerator[bytes, None]:
                yield b"begin-rotation"
                outcome = await pool.rotate(rotate_candidate, validate=rotate_validate)
                yield outcome.value.encode()

            return StreamingResponse(body())

        routes.append(Route("/rotate-slow", rotate_slow))

    return Starlette(
        lifespan=lifespan,
        routes=routes,
    )


def test_streaming_lease_survives_rotation_until_the_last_borrow(test_client_factory: TestClientFactory) -> None:
    old = Handle("old")
    new = Handle("new")
    pool = LeasePool(old)
    release = threading.Event()
    client = test_client_factory(_streaming_app(pool=pool, release=release))

    with client:
        with client.stream("GET", "/sign") as response:
            chunks = response.iter_raw()
            assert next(chunks) == b"begin:old"
            assert client.portal is not None
            outcome = client.portal.call(pool.rotate, new, lambda candidate: candidate.name == "new")
            assert outcome is RotationOutcome.INSTALLED
            assert old.close_count == 0

            release.set()
            assert next(chunks) == b"end:old"
            assert list(chunks) == []

        assert old.close_count == 1

    assert new.close_count == 1


def test_pending_rotation_never_hands_candidate_to_routes(test_client_factory: TestClientFactory) -> None:
    old = Handle("old")
    candidate = Handle("candidate", "/private/rotation/candidate.pem")
    pool = LeasePool(old)
    release = threading.Event()
    validation_started = threading.Event()
    allow_failure = threading.Event()
    client = test_client_factory(_streaming_app(pool=pool, release=release))

    async def validate(handle: Handle) -> bool:
        validation_started.set()
        await anyio.to_thread.run_sync(allow_failure.wait, 10)
        return False

    with client:
        assert client.portal is not None
        rotation = client.portal.start_task_soon(pool.rotate, candidate, validate)
        assert validation_started.wait(10)

        signed = client.get("/sign-once")
        assert signed.json() == {"handle": "old"}
        health = client.get("/health")
        assert health.json() == {"status": "ok", "available": True, "rotation": "pending"}
        assert candidate.path not in health.text

        allow_failure.set()
        assert rotation.result() is RotationOutcome.FAILED

        health = client.get("/health")
        assert health.json() == {"status": "ok", "available": True, "rotation": "failed"}
        assert candidate.path not in health.text
        assert "candidate not approved" not in health.text

        signed = client.get("/sign-once")
        assert signed.json() == {"handle": "old"}
        assert candidate.close_count == 0

    assert old.close_count == 1
    assert candidate.close_count == 1


def test_client_exit_cancels_active_stream_without_double_close(test_client_factory: TestClientFactory) -> None:
    old = Handle("old")
    pool = LeasePool(old)
    release = threading.Event()
    client = test_client_factory(_streaming_app(pool=pool, release=release))

    with client:
        response = client.send(client.build_request("GET", "/sign?forever=1"), stream=True)
        chunks = response.iter_raw()
        assert next(chunks) == b"begin:old"

    assert old.close_count == 1


def test_client_exit_during_candidate_validation_closes_each_handle_once(
    test_client_factory: TestClientFactory,
) -> None:
    old = Handle("old")
    candidate = Handle("candidate", "/private/rotation/candidate.pem")
    pool = LeasePool(old)
    release = threading.Event()
    validation_started = threading.Event()

    async def validate(handle: Handle) -> bool:  # pragma: no cover - interrupted by client exit
        validation_started.set()
        await anyio.sleep_forever()
        return handle.name == "candidate"

    client = test_client_factory(
        _streaming_app(
            pool=pool,
            release=release,
            rotate_candidate=candidate,
            rotate_validate=validate,
        )
    )

    with client:
        response = client.send(client.build_request("GET", "/rotate-slow"), stream=True)
        chunks = response.iter_raw()
        assert next(chunks) == b"begin-rotation"
        assert validation_started.wait(10)
        assert client.get("/sign-once").json() == {"handle": "old"}

    assert old.close_count == 1
    assert candidate.close_count == 1
