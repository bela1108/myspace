
Starlette applications can register a lifespan handler for dealing with
code that needs to run before the application starts up, or when the application
is shutting down.

```python
import contextlib

from starlette.applications import Starlette


@contextlib.asynccontextmanager
async def lifespan(app):
    async with some_async_resource():
        print("Run at startup!")
        yield
        print("Run on shutdown!")


routes = [
    ...
]

app = Starlette(routes=routes, lifespan=lifespan)
```

Starlette will not start serving any incoming requests until the lifespan has been run.

The lifespan teardown will run once all connections have been closed, and
any in-process background tasks have completed.

Consider using [`anyio.create_task_group()`](https://anyio.readthedocs.io/en/stable/tasks.html)
for managing asynchronous tasks.

## Lifespan State

The lifespan has the concept of `state`, which is a dictionary that
can be used to share the objects between the lifespan, and the requests.

```python
import contextlib
from typing import AsyncIterator, TypedDict

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import PlainTextResponse
from starlette.routing import Route


class State(TypedDict):
    http_client: httpx.AsyncClient


@contextlib.asynccontextmanager
async def lifespan(app: Starlette) -> AsyncIterator[State]:
    async with httpx.AsyncClient() as client:
        yield {"http_client": client}


async def homepage(request: Request) -> PlainTextResponse:
    client = request.state.http_client
    response = await client.get("https://www.example.com")
    return PlainTextResponse(response.text)


app = Starlette(
    lifespan=lifespan,
    routes=[Route("/", homepage)]
)
```

The `state` received on the requests is a **shallow** copy of the state received on the
lifespan handler.

### Leasing a shared handle

A shared resource is often safer to model as an installed handle that requests borrow for the
duration of their work. `LeasePool` owns that handle, records every borrow, and closes a retired
handle exactly once after its last borrower has finished. A route can therefore keep a lease open
for a streaming response without blocking a rotation or allowing the old handle to close early.

```python
import contextlib
from collections.abc import AsyncIterator

from starlette.applications import Starlette
from starlette.lease import LeasePool
from starlette.requests import Request
from starlette.responses import JSONResponse, StreamingResponse
from starlette.routing import Route


class SigningHandle:
    def __init__(self, name: str, key_path: str) -> None:
        self.name = name
        self.key_path = key_path

    def close(self) -> None:
        ...


@contextlib.asynccontextmanager
async def lifespan(app: Starlette) -> AsyncIterator[dict[str, LeasePool[SigningHandle]]]:
    pool = LeasePool(SigningHandle("current", "/run/keys/current.pem"))
    try:
        yield {"signer_pool": pool}
    finally:
        await pool.aclose()


async def sign(request: Request) -> StreamingResponse:
    async def body() -> AsyncIterator[bytes]:
        async with request.state["signer_pool"].borrow() as handle:
            yield handle.name.encode()

    return StreamingResponse(body())


async def health(request: Request) -> JSONResponse:
    return JSONResponse(request.state["signer_pool"].health())


app = Starlette(lifespan=lifespan, routes=[Route("/sign", sign), Route("/health", health)])
```

Candidate handles are validated in a private pending slot. Requests that arrive while validation
is in progress continue to borrow the currently approved handle. A rejected candidate is retained
in `LeasePool.failed_candidates` for operator investigation, but it is never installed and its
private paths are not included in the public health summary.

```python
from pathlib import Path

from starlette.lease import RotationOutcome


def can_open(path: str) -> bool:
    return Path(path).is_file()


async def rotate(pool: LeasePool[SigningHandle], candidate: SigningHandle) -> None:
    outcome = await pool.rotate(candidate, validate=lambda handle: can_open(handle.key_path))
    if outcome is not RotationOutcome.INSTALLED:
        # Report the safe outcome, not the candidate's location or validation error.
        ...
```

## Accessing State

The state can be accessed using either attribute-style or dictionary-style syntax.

The dictionary-style syntax was introduced in Starlette 0.52.0 (January 2026), with the idea of
improving type safety when using the lifespan state, given that `Request` became a generic over
the state type.

```python
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import TypedDict

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import PlainTextResponse
from starlette.routing import Route


class State(TypedDict):
    http_client: httpx.AsyncClient


@asynccontextmanager
async def lifespan(app: Starlette) -> AsyncIterator[State]:
    async with httpx.AsyncClient() as client:
        yield {"http_client": client}


async def homepage(request: Request[State]) -> PlainTextResponse:
    client = request.state["http_client"]

    reveal_type(client)  # Revealed type is 'httpx.AsyncClient'

    response = await client.get("https://www.example.com")
    return PlainTextResponse(response.text)

app = Starlette(lifespan=lifespan, routes=[Route("/", homepage)])
```

This also works with WebSockets:

```python
async def websocket_endpoint(websocket: WebSocket[State]) -> None:
    await websocket.accept()
    client = websocket.state["http_client"]
    response = await client.get("https://www.example.com")
    await websocket.send_text(response.text)
    await websocket.close()


app = Starlette(lifespan=lifespan, routes=[WebSocketRoute("/ws", websocket_endpoint)])
```

!!! note
    There were many attempts to make this work with attribute-style access instead of
    dictionary-style access, but none were satisfactory, given they would have been
    breaking changes, or there were typing limitations.

    For more details, see:

    - [@Kludex/starlette#issues/3005](https://github.com/Kludex/starlette/issues/3005)
    - [@python/typing#discussions/1457](https://github.com/python/typing/discussions/1457)
    - [@Kludex/starlette#pull/3036](https://github.com/Kludex/starlette/pull/3036)

## Running lifespan in tests

You should use `TestClient` as a context manager, to ensure that the lifespan is called.

```python
from example import app
from starlette.testclient import TestClient


def test_homepage():
    with TestClient(app) as client:
        # Application's lifespan is called on entering the block.
        response = client.get("/")
        assert response.status_code == 200

    # And the lifespan's teardown is run when exiting the block.
```
