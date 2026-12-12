"""Controlled Starlette streaming fixture using a real Vite entry chunk."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
import socket
import time

from starlette.applications import Starlette
from starlette.middleware.gzip import GZipMiddleware
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
import uvicorn


DIST = Path(__file__).with_name("dist")
MANIFEST = json.loads((DIST / ".vite" / "manifest.json").read_text())
CHUNK = f"/assets/{MANIFEST['signal.js']['file']}"
PREFIX = (
    '<!doctype html><meta charset="utf-8"><title>Calibration session</title>'
    '<meta name="viewport" content="width=device-width">'
    '<style>main{font:20px sans-serif}ul{min-height:40px}</style>'
    f'<script type="module" src="{CHUNK}?id={{id}}"></script>'
    '<main><h1 id="status">Calibration session</h1><ul>'
)
BODY = [
    f'<li data-row="{idx}">Chamber observation {idx}: baseline correlation and drift evidence retained.</li>'.encode()
    for idx in range(1800)
]
SUFFIX = b'</ul><p id="complete">All 1800 readings complete</p></main>'
PROBE_EVENTS = {}


async def stream(request):
    key = request.query_params["id"]
    assert key.isdigit()
    events = PROBE_EVENTS.setdefault(key, {})
    prefix = PREFIX.replace("{id}", key).encode()

    async def parts():
        events["first_at"] = time.monotonic()
        yield prefix
        await asyncio.sleep(0.32)
        events["second_at"] = time.monotonic()
        step = 1
        for index in range(0, 900, step):
            yield b"".join(BODY[index:index + step])
        await asyncio.sleep(0.32)
        events["third_at"] = time.monotonic()
        for index in range(900, 1800, step):
            yield b"".join(BODY[index:index + step])
        yield SUFFIX

    headers = {"Cache-Control": "no-store"}
    return StreamingResponse(parts(), media_type="text/html", headers=headers)


async def observations(request):
    return JSONResponse(PROBE_EVENTS[request.path_params["key"]])

async def midpoint(request):
    PROBE_EVENTS[request.path_params["key"]].setdefault("midpoint_at", time.monotonic())
    return Response(status_code=204)


app = Starlette(
    routes=[
        Route("/render/gzip", stream),
        Route("/observations/{key}", observations),
        Route("/midpoint/{key}", midpoint, methods=["POST"]),
        Mount("/assets", app=StaticFiles(directory=DIST)),
    ]
)
middleware = GZipMiddleware(app, minimum_size=500, compresslevel=6)


async def dispatch(scope, receive, send):
    if scope["type"] == "http":
        if scope["path"] == CHUNK:
            key = scope["query_string"].removeprefix(b"id=").decode()
            PROBE_EVENTS[key]["entry_at"] = time.monotonic()
        if scope["path"] == "/render/gzip":
            return await middleware(scope, receive, send)
    return await app(scope, receive, send)


if __name__ == "__main__":
    with socket.create_server(("127.0.0.1", 0)) as listener:
        print(json.dumps({"port": listener.getsockname()[1], "entry": CHUNK}), flush=True)
        uvicorn.Server(uvicorn.Config(dispatch, log_level="warning", lifespan="off")).run(sockets=[listener])
