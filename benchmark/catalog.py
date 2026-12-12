"""Local Litestar OpenAPI document build and browser fixture."""
import asyncio
import json
import os
import random
import socket
import time
from contextlib import AsyncExitStack
from dataclasses import dataclass
from pathlib import Path

import uvicorn

from litestar import Litestar, Request, Response, get
from litestar.openapi import OpenAPIConfig
from litestar.openapi.plugins import JsonRenderPlugin, RedocRenderPlugin, SwaggerRenderPlugin
from litestar.openapi.spec import Server

ASSETS = {
    "/vendor/swagger-ui-bundle.js": ("swagger/swagger-ui-bundle.js", "text/javascript"),
    "/vendor/swagger-ui-standalone-preset.js": ("swagger/swagger-ui-standalone-preset.js", "text/javascript"),
    "/vendor/swagger-ui.css": ("swagger/swagger-ui.css", "text/css"),
    "/vendor/redoc.standalone.js": ("redoc/bundles/redoc.standalone.js", "text/javascript"),
}
MOUNTS = {"/ops/thermal": (36, "Thermal Archive"), "/field/calibration": (2, "Calibration Quick Reference")}
FAVICON = '<link rel="icon" href="data:,">'


@dataclass
class Reading:
    station: str
    degrees: float
    units: str


def operation(index, count):
    rng = random.Random(index)
    placeholders = [
        "calibrated baseline", "air intake", "night shift", "trace recorder",
        "preflight sequence", "subfloor manifold", "west stack", "sensor isolation",
        "vent return", "alarm receipt", "sealed reference", "measurement chamber",
    ]
    terms = rng.choices(placeholders, k=850 if count > 2 else 10)

    async def handle() -> Reading:
        return Reading(f"S-{index:02}", 24.7, "°C")

    return get(
        f"/readings/station-{index:02}", operation_id=f"Station{index:02}",
        summary=f"Station {index:02} calibration",
        description=f"A station calibration control. " + " / ".join(terms) + f". END-STATION-{index:02}.",
        tags=["Samples"],
    )(handle)


def make_catalog(prefix, count, title, configure=lambda **kwargs: None):
    options = {
        "swagger": {
            "js_url": "/vendor/swagger-ui-bundle.js",
            "css_url": "/vendor/swagger-ui.css",
            "standalone_preset_js_url": "/vendor/swagger-ui-standalone-preset.js",
            "favicon": FAVICON, "path": ("/swagger", "/explorer"),
        },
        "redoc": {
            "js_url": "/vendor/redoc.standalone.js", "google_fonts": False,
            "favicon": FAVICON, "path": ("/redoc", "/manual"),
        },
    }
    plugins = configure(prefix=prefix, count=count, options=options)
    if plugins is None:
        plugins = (
            SwaggerRenderPlugin(**options["swagger"]), RedocRenderPlugin(**options["redoc"]),
            JsonRenderPlugin(),
        )
    return Litestar(
        route_handlers=[operation(index, count) for index in range(1, count + 1)],
        openapi_config=OpenAPIConfig(
            title=title, version="1.0", path="/reference", render_plugins=plugins,
            servers=[Server(url=prefix)],
        ),
    )


def fixture(configure=lambda **kwargs: None, cache_schema=False):
    assets_root = Path(os.environ["DS_DOCS_ASSETS"])
    audit = []
    catalogs = {p: make_catalog(p, *definition, configure=configure) for p, definition in MOUNTS.items()}

    async def run(scope, receive, send):
        if scope["type"] == "lifespan":
            async with AsyncExitStack() as lifespans:
                await receive()
                for app in catalogs.values():
                    await lifespans.enter_async_context(app.lifespan())
                await send({"type": "lifespan.startup.complete"})
                await receive()
            await send({"type": "lifespan.shutdown.complete"})
            return
        if scope["type"] != "http":
            return
        path = scope["path"]
        started = time.time_ns() / 1_000_000

        async def observed(message):
            kind = message["type"]
            if kind == "http.response.start":
                message["headers"] = list(message["headers"])
                if path.endswith(("/swagger", "/redoc", "/manual", "/explorer")):
                    message["headers"].append((b"cache-control", b"no-store"))
                if cache_schema and path.endswith("/openapi.json"):
                    message["headers"].append((b"cache-control", b"public, max-age=120"))
            if kind == "http.response.body":
                audit.append({"path": path, "started": started, "bytes": len(message.get("body", b""))})
            await send(message)

        if path == "/audit":
            response = Response(content={"requests": audit}, headers={"cache-control": "no-store"})
            await response.to_asgi_response(Request(scope, receive=receive))(scope, receive, send)
            return
        if path in ASSETS:
            file, typ = ASSETS[path]
            await asyncio.sleep(0.28)
            response = Response(content=(assets_root / file).read_bytes(), media_type=typ,
                                headers={"cache-control": "public, max-age=600"})
            await response.to_asgi_response(Request(scope, receive=receive))(scope, receive, observed)
            return
        for prefix, app in catalogs.items():
            if path == prefix or path.startswith(prefix + "/"):
                if path.endswith("/openapi.json"):
                    await asyncio.sleep(0.21)
                await app({**scope, "root_path": prefix}, receive, observed)
                return
        response = Response(content=b"", status_code=404)
        await response.to_asgi_response(Request(scope, receive=receive))(scope, receive, send)

    return run


def serve(app):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    server = uvicorn.Server(uvicorn.Config(app, log_level="error", lifespan="on"))
    print(json.dumps({"url": f"http://127.0.0.1:{listener.getsockname()[1]}"}), flush=True)
    server.run(sockets=[listener])


if __name__ == "__main__":
    serve(fixture())
