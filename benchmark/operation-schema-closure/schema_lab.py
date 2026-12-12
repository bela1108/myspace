"""Serve the generated Litestar schema through one Swagger-UI station explorer."""
from __future__ import annotations

import json
import os
import socket
from dataclasses import dataclass
from pathlib import Path
from random import Random
from typing import Annotated

import uvicorn

from litestar import Litestar, Response, get
from litestar.openapi import OpenAPIConfig
from litestar.params import FromPath, KwargDefinition

LINES = ("/line/east", "/line/west")


def glossary(seed, size):
    rng = Random(seed)
    words = ("bridge", "torque", "bracket", "solder", "draft", "cable", "washer", "anchor", "power")
    return " ".join(f"{rng.choice(words)}-{rng.randrange(10_000):04d}" for _ in range(size))


@dataclass
class Device:
    reading: float
    catalog_note: Annotated[str, KwargDefinition(description=glossary(42, 5000))]


@dataclass
class Counter:
    channel: str
    device: Device
    previous: list[Counter]


@dataclass
class InlineSensor:
    direct: Device
    memo: str


@dataclass
class EastReading:
    payload: Counter | InlineSensor
    east_hz: float


@dataclass
class WestReading:
    payload: Counter | InlineSensor
    west_c: float


@get(LINES[0], operation_id="EastLine", tags=["Lines"])
async def east() -> EastReading:
    return EastReading(Counter("E1", Device(12.5, "origin"), []), 33.3)


@get(LINES[1], operation_id="WestLine", tags=["Lines"])
async def west() -> WestReading:
    return WestReading(InlineSensor(Device(17.5, "origin"), "verified"), 43.7)


def archived(n):
    async def archived_note() -> str:
        return f"archive-{n}"

    return get(f"/archive/{n}", tags=["Archive"], description=glossary(n, 1400))(archived_note)


HTML = """<!doctype html><meta charset="utf-8"><title>Line inspection reference</title>
<link rel="icon" href="data:,"><link rel="stylesheet" href="/vendor/swagger-ui.css">
<nav><button id="east">East line</button><button id="west">West line</button></nav>
<div id="swagger-ui"></div><script src="/vendor/swagger-ui-bundle.js"></script>
<script>
function show(spec) {
  const former = document.querySelector('#swagger-ui');
  const host = document.createElement('div');
  host.id = 'swagger-ui';
  former.replaceWith(host);
  window.stationUI = SwaggerUIBundle({dom_id:'#swagger-ui', spec,
    validatorUrl:null, docExpansion:'full', defaultModelsExpandDepth:-1});
}
const load = async path => {
  const response = await fetch('/reference/openapi.json');
  const spec = await response.json();
  show({...spec, paths:{[path]:spec.paths[path]}});
};
document.querySelector('#east').onclick = () => load('/line/east');
document.querySelector('#west').onclick = () => load('/line/west');
</script>"""


def make_app(custom_routes=lambda get_document: (), html=HTML):
    records = []
    app = None
    vendor_root = Path(os.environ["DS_SWAGGER_DIR"])

    def spec():
        result = app.openapi_schema.to_schema()
        return result

    @get("/", include_in_schema=False)
    async def interface() -> Response:
        return Response(html, media_type="text/html", headers={"cache-control":"no-store"})

    @get("/vendor/{name:str}", include_in_schema=False)
    async def vendor(name: FromPath[str]) -> Response:
        types = {"swagger-ui-bundle.js": "text/javascript", "swagger-ui.css": "text/css"}
        if name not in types:
            return Response(b"", status_code=404)
        return Response((vendor_root / name).read_bytes(), media_type=types[name])

    @get("/fixture-audit", include_in_schema=False)
    async def audit() -> list[dict]:
        return records

    app = Litestar(
        route_handlers=[east, west, *(archived(n) for n in range(24)), interface, vendor, audit, *custom_routes(spec)],
        openapi_config=OpenAPIConfig(title="Line inspection reference", version="1.0", path="/reference"),
    )

    async def observed(scope, receive, send):
        async def collect(message):
            path = scope.get("path","")
            if message["type"] == "http.response.body" and (
                path.endswith("openapi.json") or path.startswith("/spec-part/")
            ):
                records.append({"path":path, "bytes":len(message.get("body",b""))})
            await send(message)
        return await app(scope, receive, collect)

    return observed


def serve(app):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    server = uvicorn.Server(uvicorn.Config(app, log_level="error", lifespan="on"))
    print(json.dumps({"url":f"http://127.0.0.1:{listener.getsockname()[1]}"}), flush=True)
    server.run(sockets=[listener])


if __name__ == "__main__":
    serve(make_app())
