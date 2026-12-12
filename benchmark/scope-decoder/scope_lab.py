"""Local Litestar WebSocket fixture with two negotiated instrument formats."""
import asyncio
import json
import os
import random
import socket
import struct
import subprocess
import time
from pathlib import Path
from tempfile import TemporaryDirectory

import uvicorn

from litestar import Litestar, Response, WebSocket, get, websocket
from litestar.params import FromPath

BINARY = "scope.binary"
TEXT = "scope.text"
rng = random.Random(419)
FACTORS = [rng.randrange(200, 640_000) for _ in range(8192)]
CLIENT = """import {decode} from "./decoder.js";

const scenarios = {
  legacy: ["legacy-a"],
  mixed: ["packed-a", "legacy-b"],
  binary: ["packed-a", "packed-b"]
};
const scenario = new URL(location.href).searchParams.get("case") || "legacy";
const details = window.scopes = {};
for (const name of scenarios[scenario]) {
  const pane = document.createElement("section");
  const table = document.createElement("ol");
  const title = document.createElement("h2");
  title.textContent = name;
  pane.append(title, table);
  document.querySelector("main").append(pane);
  const status = details[name] = {protocol: null, decoded: [], visible: false};
  const connection = new WebSocket("/channels/" + name, ["scope.binary", "scope.text"]);
  connection.binaryType = "arraybuffer";
  connection.addEventListener("open", () => { status.protocol = connection.protocol; });
  connection.addEventListener("message", event => {
    const frame = typeof event.data === "string" ? JSON.parse(event.data) : decode(event.data);
    status.decoded.push(frame);
    const item = document.createElement("li");
    item.textContent = "Reading " + frame.seq + ": " + frame.value;
    table.append(item);
    if (frame.end) status.visible = true;
  });
  connection.addEventListener("close", () => { status.closed = true; });
}"""


def build(root, client):
    (root / "entry.js").write_text(client)
    suffix = """
export function decode(bytes) {
  const input = new DataView(bytes);
  const seq = input.getUint16(0, true);
  const code = input.getUint16(2, true);
  return {seq, value: input.getInt32(4, true) * FACTORS[code], end: input.getUint8(8) === 1};
}
"""
    (root / "decoder.js").write_text(f"const FACTORS={json.dumps(FACTORS, separators=(',', ':'))};" + suffix)
    config = {"build": {"manifest": "manifest.json", "outDir": "published",
                        "rollupOptions": {"input": "entry.js"}}}
    (root / "vite.config.mjs").write_text("export default " + json.dumps(config))
    subprocess.run(["node", os.environ["DS_VITE_BIN"], "build", "--logLevel", "error"],
                   cwd=root, check=True, stdout=subprocess.DEVNULL)
    output = root / "published"
    bundle = json.loads((output / "manifest.json").read_text())
    return output, bundle["entry.js"]["file"]


def encoded(name):
    salt = sum(name.encode())
    for seq in range(1, 6):
        code = (salt * seq * 31) % len(FACTORS)
        raw = (-1 if seq % 2 else 1) * (seq * 13 + salt)
        yield (seq, code, raw, seq == 5)


def fixture(root, client=CLIENT):
    folder, entry = build(root, client)
    audit = {"assets": [], "streams": []}

    @get("/", media_type="text/html")
    async def index() -> str:
        return (
            '<!doctype html><meta charset="utf-8"><title>Instrument scopes</title>'
            '<link rel="icon" href="data:,"><h1>Instrument scopes</h1><main></main>'
            f'<script type="module" src="/published/{entry}"></script>'
        )

    @get("/published/assets/{name:str}")
    async def bundle(name: FromPath[str]) -> Response:
        # Same hashed paths as the Vite manifest.
        if "/" in name or not name.endswith(".js"):
            return Response(b"", status_code=404)
        asset = folder / "assets" / name
        if not asset.is_file():
            return Response(b"", status_code=404)
        if name.startswith("decoder-"):
            await asyncio.sleep(0.24)
        data = asset.read_bytes()
        audit["assets"].append({"name": name, "bytes": len(data), "at": time.time_ns() // 1_000_000})
        return Response(data, media_type="text/javascript")

    @websocket("/channels/{name:str}")
    async def stream(connection: WebSocket, name: FromPath[str]) -> None:
        offered = connection.scope["subprotocols"]
        selected = BINARY if name.startswith("packed") and BINARY in offered else TEXT
        await connection.accept(subprotocols=selected)
        record = {"name": name, "selected": selected, "offered": offered, "at": time.time_ns() // 1_000_000,
                  "expected": []}
        audit["streams"].append(record)
        for seq, code, raw, last in encoded(name):
            expected = {"seq": seq, "value": raw * FACTORS[code], "end": last}
            record["expected"].append(expected)
            if selected == BINARY:
                await connection.send_bytes(struct.pack("<HHiB", seq, code, raw, last))
            else:
                await connection.send_json(expected)
        await connection.close()

    @get("/audit")
    async def report() -> dict:
        return audit

    return Litestar(route_handlers=[index, bundle, stream, report], openapi_config=None)


def serve(app):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    server = uvicorn.Server(uvicorn.Config(app, log_level="error", ws="wsproto", lifespan="on"))
    print(json.dumps({"url": f"http://127.0.0.1:{listener.getsockname()[1]}"}), flush=True)
    server.run(sockets=[listener])


if __name__ == "__main__":
    with TemporaryDirectory() as temp:
        serve(fixture(Path(temp)))
