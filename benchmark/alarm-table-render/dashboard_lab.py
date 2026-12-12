"""Litestar EventSource browser dashboard with typed reading and alarm events."""
import asyncio
import json
import os
import socket
import subprocess
import time
from pathlib import Path
from tempfile import TemporaryDirectory

import uvicorn

from litestar import Litestar, Response, get
from litestar.params import FromPath
from litestar.response import ServerSentEvent
from litestar.response.sse import ServerSentEventMessage

CHANNELS = 12
PHASES = 4
ROWS_PER_PHASE = 700
CLIENT = """const body = document.querySelector("tbody");
const rows = new Map();
for (let i = 0; i < 12; i++) {
  const tr = document.createElement("tr");
  tr.innerHTML = `<th>Channel ${i}</th><td><span class="reading">0</span><i class="mark"></i></td>`;
  body.append(tr);
  rows.set(i, tr);
}

const stats = window.stats = {callbacks: 0, seals: [], first: null, finished: false};
const snapshot = () => [...rows.values()].map(row => Number(row.querySelector(".reading").textContent));

function draw(values) {
  const changed = [];
  for (const [id, amount] of values) {
    const row = rows.get(id);
    const reading = row.querySelector(".reading");
    reading.textContent = amount;
    changed.push([row.querySelector(".mark"), reading]);
  }
  const offsets = changed.map(([, reading]) => reading.getBoundingClientRect().width);
  changed.forEach(([marker], i) => marker.style.transform = `translateX(${offsets[i] + 6}px)`);
  if (stats.first === null && snapshot()[0] === 7) {
    requestAnimationFrame(() => {
      if (stats.first === null && snapshot()[0] === 7) stats.first = Date.now();
    });
  }
}
const stream = new EventSource("/measurements");
stream.addEventListener("readings", event => {
  stats.callbacks++;
  draw(JSON.parse(event.data));
});
stream.addEventListener("seal", event => {
  stats.callbacks++;
  const phase = Number(event.data);
  stats.seals.push([phase, snapshot()]);
  document.querySelector("output").textContent = "Alarm phase " + phase;
});
stream.addEventListener("finish", () => {
  stats.callbacks++;
  stats.final = snapshot();
  stats.finished = true;
  stream.close();
});"""


def build(root, client):
    (root / "instrument.js").write_text(client)
    config = {"build": {"manifest": "manifest.json", "outDir": "published",
                        "rollupOptions": {"input": "instrument.js"}}}
    (root / "vite.config.mjs").write_text("export default " + json.dumps(config))
    subprocess.run(["node", os.environ["DS_VITE_BIN"], "build", "--logLevel", "error"],
                   cwd=root, check=True, stdout=subprocess.DEVNULL)
    output = root / "published"
    return output / json.loads((output / "manifest.json").read_text())["instrument.js"]["file"]


async def source(audit):
    yield "readings", [(0, 7)]
    await asyncio.sleep(0.42)
    audit["second_window"] = time.time_ns() // 1_000_000
    states = [7, *[0] * (CHANNELS - 1)]
    for phase in range(1, PHASES + 1):
        for index in range(ROWS_PER_PHASE):
            channel = index % CHANNELS
            amount = phase * 10_000 + index * 3
            states[channel] = amount
            yield "readings", [(channel, amount)]
        audit["expected_seals"].append([phase, states.copy()])
        yield "seal", phase
        await asyncio.sleep(0.025)
    yield "finish", None


async def direct(events):
    async for event in events:
        yield event


def fixture(root, aggregator=direct, client=CLIENT):
    asset = build(root, client)
    audits = []

    @get("/", media_type="text/html")
    async def index() -> str:
        return (
            '<!doctype html><meta charset="utf-8"><title>Pressure bench</title><link rel="icon" href="data:,">'
            '<style>td{position:relative;width:180px} td i{position:absolute;left:0;background:#486edd;'
            'width:7px;height:7px;margin-top:6px}.reading{font:16px serif}</style>'
            f'<script type="module" src="/published/{asset.name}"></script>'
            '<h1>Pressure bench</h1><output role="status">Waiting</output><table><tbody></tbody></table>'
        )

    @get("/published/{name:str}")
    async def bundle(name: FromPath[str]) -> Response:
        if name != asset.name:
            return Response(b"", status_code=404)
        return Response(asset.read_bytes(), media_type="text/javascript")

    @get("/measurements")
    async def measurements() -> ServerSentEvent:
        audit = {"expected_seals": [], "second_window": None, "event_counts": {}, "bytes": 0}
        audits.append(audit)

        async def messages():
            async for kind, data in aggregator(source(audit)):
                packet = ServerSentEventMessage(event=kind, data=json.dumps(data, separators=(",", ":")))
                audit["event_counts"][kind] = audit["event_counts"].get(kind, 0) + 1
                audit["bytes"] += len(packet.encode())
                yield packet
        return ServerSentEvent(messages())

    @get("/audit")
    async def report() -> dict:
        return audits[-1] if audits else {}

    return Litestar(route_handlers=[index, bundle, measurements, report], openapi_config=None)


def serve(app):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    server = uvicorn.Server(uvicorn.Config(app, log_level="error", lifespan="on"))
    print(json.dumps({"url": f"http://127.0.0.1:{listener.getsockname()[1]}"}), flush=True)
    server.run(sockets=[listener])


if __name__ == "__main__":
    with TemporaryDirectory() as temp:
        serve(fixture(Path(temp)))
