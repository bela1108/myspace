from __future__ import annotations

import asyncio
import json
from pathlib import Path
from random import Random
import socket
from string import ascii_letters

from aiohttp import web


HERE = Path(__file__).resolve().parent
DIST = HERE / "dist"
VIEWER = json.loads((DIST / ".vite" / "manifest.json").read_text())["viewer.js"]["file"]
ROW_RANDOM = Random(47)
ROWS = [
    (f"Guide row {index:02}", "".join(ROW_RANDOM.choices(ascii_letters, k=2300)))
    for index in range(40)
]
CALIBRATED_ROWS = [
    (f"Verified guide row {index:02}", "".join(ROW_RANDOM.choices(ascii_letters, k=2300)))
    for index in range(36)
]
GRID = "print-guide-a3"
CALIBRATED_GRID = "print-guide-a4"
revision = 1
calibrated = False


async def board(request):
    return web.Response(
        content_type="text/html",
        text=f"""<!doctype html>
<html><head>
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta charset="utf-8">
<style>
body {{font: 17px system-ui; padding-block: 50px; max-width: 720px; margin:auto}}
header {{position: sticky; top:0; background:white; min-height:110px; }}
textarea {{display:block; width: 75%;}}
section p {{min-height: 55px; border-bottom: 1px solid #ccc;}}
[data-current] {{background:#def;}}
</style>
<title>Press guide</title>
</head><body>
<header>
<label for=memo>Proof note</label><textarea id=memo autocomplete=off></textarea>
<a id=detail href=/detail>Open calibration sheet</a>
<strong id=revision>Loading</strong>
</header>
<section id=rows></section>
<script type=module src="/built/{VIEWER}"></script>
</body></html>""",
    )


async def detail(request):
    return web.Response(
        content_type="text/html",
        text="""<!doctype html><meta charset=utf-8><title>Calibration sheet</title>
<h1>Calibration sheet</h1>
<button type=button id=advance>Mark next row</button>
<button type=button id=calibrate>Install calibrated guide</button>
<output id=result></output>
<script>
  async function apply(event) {
    const revisionPath = event.target.id === 'calibrate' ? '/advance?replace=1' : '/advance';
    const response = await fetch(revisionPath, {method:'POST'});
    const update = await response.json();
    document.getElementById('result').textContent = update.revision;
  }
  document.getElementById('advance').addEventListener('click', apply);
  document.getElementById('calibrate').addEventListener('click', apply);
</script>""",
    )


async def advance(request):
    global revision, calibrated
    if request.query.get("replace") == "1":
        calibrated = True
    revision += 1
    return web.json_response({"revision": revision})


async def feed(request):
    stream = web.WebSocketResponse()
    await stream.prepare(request)
    data = CALIBRATED_ROWS if calibrated else ROWS
    basis = CALIBRATED_GRID if calibrated else GRID
    state = {"revision": revision, "current": revision % len(data)}
    state.update({"grid": basis, "rows": data})
    await stream.send_json(state)
    async for _ in stream:
        pass
    return stream


async def run():
    app = web.Application()
    app.add_routes([
        web.get("/board", board), web.get("/detail", detail),
        web.post("/advance", advance), web.get("/feed", feed),
        web.static("/built", DIST),
    ])
    with socket.create_server(("127.0.0.1", 0)) as listener:
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.SockSite(runner, listener)
        await site.start()
        print(json.dumps({"port": listener.getsockname()[1]}), flush=True)
        await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(run())
