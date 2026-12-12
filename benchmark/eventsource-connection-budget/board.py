from __future__ import annotations

import asyncio
import json
from pathlib import Path
import socket

from aiohttp import web


HERE = Path(__file__).resolve().parent
DIST = HERE / "dist"
ENTRY = json.loads((DIST / ".vite" / "manifest.json").read_text())["board.js"]["file"]
CHANNELS = ("north", "south", "intake", "return", "dry", "wet")
STATE = {"events": [], "released": False, "active": 0, "highWater": 0}


async def home(request):
    fields = "".join(
        f'<dt>{channel.title()}</dt><dd id="{channel}" data-channel="{channel}">Waiting</dd>'
        for channel in CHANNELS
    )
    return web.Response(content_type="text/html", text=f"""<!doctype html>
<meta charset=utf-8><title>Extrusion line</title><body>
<h1>Cross-check indicators</h1><dl>{fields}</dl>
<button id=inspect>Read calibration card</button><output id=calibration></output>
<script type=module src="/compiled/{ENTRY}"></script></body>""")


async def channel(request):
    choice = request.match_info["channel"]
    if choice not in (*CHANNELS,"all"):
        raise web.HTTPNotFound

    STATE["active"] += 1
    STATE["highWater"] = max(STATE["active"], STATE["highWater"])
    STATE["events"].append({"path":request.path, "before":not STATE["released"]})
    response = web.StreamResponse(headers={
        "Content-Type":"text/event-stream",
        "Cache-Control":"no-store",
    })
    subscribers = CHANNELS if choice == "all" else (choice,)

    async def publish(marker):
        for index,name in enumerate(CHANNELS):
            if name in subscribers:
                body=json.dumps({"channel":name,"reading":f"{name.upper()} {marker} {310+index}"})
                await response.write(f"event: reading\ndata: {body}\n\n".encode())

    try:
        await response.prepare(request)
        await publish("READY")
        await asyncio.wait_for(request.app["gate"].wait(), timeout=7)
        await publish("VERIFIED")
        await response.write(b'event: complete\ndata: true\n\n')
        await response.write_eof()
        return response
    finally:
        STATE["active"] -= 1


async def calibration(request):
    STATE["events"].append({"path":request.path, "before":not STATE["released"]})
    return web.json_response({"label":"Station C points verified"})


async def traces(request):
    return web.json_response(STATE)


async def release(request):
    STATE["released"] = True
    request.app["gate"].set()
    return web.Response(status=204)


async def run():
    app = web.Application()
    app["gate"] = asyncio.Event()
    app.add_routes([
        web.get("/", home), web.get("/channel/{channel}", channel),
        web.get("/calibration", calibration),
        web.get("/traces", traces), web.post("/release", release),
        web.static("/compiled", DIST),
    ])
    with socket.create_server(("127.0.0.1", 0)) as listener:
        runner=web.AppRunner(app)
        await runner.setup()
        await web.SockSite(runner,listener).start()
        print(json.dumps({"port":listener.getsockname()[1]}),flush=True)
        await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(run())
