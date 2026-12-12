from __future__ import annotations

import asyncio
import json
from pathlib import Path
import socket

from starlette.applications import Starlette
from starlette.responses import HTMLResponse, JSONResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
import uvicorn


HERE = Path(__file__).resolve().parent
DIST = HERE / "dist"
ENTRY = json.loads((DIST / ".vite" / "manifest.json").read_text())["desk.js"]["file"]
PLAN = {"generation":1, "north":"Original north", "south":"Original south", "review":"Draft"}
CALLS = []
RECEIPTS = set()


async def home(request):
    return HTMLResponse(f"""<!doctype html><meta charset=utf-8><title>Packing review</title>
<body><h1>Packing review</h1>
<label>North lane <textarea id=north></textarea></label>
<label>South lane <textarea id=south></textarea></label>
<output id=review></output>
<button id=sync>Sync pending edits</button><output id=status>Loading</output>
<script type=module src="/built/{ENTRY}"></script></body>""")


async def snapshot(request):
    return JSONResponse(PLAN, headers={"Cache-Control":"no-store"})


async def review(request):
    PLAN.update(review="Counter-signed", generation=PLAN["generation"]+1)
    return JSONResponse(PLAN)


async def sync(request):
    incoming = await request.json()
    operations = incoming["operations"]
    lookup = tuple(sorted(operation["id"] for operation in operations))
    entry = {
        "generation": incoming["generation"],
        "fields": [operation["field"] for operation in operations],
        "status": 0,
        "replayed": False,
    }
    CALLS.append(entry)
    await asyncio.sleep(0.13)
    if lookup in RECEIPTS:
        entry.update(status=200, replayed=True)
        return JSONResponse(PLAN)
    if incoming["generation"] != PLAN["generation"]:
        entry["status"] = 409
        return JSONResponse({"error": "New edition of plan"}, status_code=409)
    for operation in operations:
        PLAN[operation["field"]] = operation["text"]
    PLAN["generation"] += 1
    RECEIPTS.add(lookup)
    entry["status"] = 200
    return JSONResponse(PLAN)


async def trace(request):
    return JSONResponse({"calls": CALLS, "plan": PLAN})


app = Starlette(routes=[
    Route("/", home),
    Route("/snapshot", snapshot),
    Route("/review", review, methods=["POST"]),
    Route("/sync", sync, methods=["POST"]),
    Route("/trace", trace),
    Mount("/built", app=StaticFiles(directory=DIST)),
])


if __name__=="__main__":
    with socket.create_server(("127.0.0.1",0)) as listener:
        print(json.dumps({"port":listener.getsockname()[1]}),flush=True)
        uvicorn.Server(uvicorn.Config(app,log_level="error")).run(sockets=[listener])
