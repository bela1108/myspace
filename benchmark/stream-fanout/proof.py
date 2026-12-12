from __future__ import annotations

import asyncio
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import socket

from starlette.applications import Starlette
from starlette.responses import HTMLResponse, StreamingResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
import uvicorn


HERE = Path(__file__).resolve().parent
DIST = HERE / "dist"
ENTRY = json.loads((DIST / ".vite" / "manifest.json").read_text())["proof.js"]["file"]
SIZE = 64 * 1024
COUNT = 56


async def home(request):
    return HTMLResponse(f"""<!doctype html><meta charset=utf-8>
<title>Workshop reference set</title><body>
<h1>Workshop reference set</h1>
<button id=start>Read references</button>
<p>Previewed <output id=preview>0</output></p>
<p>Saved <output id=archive>0</output></p>
<script type=module src="/built/{ENTRY}"></script></body>""")


def frame(index):
    header = index.to_bytes(4,"big")
    return header + Random(index).randbytes(SIZE - 4)


async def feed(request):
    async def chunks():
        for index in range(COUNT):
            yield frame(index)
            await asyncio.sleep(0)

    return StreamingResponse(chunks(),media_type="application/octet-stream",
                             headers={"Cache-Control":"no-store"})


app = Starlette(routes=[
    Route("/", home), Route("/feed", feed),
    Mount("/built", app=StaticFiles(directory=DIST)),
])


if __name__ == "__main__":
    with socket.create_server(("127.0.0.1", 0)) as listener:
        print(json.dumps({"port":listener.getsockname()[1],"expected":[sha256(frame(index)).hexdigest() for index in range(COUNT)]}),flush=True)
        uvicorn.Server(uvicorn.Config(app,log_level="error")).run(sockets=[listener])
