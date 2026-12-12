from __future__ import annotations

import asyncio
import json
from pathlib import Path
import socket
from tempfile import TemporaryDirectory

from aiohttp import web

from module import generate


HERE=Path(__file__).resolve().parent
DIST=HERE/"dist"
ENTRY=json.loads((DIST/".vite"/"manifest.json").read_text())["board.js"]["file"]
PLAN=[[21,46,67],[56,22,84],[65,81,18]]
NAMES=["North","South","Center"]
CALLS=[]
WORK=TemporaryDirectory(prefix="lane-calibration-module-")
FILE=Path(WORK.name)/"calibration.wasm"
binary,table=generate()
FILE.write_bytes(binary)
EXPECTED=[[sum(table[index] for index in lane[:stop+1]) for stop in range(len(lane))] for lane in PLAN]


async def home(request):
    config=json.dumps({"plan":PLAN,"names":NAMES})
    return web.Response(content_type="text/html",text=f"""<!doctype html>
<meta charset=utf-8><title>Tally lanes</title><h1>Tally lanes</h1>
<button id=run>Check lane arithmetic</button><ol id=results></ol>
<script type=application/json id=config>{config}</script>
<script type=module src="/built/{ENTRY}"></script>""")


async def module(request):
    CALLS.append(len(binary))
    return web.FileResponse(FILE,headers={"Content-Type":"application/wasm","Cache-Control":"no-store"})


async def traces(request):
    return web.json_response({"calls":CALLS,"expected":EXPECTED})


async def run():
    app=web.Application()
    app.add_routes([web.get("/",home),web.get("/calibration.wasm",module),
                    web.get("/traces",traces),web.static("/built",DIST)])
    with socket.create_server(("127.0.0.1",0)) as listener:
        runner=web.AppRunner(app)
        await runner.setup()
        await web.SockSite(runner,listener).start()
        print(json.dumps({"port":listener.getsockname()[1]}),flush=True)
        await asyncio.Event().wait()


if __name__=="__main__":
    asyncio.run(run())
