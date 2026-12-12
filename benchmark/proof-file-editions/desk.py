from __future__ import annotations

import asyncio
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import socket
from tempfile import TemporaryDirectory

from starlette.applications import Starlette
from starlette.responses import FileResponse, HTMLResponse, JSONResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
import uvicorn


HERE=Path(__file__).resolve().parent
DIST=HERE/"dist"
ENTRY=json.loads((DIST/".vite"/"manifest.json").read_text())["desk.js"]["file"]
WORK=TemporaryDirectory(prefix="local-proof-projects-")
BASE=Path(WORK.name)
RUNS={"ochre":(18,asyncio.Event()),"umber":(67,asyncio.Event())}
PARTS=("overview","readings")
SEALED={}
STAGED=set()
TRACE=[]


def output(token, part):
    seed,_=RUNS[token]
    number=seed+PARTS.index(part)
    rng=Random(number)
    return json.dumps({"run":token,"part":part,"values":[rng.randrange(1000) for _ in range(800)]},sort_keys=True).encode()


def write(root,part,data):
    root.mkdir(exist_ok=True)
    (root/(part+".json")).write_bytes(data)


def descriptor(run,alias):
    return {
        "run":run,
        "parts":{part:{"url":f"/artifact/{alias}/{part}",
                       "digest":sha256(output(run,part)).hexdigest()} for part in PARTS},
    }


async def home(request):
    return HTMLResponse(f"""<!doctype html><meta charset=utf-8><title>Proof comparison</title>
<h1>Proof comparison</h1><button id=ochre>Generate ochre</button>
<button id=umber>Generate umber</button><button id=read-one>Read ochre overview</button>
<button id=compare>Compare completed results</button><ol id=parts></ol>
<script type=module src="/built/{ENTRY}"></script>""")


async def create(request):
    run=request.path_params["run"]
    _,gate=RUNS[run]
    alias="current"
    directory=BASE/alias
    write(directory,"overview",output(run,"overview"))
    STAGED.add(run)
    await asyncio.wait_for(gate.wait(),8)
    write(directory,"readings",output(run,"readings"))
    SEALED[run]=alias
    return JSONResponse(descriptor(run,alias))


async def stage(request):
    run=request.path_params["run"]
    alias="current"
    return JSONResponse({"written":run in STAGED,"complete":run in SEALED,
                         "asset":f"/artifact/{alias}/overview"})


async def release(request):
    RUNS[request.path_params["run"]][1].set()
    return JSONResponse({"status":"ready"})


async def artifact(request):
    alias,part=request.path_params["alias"],request.path_params["part"]
    if part not in PARTS:
        return JSONResponse({},status_code=404)
    key=alias if alias=="current" else None
    path=BASE/key/(part+".json") if key else None
    available=bool(path and path.is_file())
    TRACE.append({"method":request.method,"alias":alias,"part":part,"available":available})
    if not available:
        return JSONResponse({},status_code=404)
    edition=json.loads(path.read_bytes())["run"]
    return FileResponse(path,media_type="application/json",headers={"Cache-Control":"no-store","X-Proof-Run":edition})


async def trace(request):
    return JSONResponse(TRACE)


app=Starlette(routes=[
    Route("/",home),Route("/create/{run}",create,methods=["POST"]),
    Route("/stage/{run}",stage),Route("/release/{run}",release,methods=["POST"]),
    Route("/artifact/{alias}/{part}",artifact),Route("/trace",trace),
    Mount("/built",app=StaticFiles(directory=DIST)),
])


if __name__=="__main__":
    with socket.create_server(("127.0.0.1",0)) as listener:
        print(json.dumps({"port":listener.getsockname()[1]}),flush=True)
        uvicorn.Server(uvicorn.Config(app,log_level="error")).run(sockets=[listener])
