from __future__ import annotations

import asyncio
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import socket
from tempfile import TemporaryDirectory
from threading import Lock
import time
from uuid import uuid4

from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.responses import FileResponse, HTMLResponse, JSONResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
import uvicorn


HERE = Path(__file__).resolve().parent
DIST = HERE / "dist"
ENTRY = json.loads((DIST / ".vite" / "manifest.json").read_text())["board.js"]["file"]
WORK = TemporaryDirectory(prefix="local-screen-build-")
BASE = Path(WORK.name)
GATE = BASE / "verified"
TRACE = BASE / "requests.jsonl"
TRACE.touch()
LOCK = Lock()
TABLE = {("ink","r1"):4187,("ink","r2"):9214,("flow","r1"):2035}


def record(kind, **data):
    with LOCK:
        with TRACE.open("a") as file:
            file.write(json.dumps({"kind":kind,"before":not GATE.exists(),**data})+"\n")


def generate(group, revision):
    record("started",group=group,revision=revision)
    for _ in range(700):
        if GATE.exists():
            break
        time.sleep(0.01)
    rng = Random(TABLE[(group, revision)])
    content = json.dumps({
        "group":group, "revision":revision, "values":[rng.randrange(500) for _ in range(4800)],
    }, sort_keys=True).encode()
    name = group+"-"+revision+".json"
    temporary=BASE/uuid4().hex
    temporary.write_bytes(content)
    temporary.replace(BASE/name)
    record("done",group=group,revision=revision)
    return {"path":"/output/"+name,"hash":sha256(content).hexdigest()}


async def home(request):
    return HTMLResponse(f"""<!doctype html><meta charset=utf-8><title>Proof build register</title>
<button id=go>Build proof extracts</button><button id=view>View paper note</button>
<output id=note></output><ol id=checks></ol><script type=module src="/built/{ENTRY}"></script>""")


async def compile_proof(request):
    group,revision = request.path_params["group"], request.path_params["revision"]
    result=generate(group,revision)
    return JSONResponse(result)


async def paper_note(request):
    record("view")
    return JSONResponse({"label":"Matte proof stock"})


async def output(request):
    name=request.path_params["name"]
    if not any(name==group+"-"+revision+".json" for group,revision in TABLE):
        raise HTTPException(404)
    return FileResponse(BASE/name,media_type="application/json")


app = Starlette(routes=[
    Route("/",home),Route("/compile/{group}/{revision}",compile_proof,methods=["POST"]),
    Route("/paper-note",paper_note),Route("/output/{name}",output),
    Mount("/built",app=StaticFiles(directory=DIST)),
])


if __name__=="__main__":
    with socket.create_server(("127.0.0.1",0)) as listener:
        print(json.dumps({"port":listener.getsockname()[1],"trace":str(TRACE),"gate":str(GATE)}),flush=True)
        uvicorn.Server(uvicorn.Config(app,log_level="error")).run(sockets=[listener])
