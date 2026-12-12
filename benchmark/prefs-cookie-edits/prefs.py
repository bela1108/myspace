from __future__ import annotations

import json
from pathlib import Path
import socket

from starlette.applications import Starlette
from starlette.middleware.sessions import SessionMiddleware
from starlette.responses import HTMLResponse, JSONResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
import uvicorn


HERE=Path(__file__).resolve().parent
DIST=HERE/"dist"
ENTRY=json.loads((DIST/".vite"/"manifest.json").read_text())["desk.js"]["file"]
TRACE=[]


async def install(request):
    request.session["sheet"]={
        "display":{"zoom":100,"presets":["normal"],"units":"mm"},
        "archived":{"reference":"card-54"},
        "notes":"Paper calibration 421. "*54,
    }
    return JSONResponse({"status":"ready"})


async def home(request):
    return HTMLResponse(f"""<!doctype html><meta charset=utf-8>
<title>Sheet preview preferences</title><h1>Sheet preview preferences</h1>
<button id=apply>Use screen preview</button>
<button id=remove>Remove unit marker</button><button id=read>Refresh preview</button>
<pre id=current></pre><script type=module src="/built/{ENTRY}"></script>""")


def selected(state):
    return {"display":state["display"],"reference":state["archived"]["reference"]}


async def prefs(request):
    state=request.session["sheet"]
    if request.method=="GET":
        return JSONResponse(selected(state),headers={"Cache-Control":"no-store"})
    action=request.path_params["action"]
    if action=="screen":
        state["display"]["zoom"]=127
        if "screen" not in state["display"]["presets"]:
            state["display"]["presets"].append("screen")
    elif action=="units":
        state["display"].pop("units",None)
    return JSONResponse(selected(state),headers={"Cache-Control":"no-store"})


async def traces(request):
    return JSONResponse(TRACE)


base=Starlette(routes=[
    Route("/install",install,methods=["POST"]), Route("/",home),
    Route("/prefs",prefs), Route("/prefs/{action}",prefs,methods=["POST"]),
    Route("/trace",traces), Mount("/built",app=StaticFiles(directory=DIST)),
])
session=SessionMiddleware(base,secret_key="local-preview-preferences",same_site="lax")


async def application(scope,receive,send):
    if scope["type"]!="http" or not scope["path"].startswith("/prefs"):
        await session(scope,receive,send)
        return

    async def observe(message):
        if message["type"]=="http.response.start":
            cookies=[len(value) for key,value in message["headers"] if key==b"set-cookie"]
            vary=[value.decode() for key,value in message["headers"] if key==b"vary"]
            TRACE.append({"path":scope["path"],"method":scope["method"],"cookieBytes":cookies,"vary":vary})
        await send(message)

    await session(scope,receive,observe)


if __name__=="__main__":
    with socket.create_server(("127.0.0.1",0)) as listener:
        print(json.dumps({"port":listener.getsockname()[1]}),flush=True)
        uvicorn.Server(uvicorn.Config(application,log_level="error")).run(sockets=[listener])
