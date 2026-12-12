from __future__ import annotations

import asyncio
from hashlib import sha256
import json
from pathlib import Path
import socket
from threading import Event

from flask import Flask, Response
from starlette.applications import Starlette
from starlette.middleware.wsgi import WSGIMiddleware, WSGIResponder
from starlette.responses import HTMLResponse, JSONResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
import uvicorn


HERE=Path(__file__).resolve().parent
DIST=HERE/"dist"
ENTRY=json.loads((DIST/".vite"/"manifest.json").read_text())["desk.js"]["file"]
PREFIX=b"CALIBRATION-OPEN\n"
PAYLOAD=[bytes([65+index])*(512*1024 if index%3==0 else 8192) for index in range(12)]
SUFFIX=b"CALIBRATION-DONE\n"
SOURCE_HASH=sha256(PREFIX+b"".join(PAYLOAD)+SUFFIX).hexdigest()
PRODUCER_GATE=Event()
STATS={"pending":0,"maximum":0,"first":False,"waiting":False}


def records():
    yield PREFIX
    yield from PAYLOAD
    PRODUCER_GATE.wait(8)
    yield SUFFIX


legacy=Flask(__name__)


@legacy.get("/file")
def file():
    return Response(records(),mimetype="application/octet-stream")


class CountingStream:
    def __init__(self, stream):
        self.stream=stream

    async def __aenter__(self):
        await self.stream.__aenter__()
        return self

    async def __aexit__(self,*exc):
        return await self.stream.__aexit__(*exc)

    async def send(self,message):
        size=len(message.get("body",b""))
        STATS["pending"]+=size
        STATS["maximum"]=max(STATS["maximum"],STATS["pending"])
        try:
            await self.stream.send(message)
        except BaseException:
            STATS["pending"]-=size
            raise


class MeasuredResponder(WSGIResponder):
    def __init__(self,app,scope):
        super().__init__(app,scope)
        self.stream_send=CountingStream(self.stream_send)

    async def sender(self,send):
        async def monitored(message):
            if message["type"]=="http.response.body" and message.get("body"):
                if STATS["first"]:
                    STATS["waiting"]=True
                    await DOWNSTREAM.wait()
                await send(message)
                STATS["pending"]-=len(message["body"])
                STATS["first"]=True
            else:
                await send(message)
        await super().sender(monitored)


class MeasuredBridge(WSGIMiddleware):
    async def __call__(self,scope,receive,send):
        await MeasuredResponder(self.app,scope)(receive,send)


async def home(request):
    return HTMLResponse(f"""<!doctype html><meta charset=utf-8><title>Calibration stream check</title>
<button id=read>Open export</button><output id=progress>Waiting</output>
<script type=module src="/built/{ENTRY}"></script>""")


async def trace(request):
    return JSONResponse({**STATS,"hash":SOURCE_HASH})


async def release(request):
    PRODUCER_GATE.set()
    DOWNSTREAM.set()
    return JSONResponse({"status":"ready"})


app=Starlette(routes=[
    Route("/",home),Route("/trace",trace),Route("/release",release,methods=["POST"]),
    Mount("/legacy",app=MeasuredBridge(legacy)),
    Mount("/built",app=StaticFiles(directory=DIST)),
])


if __name__=="__main__":
    DOWNSTREAM=asyncio.Event()
    with socket.create_server(("127.0.0.1",0)) as listener:
        print(json.dumps({"port":listener.getsockname()[1]}),flush=True)
        uvicorn.Server(uvicorn.Config(app,log_level="error")).run(sockets=[listener])
