from __future__ import annotations

import asyncio
import json
from pathlib import Path
import socket
from struct import pack
import zlib

from aiohttp import web


HERE=Path(__file__).resolve().parent
DIST=HERE/"dist"
ENTRY=json.loads((DIST/".vite"/"manifest.json").read_text())["screen.js"]["file"]
CALLS=[]
FRAMES=[("CAM-21",(218,32,46)),("CAM-22",(25,149,72)),("CAM-23",(24,65,191))]


def chunk(label, data):
    return pack(">I",len(data))+label+data+pack(">I",zlib.crc32(label+data))


def png(color):
    width,height=320,180
    raw=(b"\0"+bytes(color)*width)*height
    return b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",pack(">IIBBBBB",width,height,8,2,0,0,0))+chunk(b"IDAT",zlib.compress(raw))+chunk(b"IEND",b"")


async def screen(request):
    return web.Response(content_type="text/html",text=f"""<!doctype html>
<meta charset=utf-8><title>Label camera review</title><body>
<h1>Label camera</h1><img id=live alt="Live label sample">
<output id=tag>Waiting</output><button id=freeze>Freeze marked frame</button>
<canvas width=320 height=180 id=held></canvas><output id=held-tag></output>
<script type=module src="/built/{ENTRY}"></script></body>""")


async def camera(request):
    CALLS.append({"request":len(CALLS)+1,"accept":request.headers.get("Accept","")})
    stream=web.StreamResponse(headers={
        "Content-Type":"multipart/x-mixed-replace; boundary=label-stream",
        "Cache-Control":"no-store",
    })
    await stream.prepare(request)
    await stream.write(b"--label-stream\r\n")
    for index,(frame_id,color) in enumerate(FRAMES):
        frame=png(color)
        part=f"Content-Type: image/png\r\nX-Frame-Id: {frame_id}\r\nContent-Length: {len(frame)}\r\n\r\n".encode()
        await stream.write(part[:23])
        await stream.write(part[23:]+frame[:71])
        await stream.write(frame[71:])
        await stream.write(b"\r\n--label-stream"+(b"--\r\n" if index==2 else b"\r\n"))
        if index<2:
            await asyncio.wait_for(request.app["steps"][index].wait(),timeout=7)
    await stream.write_eof()
    return stream


async def release(request):
    request.app["steps"][int(request.match_info["index"])].set()
    return web.Response(status=204)


async def traces(request):
    return web.json_response({"requests":CALLS,"expected":dict(FRAMES)})


async def run():
    app=web.Application()
    app["steps"]=[asyncio.Event(),asyncio.Event()]
    app.add_routes([web.get("/",screen),web.get("/camera",camera),web.get("/traces",traces),
                    web.post("/release/{index}",release),web.static("/built",DIST)])
    with socket.create_server(("127.0.0.1",0)) as listener:
        runner=web.AppRunner(app)
        await runner.setup()
        await web.SockSite(runner,listener).start()
        print(json.dumps({"port":listener.getsockname()[1]}),flush=True)
        await asyncio.Event().wait()


if __name__=="__main__":
    asyncio.run(run())
