from __future__ import annotations

import asyncio
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import socket
from struct import pack
import zlib

from aiohttp import web


HERE=Path(__file__).resolve().parent
DIST=HERE/"dist"
ENTRY=json.loads((DIST/".vite"/"manifest.json").read_text())["proof.js"]["file"]


def chunk(name,data):
    return pack(">I",len(data))+name+data+pack(">I",zlib.crc32(name+data))


def generate(index):
    width=300+index*5
    height=180
    rng=Random(index)
    data=b"".join(b"\0"+rng.randbytes(width*3) for _ in range(height))
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR",pack(">IIBBBBB",width,height,8,2,0,0,0))
        + chunk(b"IDAT",zlib.compress(data))
        + chunk(b"IEND",b"")
    )


SHEETS=[generate(index) for index in range(8)]


async def home(request):
    buttons="".join(f"<button data-sheet={index}>Sheet {index}</button>" for index in range(8))
    return web.Response(content_type="text/html",text=f"""<!doctype html><meta charset=utf-8>
<title>Proof desk</title><body>
<h1>Proof desk</h1><p>{buttons}</p>
<button id=capture>Queue current sheet for export</button>
<button id=save>Export queued sheet</button>
<output id=operation></output><img alt="Current proof sheet" id=sheet>
<script type=module src="/built/{ENTRY}"></script></body>""")


async def sheet(request):
    index=int(request.match_info["index"])
    return web.Response(body=SHEETS[index],content_type="image/png",
                        headers={"Cache-Control":"no-store"})


async def run():
    app=web.Application()
    app.add_routes([web.get("/",home),web.get("/sheet/{index}",sheet),web.static("/built",DIST)])
    with socket.create_server(("127.0.0.1",0)) as listener:
        runner=web.AppRunner(app)
        await runner.setup()
        await web.SockSite(runner,listener).start()
        print(json.dumps({"port":listener.getsockname()[1],"expected":sha256(SHEETS[0]).hexdigest()}),flush=True)
        await asyncio.Event().wait()


if __name__=="__main__":
    asyncio.run(run())
