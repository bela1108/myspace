from __future__ import annotations

import asyncio
import json
from hashlib import sha256
from pathlib import Path
import socket

from aiohttp import WSMsgType, web


HERE=Path(__file__).resolve().parent
DIST=HERE/"dist"
ENTRY=json.loads((DIST/".vite"/"manifest.json").read_text())["desk.js"]["file"]


async def home(request):
    return web.Response(content_type="text/html",text=f"""<!doctype html><meta charset=utf-8>
<title>Proof review upload</title><body>
<h1>Proof review upload</h1><button id=go>Submit marks</button><output id=result></output>
<script type=module src="/built/{ENTRY}"></script></body>""")


async def socket_feed(request):
    feed=web.WebSocketResponse(compress=False)
    await feed.prepare(request)
    physical=0
    total=0
    notes=[]
    latest={}
    async for message in feed:
        if message.type!=WSMsgType.TEXT:
            continue
        row=json.loads(message.data)
        if row["kind"]=="done":
            await feed.send_json({"kind":"complete","physical":physical,"bytes":total,"notes":notes,"latest":latest})
            await feed.close()
            break
        physical+=1
        total+=len(message.data.encode())
        if row["kind"]=="note":
            notes.append({"id":row["id"],"sha256":sha256(row["body"].encode()).hexdigest()})
        else:
            latest[row["channel"]]={"revision":row["revision"],"sha256":sha256(row["body"].encode()).hexdigest()}
        await feed.send_json({"kind":"awaited","id":row["id"]})
    return feed


async def run():
    app=web.Application()
    app.add_routes([web.get("/",home),web.get("/feed",socket_feed),web.static("/built",DIST)])
    with socket.create_server(("127.0.0.1",0)) as listener:
        runner=web.AppRunner(app)
        await runner.setup()
        await web.SockSite(runner,listener).start()
        print(json.dumps({"port":listener.getsockname()[1]}),flush=True)
        await asyncio.Event().wait()


if __name__=="__main__":
    asyncio.run(run())
