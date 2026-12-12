from __future__ import annotations

import asyncio
import json
from pathlib import Path
from random import Random
import socket

from aiohttp import web


HERE=Path(__file__).resolve().parent
DIST=HERE/"dist"
ENTRY=json.loads((DIST/".vite"/"manifest.json").read_text())["desk.js"]["file"]
REFS={"catalog":Random(41).randbytes(48023),"annotation":Random(93).randbytes(18003),"marker":b""}
TRACE=[]


def site(viewer,asset_origin):
    async def home(request):
        config=json.dumps({"origin":asset_origin})
        return web.Response(content_type="text/html",text=f"""<!doctype html><meta charset=utf-8>
<title>Preview transfer record</title><h1>Preview transfer record</h1>
<ol id=attempts></ol><script type=application/json id=config>{config}</script>
<script type=module src="/built/{ENTRY}"></script>""")

    async def ref(request):
        key=request.match_info["name"]
        if key not in REFS:
            raise web.HTTPNotFound()
        data=REFS[key]
        headers={"Content-Type":"application/octet-stream","Cache-Control":"public, max-age=1200",
                 "Access-Control-Allow-Origin":viewer,"Vary":"Origin"}
        TRACE.append({"name":key,"bytes":len(data),"timing":"Timing-Allow-Origin" in headers})
        return web.Response(body=data,headers=headers)

    async def traces(request):
        return web.json_response(TRACE)

    app=web.Application()
    app.add_routes([web.get("/page/{page}",home),web.get("/sample/{name}",ref),
                    web.get("/traces",traces),web.static("/built",DIST)])
    return app


async def run():
    with socket.create_server(("127.0.0.1",0)) as root, socket.create_server(("127.0.0.1",0)) as other:
        port=root.getsockname()[1]
        viewer=f"http://127.0.0.1:{port}"
        assets=f"http://127.0.0.1:{other.getsockname()[1]}"
        runner=web.AppRunner(site(viewer,assets))
        await runner.setup()
        await web.SockSite(runner,root).start()
        await web.SockSite(runner,other).start()
        print(json.dumps({"port":port}),flush=True)
        await asyncio.Event().wait()


if __name__=="__main__":
    asyncio.run(run())
