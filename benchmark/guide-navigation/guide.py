from __future__ import annotations

import asyncio
import json
from pathlib import Path
import socket

from aiohttp import web


HERE = Path(__file__).resolve().parent
DIST = HERE / "dist"
WORKER = DIST / json.loads((DIST / ".vite" / "manifest.json").read_text())["worker.js"]["file"]
STATES = {}


def state(token):
    return STATES.setdefault(token, {
        "policy": False, "released": False, "documents": [], "gate": asyncio.Event()
    })


async def start(request):
    return web.Response(content_type="text/html", text=f"""<!doctype html>
<meta charset=utf-8><title>Guide setup</title>
<p id=setup>Installing the guide reader.</p>
<script type=module>
  await navigator.serviceWorker.register('/sw.js');
  await navigator.serviceWorker.ready;
  if (!navigator.serviceWorker.controller) {{
    await new Promise(resolve => navigator.serviceWorker.addEventListener('controllerchange', resolve, {{once:true}}));
  }}
  document.querySelector('#setup').dataset.ready='yes';
</script>""")


async def worker(request):
    return web.FileResponse(WORKER, headers={"Cache-Control": "no-cache", "Content-Type": "text/javascript"})


async def policy(request):
    token = request.match_info["token"]
    snapshot = state(token)
    snapshot["policy"] = True
    await asyncio.wait_for(snapshot["gate"].wait(), timeout=8)
    return web.json_response({"status": "ready"})


async def release(request):
    snapshot = state(request.match_info["token"])
    snapshot["released"] = True
    snapshot["gate"].set()
    return web.Response(status=204)


async def traces(request):
    snapshot = state(request.match_info["token"])
    return web.json_response({name:value for name,value in snapshot.items() if name != "gate"})


async def guide(request):
    token = request.query["token"]
    snapshot = state(token)
    unavailable = request.query.get("unavailable") == "1"
    dropped = request.query.get("dropped") == "1"
    snapshot["documents"].append({
        "before": not snapshot["released"],
        "preload": request.headers.get("Service-Worker-Navigation-Preload"),
        "status": "dropped" if dropped else (503 if unavailable else 200),
    })
    if dropped:
        request.transport.close()
        return web.Response(status=503)
    if unavailable:
        return web.Response(text="Guide is currently unavailable.", status=503)
    title = "Revised cutting table"
    return web.Response(
        content_type="text/html",
        headers={"Cache-Control": "no-store"},
        text=f"<!doctype html><meta charset=utf-8><title>{title}</title><h1 id=guide>{title}</h1>",
    )


async def local_index(request):
    return web.Response(
        content_type="text/html",
        text="<!doctype html><meta charset=utf-8><title>Saved desk index</title><h1 id=offline>Saved desk index</h1>",
    )


async def run():
    app = web.Application()
    app.add_routes([
        web.get("/setup", start),
        web.get("/sw.js", worker),
        web.get("/policy/{token}", policy),
        web.post("/release/{token}", release),
        web.get("/traces/{token}", traces),
        web.get("/guide/cutting-table", guide),
        web.get("/local-index", local_index),
    ])
    with socket.create_server(("127.0.0.1", 0)) as listener:
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.SockSite(runner, listener)
        await site.start()
        print(json.dumps({"port": listener.getsockname()[1]}), flush=True)
        await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(run())
