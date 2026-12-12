"""Inspect the cost of versioned static URLs in a browser-rendered inventory."""
from __future__ import annotations

from collections import defaultdict
from html import escape
import json
import os
from pathlib import Path
import shutil
import socket
import tempfile
import time

from aiohttp import web


HERE = Path(__file__).resolve().parent
SMALL = HERE / "dist"
LARGE = HERE / "large-dist"
ENTRY = json.loads((SMALL / ".vite" / "manifest.json").read_text())["signal.js"]["file"]
LARGE_GRAPH = json.loads((LARGE / ".vite" / "manifest.json").read_text())
REVISIONS = {key[-1]: LARGE / record["file"] for key, record in LARGE_GRAPH.items()}
COPY_NAME = "active-calibration.mjs"
VERSION_COST = defaultdict(int)
ORIGINAL_HASH = web.StaticResource._get_file_hash


def measure(data):
    VERSION_COST["bytes"] += len(data)
    VERSION_COST["calls"] += 1
    return ORIGINAL_HASH(data)


web.StaticResource._get_file_hash = staticmethod(measure)


def build_app(static_dir):
    app = web.Application()
    app.router.add_static("/assets", static_dir, name="assets")
    resource = app.router["assets"]
    live = static_dir / COPY_NAME

    def activate_revision(revision):
        previous = live.stat() if live.exists() else None
        staged = static_dir / "next-calibration.mjs"
        shutil.copyfile(REVISIONS[revision], staged)
        if previous is not None:
            os.utime(staged, ns=(previous.st_atime_ns, previous.st_mtime_ns))
        staged.replace(live)
        info = live.stat()
        return {"size": info.st_size, "mtime_ns": info.st_mtime_ns, "inode": info.st_ino}

    a_stat = activate_revision("A")

    async def view(request):
        start_ns = time.perf_counter_ns()
        initial_bytes = VERSION_COST["bytes"]
        initial_calls = VERSION_COST["calls"]
        urls = [
            str(resource.url_for(filename=COPY_NAME, append_version=True))
            for index in range(36)
        ]
        hashed_bytes = VERSION_COST["bytes"] - initial_bytes
        hash_calls = VERSION_COST["calls"] - initial_calls
        cells = "".join(
            f'<li data-rule="{escape(url, quote=True)}">Calibration rack {index + 1}</li>'
            for index, url in enumerate(urls)
        )
        html = (
            '<!doctype html><meta charset=utf-8><title>Calibration racks</title>'
            f'<script type=module src="/assets/{ENTRY}"></script>'
            '<h1 id=status>Calibration racks</h1><button id=inspect>Inspect first rack</button>'
            f'<ol>{cells}</ol>'
            '<script type=module>'
            'document.getElementById("inspect").addEventListener("click", async () => {'
            'const result=await import(document.querySelector("[data-rule]").dataset.rule);'
            'document.body.dataset.revision=result.revision;'
            'document.body.dataset.dataSize=result.rules.length;'
            '});'
            '</script>'
        )
        return web.Response(
            text=html,
            content_type="text/html",
            headers={
                "Cache-Control": "no-store",
                "X-Scanned-Bytes": str(hashed_bytes),
                "X-Hash-Calls": str(hash_calls),
                "X-View-Time-Ns": str(time.perf_counter_ns() - start_ns),
            },
        )

    async def activate(request):
        return web.json_response({"first": a_stat, "second": activate_revision("B")})

    async def policy(request, response):
        if request.path.startswith("/assets/"):
            response.headers["Cache-Control"] = "public, max-age=600"
        if request.path.startswith("/view/"):
            index = request.query["id"]
            app["measurements"][index] = {
                key: response.headers[key] for key in ("X-Scanned-Bytes", "X-Hash-Calls", "X-View-Time-Ns")
            }

    async def telemetry(request):
        return web.json_response(app["measurements"][request.match_info["key"]])

    app["measurements"] = {}
    app.router.add_get("/view/native", view)
    app.router.add_post("/activate", activate)
    app.router.add_get("/telemetry/{key}", telemetry)
    app.on_response_prepare.append(policy)
    return app


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp, socket.create_server(("127.0.0.1", 0)) as server:
        static_dir = Path(temp)
        shutil.copytree(SMALL / "assets", static_dir / "assets")
        app = build_app(static_dir)
        print(json.dumps({"port": server.getsockname()[1]}), flush=True)
        web.run_app(app, sock=server, print=None)
