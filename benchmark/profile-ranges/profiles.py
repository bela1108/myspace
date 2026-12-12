from __future__ import annotations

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


HERE = Path(__file__).resolve().parent
DIST = HERE / "dist"
ENTRY = json.loads((DIST / ".vite" / "manifest.json").read_text())["inspector.js"]["file"]
BASE = TemporaryDirectory(prefix="local-calibration-ranges-")
PROFILE_DIR = Path(BASE.name)
PROFILE_SIZE = 4 * 1024 * 1024
FILES = {"north": PROFILE_DIR / "north.bin", "south": PROFILE_DIR / "south.bin"}
for index, path in enumerate(FILES.values()):
    path.write_bytes(Random(33 + index).randbytes(PROFILE_SIZE))

HIGH = 2 * 1024 * 1024
KIB = 1024
VIEWS = [
    {"name": name, "source": source, "start": start, "end": end}
    for name, source, start, end in [
        ("north initial","north",0,16*KIB),
        ("north slope","north",8*KIB,24*KIB),
        ("north marker","north",12*KIB,28*KIB),
        ("north compare","north",0,16*KIB),
        ("north tail","north",HIGH,HIGH+16*KIB),
        ("north tail slope","north",HIGH+8*KIB,HIGH+24*KIB),
        ("north tail marker","north",HIGH+12*KIB,HIGH+28*KIB),
        ("south initial","south",0,16*KIB),
        ("south slope","south",8*KIB,24*KIB),
    ]
]
EXPECTED = {}
for view in VIEWS:
    with FILES[view["source"]].open("rb") as file:
        file.seek(view["start"])
        EXPECTED[view["name"]] = sha256(file.read(view["end"] - view["start"])).hexdigest()
CALLS = []


async def home(request):
    config = json.dumps({"views": VIEWS})
    return HTMLResponse(f"""<!doctype html><meta charset=utf-8>
<title>Calibration profile inspector</title><button id=inspect>Read marked windows</button>
<ol id=windows></ol>
<script type=application/json id=config>{config}</script>
<script type=module src="/built/{ENTRY}"></script>""")


async def profile(request):
    key = request.path_params["source"]
    return FileResponse(
        FILES[key], media_type="application/octet-stream",
        headers={"Cache-Control": "no-store"},
    )


async def traces(request):
    return JSONResponse({"calls": CALLS, "expected": EXPECTED})


app = Starlette(routes=[
    Route("/", home),
    Route("/profile/{source}", profile),
    Route("/traces", traces),
    Mount("/built", app=StaticFiles(directory=DIST)),
])


async def application(scope, receive, send):
    if scope["type"] != "http" or not scope["path"].startswith("/profile/"):
        await app(scope, receive, send)
        return

    headers = dict(scope["headers"])
    recorded = {
        "source": scope["path"].rsplit("/", 1)[-1],
        "requested": headers.get(b"range", b"").decode() or None,
        "bytes": 0, "status": 0, "contentRange": None,
    }
    CALLS.append(recorded)

    async def observe(message):
        if message["type"] == "http.response.start":
            recorded["status"] = message["status"]
            recorded["contentRange"] = dict(message["headers"]).get(b"content-range", b"").decode()
        elif message["type"] == "http.response.body":
            recorded["bytes"] += len(message.get("body", b""))
        await send(message)

    await app(scope, receive, observe)


if __name__ == "__main__":
    with socket.create_server(("127.0.0.1",0)) as listener:
        print(json.dumps({"port":listener.getsockname()[1]}),flush=True)
        uvicorn.Server(uvicorn.Config(application,log_level="error")).run(sockets=[listener])
