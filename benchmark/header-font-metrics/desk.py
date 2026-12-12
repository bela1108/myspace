from __future__ import annotations

import json
from pathlib import Path
import socket
from threading import Event

from flask import Flask, Response, jsonify, send_from_directory
from werkzeug.serving import make_server


HERE=Path(__file__).resolve().parent
DIST=HERE/"published"
TITLES=json.loads((DIST/"titles.json").read_text())
GATES={key:Event() for key in TITLES}
TRACE=[]
app=Flask(__name__)


@app.get("/")
def home():
    panels="".join(f'<section class="paper-{key}" data-paper="{key}"><h1>{title}</h1><p>Current proof register</p></section>' for key,title in TITLES.items())
    return Response(f"""<!doctype html><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1"><title>Proof register</title>
<link rel="stylesheet" href="/built/metrics.css">
<link rel=preload as=font href="/built/a/fallback.ttf" crossorigin>
<link rel=preload as=font href="/built/b/fallback.ttf" crossorigin>
<style>
body {{margin:16px;background:white;color:#181818}}
h1 {{font-size:44px;font-weight:400;line-height:normal;max-width:620px;margin:10px 0}}
p {{background:#dfebee;min-height:38px;margin:14px 0}}
</style>{panels}""",mimetype="text/html")


@app.get("/built/<path:name>")
def built(name):
    TRACE.append(name)
    if name.endswith("/primary.ttf"):
        GATES[name.split("/")[0]].wait(7)
    return send_from_directory(DIST,name)


@app.post("/release/<edition>")
def release(edition):
    GATES[edition].set()
    return "",204


@app.get("/trace")
def trace():
    return jsonify(TRACE)


if __name__=="__main__":
    with socket.create_server(("127.0.0.1",0)) as listener:
        print(json.dumps({"port":listener.getsockname()[1]}),flush=True)
        make_server("127.0.0.1",listener.getsockname()[1],app,threaded=True,fd=listener.fileno()).serve_forever()
