from __future__ import annotations

import json
from pathlib import Path
import socket

from flask import Flask, Response, jsonify, request
from werkzeug.serving import make_server


HERE=Path(__file__).resolve().parent
DIST=HERE/"dist"
ENTRY=json.loads((DIST/".vite"/"manifest.json").read_text())["viewer.js"]["file"]
CALLS=[]
app=Flask(__name__,static_folder=str(DIST),static_url_path="/built")


@app.before_request
def record_css():
    if request.path.startswith("/built/") and request.path.endswith(".css"):
        CALLS.append(request.path)


@app.after_request
def fresh_css(response):
    if request.path.startswith("/built/") and request.path.endswith(".css"):
        response.headers["Cache-Control"]="no-store"
    return response


@app.get("/")
def index():
    return Response(f"""<!doctype html><meta charset=utf-8><title>Proof swatches</title>
<body><h1>Proof swatches</h1>
<button id=build>Prepare sample cards and proof frame</button>
<button id=change>Change the first card</button>
<main id=cards></main><iframe src="/proof-frame" id=proof title="Proof frame"></iframe>
<script type=module src="/built/{ENTRY}"></script></body>""",mimetype="text/html")


@app.get("/proof-frame")
def frame():
    return Response("<!doctype html><meta charset=utf-8><title>Sheet overlay</title><main id=cards></main>",mimetype="text/html")


@app.get("/trace")
def trace():
    return jsonify(CALLS)


if __name__=="__main__":
    with socket.create_server(("127.0.0.1",0)) as listener:
        print(json.dumps({"port":listener.getsockname()[1]}),flush=True)
        make_server("127.0.0.1",listener.getsockname()[1],app,threaded=True,fd=listener.fileno()).serve_forever()
