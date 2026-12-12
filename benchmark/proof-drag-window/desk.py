from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
from random import Random
import socket
from string import ascii_letters

from flask import Flask, Response, jsonify
from werkzeug.serving import make_server


HERE=Path(__file__).resolve().parent
DIST=HERE/"dist"
ENTRY=json.loads((DIST/".vite"/"manifest.json").read_text())["desk.js"]["file"]
CARDS={f"sheet-{index}":"".join(Random(index).choices(ascii_letters,k=31830+index*70)) for index in range(7)}
TRACE=[]
app=Flask(__name__,static_folder=str(DIST),static_url_path="/built")


@app.get("/")
def home():
    cards="".join(f'<button draggable=true data-sheet="{key}">{key}</button>' for key in CARDS)
    config=json.dumps({"inline":CARDS})
    body=f"""<!doctype html><meta charset=utf-8><title>Proof assembly</title>
<style>body{{font:18px sans-serif;margin:26px}}button{{margin:5px}}#drop{{margin-top:100px;width:500px;height:130px;border:2px dashed #666;padding:12px}}</style>
<h1>Proof assembly</h1><main>{cards}</main><div id=drop>Drop one proof here</div>
<script type=application/json id=config>{config}</script>
<script type=module src="/built/{ENTRY}"></script>"""
    TRACE.append({"path":"/","bytes":len(body.encode())})
    return Response(body,mimetype="text/html")


@app.get("/archive/<key>")
def archive(key):
    if key not in CARDS:
        return "",404
    body=CARDS[key]
    TRACE.append({"path":"/archive/"+key,"bytes":len(body.encode())})
    return Response(body,mimetype="text/plain")


@app.get("/trace")
def trace():
    return jsonify({"calls":TRACE,"target":sha256(CARDS["sheet-3"].encode()).hexdigest()})


if __name__=="__main__":
    with socket.create_server(("127.0.0.1",0)) as listener:
        print(json.dumps({"port":listener.getsockname()[1]}),flush=True)
        make_server("127.0.0.1",listener.getsockname()[1],app,threaded=True,fd=listener.fileno()).serve_forever()
