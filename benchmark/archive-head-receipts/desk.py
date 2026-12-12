from __future__ import annotations

from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from random import Random
import socket
from struct import pack
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo
import zlib

from flask import Flask, Response, jsonify, request
from werkzeug.serving import make_server


HERE=Path(__file__).resolve().parent
DIST=HERE/"dist"
ENTRY=json.loads((DIST/".vite"/"manifest.json").read_text())["desk.js"]["file"]
SHEETS={"violet":("r12",19),"bronze":("r7",83),"teal":("r21",56)}
TRACE=[]
app=Flask(__name__,static_folder=str(DIST),static_url_path="/built")


def chunk(name,data):
    return pack(">I",len(data))+name+data+pack(">I",zlib.crc32(name+data))


def make_bytes(sheet,kind):
    _,seed=SHEETS[sheet]
    rng=Random(seed)
    if kind=="png":
        width,height=128,72
        rgb=b"".join(b"\0"+rng.randbytes(width*3) for _ in range(height))
        return b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",pack(">IIBBBBB",width,height,8,2,0,0,0))+chunk(b"IDAT",zlib.compress(rgb))+chunk(b"IEND",b"")
    register=BytesIO()
    with ZipFile(register,"w",compression=ZIP_DEFLATED) as archive:
        for index in range(4):
            member=ZipInfo(f"proof-{index}.txt",(2026,1,1,0,0,0))
            member.compress_type=ZIP_DEFLATED
            archive.writestr(member,rng.randbytes(7000))
    return register.getvalue()


def headers(sheet,kind,data):
    revision,_=SHEETS[sheet]
    return {
        "Content-Length": str(len(data)),
        "Content-Type": "image/png" if kind=="png" else "application/zip",
        "Content-Disposition": f'attachment; filename="{sheet}-{revision}.{kind}"',
        "ETag": '"'+sha256(data).hexdigest()+'"',
        "Vary": "Accept",
        "Cache-Control": "no-store",
    }


PUBLISHED={(sheet,kind):headers(sheet,kind,make_bytes(sheet,kind))
           for sheet in SHEETS for kind in ("png","zip")}


@app.get("/")
def home():
    return Response(f"""<!doctype html><meta charset=utf-8><title>Proof pack desk</title>
<body><h1>Proof pack desk</h1><button id=read>Read available formats</button>
<button id=choose>Open selected archive</button><ol id=choices></ol><output id=asset></output>
<script type=module src="/built/{ENTRY}"></script></body>""",mimetype="text/html")


@app.get("/proof/<sheet>")
def proof(sheet):
    kind="zip" if request.headers.get("Accept")=="application/zip" else "png"
    if sheet not in SHEETS:
        return "",404
    data=make_bytes(sheet,kind)
    TRACE.append({"sheet":sheet,"method":request.method,"format":kind,"built":True})
    return Response(data,headers=headers(sheet,kind,data))


@app.get("/trace")
def trace():
    return jsonify({"trace":TRACE,"published":{sheet+"/"+kind:meta for (sheet,kind),meta in PUBLISHED.items()}})


if __name__=="__main__":
    with socket.create_server(("127.0.0.1",0)) as listener:
        print(json.dumps({"port":listener.getsockname()[1]}),flush=True)
        make_server("127.0.0.1",listener.getsockname()[1],app,threaded=True,fd=listener.fileno()).serve_forever()
