"""Generated counter windows delivered to a real browser inspector."""
import json
import socket

import uvicorn

from litestar import Litestar, Response, get
from litestar.params import FromPath

SIZE = 256
STRIDE = 224
BASE = (1 << 64) - 1000
SIG_MIN = -(1 << 63)
SIG_MAX = (1 << 63) - 1
SENSORS = ("inlet","return","bypass")


def samples(window):
    for row in range(window*STRIDE,window*STRIDE+SIZE):
        kind = row % 8
        value = {
            0:None, 1:SIG_MIN + 19*row, 2:SIG_MAX - 23*row, 3:0,
            4:SIG_MIN, 5:SIG_MAX, 6:4*row, 7:-7*row,
        }[kind]
        yield {"sequence":BASE+row,"reading":value,"sensor":SENSORS[row%len(SENSORS)]}


HTML = """<!doctype html><meta charset="utf-8"><title>Counter inspection</title>
<link rel="icon" href="data:,"><h1>Counter inspection</h1>
<button id="next">Next window</button><output id="summary"></output><output id="selected"></output>
<ul id="rows"></ul>
<script>
let windowNo=0;
let selected=null;
const summary=document.querySelector('#summary');
const selectedBox=document.querySelector('#selected');
const rowsNode=document.querySelector('#rows');
function mark(row) {
  selected=String(row.sequence);
  showSelected(row);
}
function showSelected(row) {
  selectedBox.textContent=row ? String(row.sequence)+' / '+(row.reading===null?'missing':row.reading)+' / '+row.sensor : '';
}
function show(rows) {
  const model=new Map(rows.map(row=>[String(row.sequence),row]));
  summary.textContent=model.size+' unique sequences';
  rowsNode.replaceChildren(...rows.map(row=>{
    const item=document.createElement('li');
    const btn=document.createElement('button');
    btn.dataset.sequence=String(row.sequence);
    btn.textContent=String(row.sequence)+' / '+(row.reading===null?'missing':row.reading)+' / '+row.sensor;
    btn.onclick=()=>mark(row);
    item.append(btn);
    return item;
  }));
  showSelected(model.get(selected));
  window.currentRows=rows.map(row=>({sequence:String(row.sequence),
    reading:row.reading===null?null:String(row.reading),sensor:row.sensor}));
}
async function showWindow(n) {
  const response=await fetch('/catalog/'+n);
  show(await response.json());
}
document.querySelector('#next').onclick=()=>showWindow(++windowNo%2);
showWindow(windowNo);
</script>"""


def serve(page=HTML, transform=lambda data: data):
    audit=[]

    @get("/")
    async def inspector() -> Response:
        return Response(page,media_type="text/html")

    @get("/catalog/{window_id:int}")
    async def catalog(window_id: FromPath[int]) -> Response:
        if window_id not in (0,1):
            return Response(b"",status_code=404)
        payload=transform(list(samples(window_id)))
        media="application/json" if isinstance(payload,list) else "application/octet-stream"
        return Response(payload,media_type=media,headers={"cache-control":"no-store"})

    @get("/audit")
    async def observed_catalog() -> list[dict]:
        return audit

    app=Litestar([inspector,catalog,observed_catalog],openapi_config=None)

    async def measure(scope,receive,send):
        async def counted(message):
            if message["type"]=="http.response.body" and scope.get("path","").startswith("/catalog/"):
                audit.append({"path":scope["path"],"bytes":len(message.get("body",b""))})
            await send(message)
        return await app(scope,receive,counted)

    listener=socket.socket()
    listener.bind(("127.0.0.1",0))
    print(json.dumps({"url":f"http://127.0.0.1:{listener.getsockname()[1]}"}),flush=True)
    uvicorn.Server(uvicorn.Config(measure,log_level="error")).run(sockets=[listener])


if __name__=="__main__":
    serve()
