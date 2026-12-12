"""WhiteNoise serves a Vite worker to two ordinary local browser surfaces."""
import json
import os
import subprocess
from pathlib import Path
from socketserver import ThreadingMixIn
from tempfile import TemporaryDirectory
from threading import Thread
from wsgiref.simple_server import WSGIServer, make_server

from whitenoise import WhiteNoise

ENTRY = """const config = JSON.parse(document.getElementById("job").textContent);
const mode = crossOriginIsolated ? "shared" : "copy";
const status = window.runState = {mode, isolated: crossOriginIsolated, finished: false};
const image = document.getElementById("partner-badge");
const ready = image ? new Promise(resolve => {
  image.onload = () => resolve(true);
  image.onerror = () => resolve(false);
  image.src = config.badge;
}) : Promise.resolve(null);
const worker = new Worker(config.worker, {type:"module"});
const buffer = mode === "shared" ? new SharedArrayBuffer(32768) : new ArrayBuffer(32768);
worker.onerror = async () => {
  status.error = "worker unavailable";
  status.badge = await ready;
  status.finished = true;
  if (parent !== window) parent.postMessage(status, config.partner);
};
worker.onmessage = async event => {
  status.workerIsolated = event.data.isolated;
  status.childIsolated = event.data.childIsolated;
  if (event.data.error) status.error = event.data.error;
  status.result = (new Uint32Array(event.data.buffer || buffer))[8191];
  status.returnBytes = event.data.buffer?.byteLength || 0;
  status.badge = await ready;
  status.finished = true;
  document.querySelector("output").textContent = status.result;
  if (parent !== window) parent.postMessage(status, config.partner);
};
worker.postMessage({buffer, inner:config.inner, shared:mode === "shared"});"""
WORKER = """self.onmessage = event => {
  const child = new Worker(event.data.inner, {type:"module"});
  child.onerror = () => self.postMessage({isolated:crossOriginIsolated, error:"analysis worker unavailable"});
  child.onmessage = output => {
    self.postMessage({...output.data, isolated:crossOriginIsolated});
    child.terminate();
  };
  child.postMessage(event.data);
};"""
INNER = """import {fill} from './measure.js';
self.onmessage = event => {
  const values = new Uint32Array(event.data.buffer);
  fill(values);
  if (event.data.shared) {
    self.postMessage({childIsolated:crossOriginIsolated});
  } else {
    self.postMessage({childIsolated:crossOriginIsolated, buffer:values.buffer});
  }
};"""
PARTNER_BADGE = b'<svg xmlns="http://www.w3.org/2000/svg" width="60" height="22"><rect width="60" height="22" fill="green"/></svg>'


class ThreadedServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True


def build(root):
    for file, text in {
        "entry.js": ENTRY, "trace-engine.js": WORKER, "gradient-solver.js": INNER,
        "measure.js": "export function fill(values){for(let i=0;i<values.length;i++)values[i]=i*5+9;}",
        "trace-aid.js": 'export const deskLabel="Measure";',
    }.items():
        (root / file).write_text(text)
    config = {"build": {"manifest": "manifest.json", "outDir": "published",
                        "rollupOptions": {"input": ["entry.js", "trace-engine.js", "gradient-solver.js", "trace-aid.js"]}}}
    (root / "vite.config.mjs").write_text("export default " + json.dumps(config))
    subprocess.run(["node", os.environ["DS_VITE_BIN"], "build", "--logLevel", "error"],
                   cwd=root, check=True, stdout=subprocess.DEVNULL)
    published = root / "published"
    return published, json.loads((published / "manifest.json").read_text())


def run(root, injected_headers=None):
    published, manifest = build(root)
    def route(name):
        return "/pub/" + manifest[name]["file"]
    worker_route = route("trace-engine.js")
    inner_route = route("gradient-solver.js")
    worker_entry = route("entry.js")
    auxiliary = route("trace-aid.js")
    holder = {}

    def partner(environ, start_response):
        if environ["PATH_INFO"] == "/badge.svg":
            body, kind = PARTNER_BADGE, "image/svg+xml"
        else:
            source = json.dumps(holder["origin"])
            body = (
                '<!doctype html><meta charset="utf-8"><title>Partner reports</title><script>'
                'window.preview=null;window.addEventListener("message", event => {'
                f'if(event.origin==={source})window.preview=event.data;'
                '});</script>'
                f'<iframe src="{holder["origin"]}/preview"></iframe>'
            ).encode()
            kind = "text/html"
        start_response("200 OK", [("Content-Type", kind)])
        return [body]

    def mapping(environ, start_response):
        path = environ["PATH_INFO"]
        contents = {"/studio": "/pub/studio.html", "/preview": "/pub/preview.html"}
        if path in contents:
            start_response("302 Found", [("Location", contents[path])])
            return [b""]
        if path == "/audit":
            start_response("200 OK", [("Content-Type", "application/json")])
            return [json.dumps({"worker": worker_route, "inside": inner_route, "entry": worker_entry, "other": auxiliary}).encode()]
        start_response("404 Not Found", [])
        return [b""]

    def headers(response, file, url):
        if injected_headers:
            injected_headers(response, url, worker_route, inner_route)
        elif url == "/pub/studio.html":
            response["Cross-Origin-Opener-Policy"] = "same-origin"
            response["Cross-Origin-Embedder-Policy"] = "require-corp"

    with make_server("127.0.0.1", 0, partner, server_class=ThreadedServer) as second:
        partner_url = f"http://127.0.0.1:{second.server_port}"
        for kind in ("studio", "preview"):
            data = json.dumps({"worker": worker_route, "inner": inner_route, "badge": partner_url + "/badge.svg", "partner": partner_url})
            logo = '<img id="partner-badge" alt="Partner badge" width="60" height="22">' if kind == "preview" else ""
            (published / (kind + ".html")).write_text(
                '<!doctype html><meta charset="utf-8"><title>Measure workbench</title>'
                '<link rel="icon" href="data:,"><output></output>' + logo
                + f'<script id="job" type="application/json">{data}</script>'
                f'<script type="module" src="{worker_entry}"></script>'
            )
        app = WhiteNoise(mapping, root=published, prefix="pub", add_headers_function=headers, allow_all_origins=False)
        with make_server("127.0.0.1", 0, app, server_class=ThreadedServer) as first:
            holder["origin"] = f"http://127.0.0.1:{first.server_port}"
            thread = Thread(target=second.serve_forever, daemon=True)
            thread.start()
            print(json.dumps({"url": holder["origin"], "partner": partner_url}), flush=True)
            try:
                first.serve_forever()
            finally:
                second.shutdown()
                thread.join()


if __name__ == "__main__":
    with TemporaryDirectory() as temp:
        run(Path(temp))
