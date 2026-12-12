"""WhiteNoise publishes two Vite service workers for independent offline sections."""
import json
import os
import subprocess
from pathlib import Path
from socketserver import ThreadingMixIn
from tempfile import TemporaryDirectory
from wsgiref.simple_server import WSGIServer, make_server

from whitenoise import WhiteNoise

AREAS = ("catalog", "reports")
CLIENT = """const info = JSON.parse(document.getElementById('config').textContent);
window.installation = {finished:false};
try {
  const registration = await navigator.serviceWorker.register(info.script, {scope:info.scope, type:'module'});
  await navigator.serviceWorker.ready;
  if (!navigator.serviceWorker.controller) {
    await new Promise(resolve => navigator.serviceWorker.addEventListener('controllerchange', resolve, {once:true}));
  }
  window.installation = {finished:true, scope:new URL(registration.scope).pathname,
    script:new URL(navigator.serviceWorker.controller.scriptURL).pathname};
} catch (error) {
  window.installation = {finished:true, error:error.name};
}
"""
WORKER = """const section = %SECTION%;
const cacheName = %CACHE%;
const item = '/stored-page';
self.addEventListener('install', event => event.waitUntil((async () => {
  const cache = await caches.open(cacheName);
  const response = await fetch('/sample/' + section);
  await cache.put(item, response);
  await self.skipWaiting();
})()));
self.addEventListener('activate', event => event.waitUntil(self.clients.claim()));
self.addEventListener('fetch', event => {
  if (event.request.mode !== 'navigate') return;
  event.respondWith((async () => {
    try {
      const result = await fetch(event.request);
      if (result.ok) return result;
    } catch {}
    const cache = await caches.open(cacheName);
    return (await cache.match(item)) || new Response('No offline copy', {status:503});
  })());
});
"""


class ThreadedServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True


def build(root, cache_name=None, worker_transform=None):
    style = {"build": {"manifest": "manifest.json", "outDir": "published",
                       "rollupOptions": {"input": ["boot.js", *[f"{area}.js" for area in AREAS]]}}}
    (root / "vite.config.mjs").write_text("export default " + json.dumps(style))
    (root / "boot.js").write_text(CLIENT)
    for area in AREAS:
        script = WORKER.replace("%SECTION%", json.dumps(area))
        script = script.replace("%CACHE%", json.dumps(cache_name(area) if cache_name else "reader"))
        (root / f"{area}.js").write_text(worker_transform(script, area) if worker_transform else script)
    subprocess.run(["node", os.environ["DS_VITE_BIN"], "build", "--logLevel", "error"],
                   cwd=root, check=True, stdout=subprocess.DEVNULL)
    output = root / "published"
    files = json.loads((output / "manifest.json").read_text())
    return output, {name: "/pub/" + files[f"{name}.js"]["file"] for name in ("boot", *AREAS)}


def serve(root, cache_name=None, worker_headers=None, worker_transform=None):
    output, assets = build(root, cache_name, worker_transform)
    paused = False
    visits = []
    samples = []

    def send(status, body, start_response, mime="text/html; charset=utf-8"):
        start_response(status, [("Content-Type", mime), ("Cache-Control", "no-store")])
        return [body.encode()]

    def app(request, start_response):
        nonlocal paused
        path = request["PATH_INFO"]
        if path == "/pause" and request["REQUEST_METHOD"] == "POST":
            paused = True
            return send("200 OK", "Origin paused", start_response, "text/plain")
        if path == "/audit":
            return send("200 OK", json.dumps({"visits":visits, "assets":assets, "samples":samples}), start_response, "application/json")
        area = path.rsplit("/",1)[-1]
        if path.startswith("/sample/") and area in AREAS:
            body = f"<!doctype html><title>Stored reader</title><p id='offline'>Stored {area}</p>"
            samples.append({"name": area, "bytes": len(body.encode())})
            return send("200 OK", body, start_response)
        if path.startswith("/desk/") and path.endswith("/proof"):
            visits.append([path, paused])
            if paused:
                return send("503 Service Unavailable", "<!doctype html><title>Origin paused</title><p id='pause'>Origin paused</p>", start_response)
            return send("200 OK", "<!doctype html><title>Live reader</title><p>Live page</p>", start_response)
        area = path.strip("/").split("/")[-1]
        if path.startswith("/desk/") and area in AREAS:
            info = json.dumps({"script":assets[area],"scope":f"/desk/{area}/"})
            return send("200 OK", f'<!doctype html><meta charset="utf-8"><title>Reader</title>'
                        f'<link rel="icon" href="data:,"><h1>{area}</h1>'
                        f'<script type="application/json" id="config">{info}</script>'
                        f'<script type="module" src="{assets["boot"]}"></script>', start_response)
        return send("404 Not Found", "Not found", start_response)

    def headers(response, path, url):
        if worker_headers:
            worker_headers(response, url, assets)

    main = WhiteNoise(app, root=output, prefix="pub", add_headers_function=headers, allow_all_origins=False)
    with make_server("127.0.0.1", 0, main, server_class=ThreadedServer) as server:
        print(json.dumps({"url": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    with TemporaryDirectory() as root:
        serve(Path(root))
