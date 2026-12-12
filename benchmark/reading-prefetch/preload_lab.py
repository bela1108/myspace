"""Django-HTMX4 preview of optical readings."""
import json
import os
import subprocess
from pathlib import Path
from socketserver import ThreadingMixIn
from tempfile import TemporaryDirectory
from wsgiref.simple_server import WSGIServer, make_server

ACTIONS = """const load = document.getElementById("load");
document.getElementById("expanded").onclick = () => load.setAttribute("hx-select", "#expanded-report");
document.getElementById("spectral").onclick = () => {
  load.setAttribute("hx-headers", '{"X-Lab-Units":"db"}');
};"""


class ThreadedServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True


def build(root):
    (root / "actions.js").write_text(ACTIONS)
    config = {"build": {"manifest": "manifest.json", "outDir": "published",
                        "rollupOptions": {"input": "actions.js"}}}
    (root / "vite.config.mjs").write_text("export default " + json.dumps(config))
    subprocess.run(["node", os.environ["DS_VITE_BIN"], "build", "--logLevel", "error"],
                   cwd=root, check=True, stdout=subprocess.DEVNULL)
    published = root / "published"
    asset = published / json.loads((published / "manifest.json").read_text())["actions.js"]["file"]
    return asset, "/preview-actions/" + asset.name


def run(root, preload_override=None):
    import django
    import django_htmx
    from django.conf import settings

    settings.configure(
        SECRET_KEY="preview-lab",
        ALLOWED_HOSTS=["127.0.0.1"],
        ROOT_URLCONF=__name__,
        MIDDLEWARE=["django_htmx.middleware.HtmxMiddleware"],
    )
    django.setup()
    from django.core.wsgi import get_wsgi_application
    from django.http import Http404, HttpResponse, JsonResponse
    from django.urls import path

    static = Path(django_htmx.__file__).resolve().parent / "static/django_htmx"
    module_file, module_path = build(root)
    requests = []

    def respond(body, content_type="text/html"):
        out = HttpResponse(body, content_type=content_type)
        out["Cache-Control"] = "no-store"
        return out

    def script(file):
        return lambda request: respond(file.read_bytes(), "text/javascript")

    def sheet(request, action_path):
        trigger = '' if request.GET.get("nohover") == "1" else 'hx-preload="mouseenter"'
        return respond(f"""<!doctype html><title>Optical readings</title>
<link rel="icon" href="data:,"><script src="/htmx.js"></script><script src="/preload.js"></script>
<script type="module" src="{module_path}"></script><body hx-ext="preload">
<h1>Optical readings</h1>
<button type="button" id="expanded">Full proof</button>
<button type="button" id="spectral">Read in dB</button>
<form id="choices">
  <label>Band <input id="band" name="band" value="near"></label>
  <input type="hidden" name="tag" value="blue">
  <input type="hidden" name="tag" value="amber">
  <button id="load" type="button" hx-get="{action_path}" hx-target="#output" hx-include="#choices" {trigger}>Read</button>
</form>
<div id="output">Pending</div>
""")

    def reading(request):
        values = request.GET.getlist("band")
        tags = request.GET.getlist("tag")
        kind = request.htmx.request_type or "plain"
        units = request.headers.get("X-Lab-Units", "raw")
        if len(values) != 1 or tags != ["blue", "amber"]:
            body = '<p id="invalid">That selection cannot be read.</p>'
        elif values[0] in {"near", "far"}:
            body = (
                f'<article data-band="{values[0]}" data-units="{units}" data-kind="{kind}">'
                f'Optical reading {values[0]} · {units}</article>'
            )
            if kind != "partial":
                body = f'<!doctype html><title>Proof</title><main id="expanded-report">{body}</main>'
        else:
            raise Http404
        out = respond(body)
        out["Vary"] = "HX-Request-Type, X-Lab-Units"
        requests.append({"url": request.get_full_path(), "bands": values, "tags": tags,
                         "type": kind, "units": units, "bytes": len(out.content)})
        return out

    global urlpatterns
    urlpatterns = [
        path("preview/sheet", lambda request: sheet(request, "reading?band=far&tag=preset")),
        path("preview/framing", lambda request: sheet(request, "/preview/reading")),
        path("preview/reading", reading),
        path("htmx.js", script(static / "htmx-4.min.js")),
        path("preload.js", script(Path(preload_override) if preload_override else static / "ext/hx-preload-4.min.js")),
        path(module_path.removeprefix("/"), script(module_file)),
        path("audit", lambda request: JsonResponse({"requests": requests})),
    ]
    with make_server("127.0.0.1", 0, get_wsgi_application(), server_class=ThreadedServer) as server:
        print(json.dumps({"url": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    with TemporaryDirectory() as workspace:
        run(Path(workspace))
