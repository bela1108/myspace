"""Local Django-HTMX4 review console for overlapping optimistic responses."""
import json
import os
import subprocess
import time
from pathlib import Path
from socketserver import ThreadingMixIn
from tempfile import TemporaryDirectory
from wsgiref.simple_server import WSGIServer, make_server

SCRIPT = """window.hints = [];
document.addEventListener("htmx:before:request", event => {
  const key = event.target.id;
  requestAnimationFrame(() => {
    const badges = [...document.querySelectorAll(".hx-optimistic [data-ticket]")]
      .filter(node => node.getBoundingClientRect().height > 0).map(node => node.dataset.ticket);
    window.hints.push({key, badges, at: Date.now()});
  });
});"""


class ThreadedServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True


def build(root):
    (root / "recorder.js").write_text(SCRIPT)
    config = {"build": {"manifest": "manifest.json", "outDir": "published",
                        "rollupOptions": {"input": "recorder.js"}}}
    (root / "vite.config.mjs").write_text("export default " + json.dumps(config))
    subprocess.run(["node", os.environ["DS_VITE_BIN"], "build", "--logLevel", "error"],
                   cwd=root, check=True, stdout=subprocess.DEVNULL)
    out = root / "published"
    info = json.loads((out / "manifest.json").read_text())["recorder.js"]
    module = out / info["file"]
    return module, "/published/" + module.name


def content(revision, text):
    return (
        f'<p id="shown" data-revision="{revision}">{text}</p>'
        '<p id="deferred-note" style="display:none">Opened by the notes control</p>'
    )


def run(root, extension_override=None, serial=False):
    import django
    import django_htmx
    from django.conf import settings

    settings.configure(
        SECRET_KEY="review-lab",
        ALLOWED_HOSTS=["127.0.0.1"],
        ROOT_URLCONF=__name__,
        MIDDLEWARE=["django_htmx.middleware.HtmxMiddleware"],
    )
    django.setup()
    from django.core.wsgi import get_wsgi_application
    from django.http import HttpResponse, JsonResponse
    from django.urls import path

    static = Path(django_htmx.__file__).resolve().parent / "static/django_htmx"
    recorder, module_path = build(root)
    trace = []

    def asset(file):
        return lambda request: HttpResponse(file.read_bytes(), content_type="text/javascript")

    def sheet(request, scenario):
        sync = ' hx-sync="#pane:queue all"' if serial else ""
        doc = (
            '<!doctype html><meta charset="utf-8"><title>Review console</title><link rel="icon" href="data:,">'
            '<script src="/htmx.js"></script><script src="/optimistic.js"></script>'
            f'<script type="module" src="{module_path}"></script><body hx-ext="hx-optimistic">'
            '<h1>Review console</h1><output id="feedback" role="status"></output>'
            f'<button id="first" hx-post="/actions/{scenario}/first" hx-target="#pane" hx-swap="innerHTML"'
            f' hx-optimistic="#cue-first"{sync}>First station</button>'
            f'<button id="second" hx-post="/actions/{scenario}/second" hx-target="#pane" hx-swap="innerHTML"'
            f' hx-optimistic="#cue-second"{sync}>Second station</button>'
            '<template id="cue-first"><span data-ticket="first">First station pending</span></template>'
            '<template id="cue-second"><span data-ticket="second">Second station pending</span></template>'
            '<main id="pane">' + content(0, "Nothing selected") + '</main>'
        )
        return HttpResponse(doc)

    def action(request, scenario, ticket):
        target_revision = 1 if ticket == "first" else 2
        accepted = scenario != "reject" or ticket != "first"
        fast = ticket == ("first" if scenario == "reject" else "second")
        started = time.time_ns() // 1_000_000
        time.sleep(0.23 if fast else 0.56)
        if accepted:
            out = HttpResponse(content(target_revision, ticket.title() + " station approved"))
            out["X-Review-Revision"] = str(target_revision)
        else:
            out = HttpResponse("Review declined", status=409)
        trace.append({"scenario": scenario, "ticket": ticket, "status": out.status_code,
                      "at": time.time_ns() // 1_000_000, "start": started, "hx": bool(request.htmx)})
        return out

    global urlpatterns
    urlpatterns = [
        path("workspace/<str:scenario>", sheet),
        path("actions/<str:scenario>/<str:ticket>", action),
        path("htmx.js", asset(static / "htmx-4.min.js")),
        path("optimistic.js", asset(Path(extension_override) if extension_override else static / "ext/hx-optimistic-4.min.js")),
        path(module_path.removeprefix("/"), asset(recorder)),
        path("audit", lambda request: JsonResponse(trace, safe=False)),
    ]
    with make_server("127.0.0.1", 0, get_wsgi_application(), server_class=ThreadedServer) as server:
        print(json.dumps({"url": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    with TemporaryDirectory() as workspace:
        run(Path(workspace))
