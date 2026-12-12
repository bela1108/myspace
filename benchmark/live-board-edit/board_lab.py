"""Django-HTMX4 live board with an analyst's unsent note still in the DOM."""
import json
import os
import subprocess
from pathlib import Path
from socketserver import ThreadingMixIn
from tempfile import TemporaryDirectory
from wsgiref.simple_server import WSGIServer, make_server

ROWS = 200
LONG_COPY = "Each review compares the pressure calibration against the preceding instrument register. " * 7
SCRIPT = """const drafts = new WeakSet();
document.addEventListener("input", event => {
  if (event.target.matches("textarea")) drafts.add(event.target);
});
document.addEventListener("DOMContentLoaded", () => {
  const editor = document.getElementById("draft-42");
  const card = document.getElementById("card-42");
  const canvas = card.querySelector("canvas");
  canvas.getContext("2d").fillRect(2, 2, 36, 12);
  window.currentParts = {editor, card, canvas, drafts};
});"""


class ThreadedServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True


def build(root, client):
    (root / "board.js").write_text(client)
    config = {"build": {"manifest": "manifest.json", "outDir": "published",
                        "rollupOptions": {"input": "board.js"}}}
    (root / "vite.config.mjs").write_text("export default " + json.dumps(config))
    subprocess.run(["node", os.environ["DS_VITE_BIN"], "build", "--logLevel", "error"],
                   cwd=root, check=True, stdout=subprocess.DEVNULL)
    output = root / "published"
    file = output / json.loads((output / "manifest.json").read_text())["board.js"]["file"]
    return file, "/published/" + file.name


def row(number, revision, preserve=False):
    textarea = ""
    if number in {42, 183}:
        skip = " hx-morph-skip" if preserve else ""
        textarea = f'<textarea id="draft-{number}"{skip}>Stored note {number}, revision {revision}</textarea>'
    status = "Checked" if revision and number in {42, 181} else "Waiting"
    canvas = '<canvas id="chart-42" width="52" height="18"></canvas>' if number == 42 else ""
    return (
        f'<article id="card-{number}"><h2>Sample {number:03}</h2><strong>{status}</strong>'
        f'{textarea}{canvas}<p>{LONG_COPY}</p></article>'
    )


def board(revision, preserve=False):
    moving = None if not revision else 42
    return (
        '<main id="board"><output id="revision">' + str(revision) + '</output>'
        '<section id="waiting">' + "".join(row(number, revision, preserve) for number in range(ROWS)
                                            if number != moving and not (revision and number == 12))
        + '</section><section id="checked">' + (row(42, revision, preserve) + row(200, revision, preserve) if moving else "")
        + '</section></main>'
    )


def run(root, client=SCRIPT, preserve=False, published_update=None):
    import django
    import django_htmx
    from django.conf import settings

    settings.configure(
        SECRET_KEY="board-lab",
        ALLOWED_HOSTS=["127.0.0.1"],
        ROOT_URLCONF=__name__,
        MIDDLEWARE=["django_htmx.middleware.HtmxMiddleware"],
    )
    django.setup()
    from django.core.wsgi import get_wsgi_application
    from django.http import HttpResponse, JsonResponse
    from django.urls import path

    static = Path(django_htmx.__file__).resolve().parent / "static/django_htmx/htmx-4.min.js"
    file, module = build(root, client)
    seen = []

    def script(asset):
        return lambda request: HttpResponse(asset.read_bytes(), content_type="text/javascript")

    def page(request):
        button = ('<button id="refresh" hx-get="/updates" hx-trigger="board-tick" '
                  'hx-target="#board" hx-swap="outerMorph">Refresh</button>')
        return HttpResponse(
            '<!doctype html><meta charset="utf-8"><title>Sample board</title><link rel="icon" href="data:,">'
            '<script src="/htmx.js"></script>'
            f'<script type="module" src="{module}"></script><h1>Sample board</h1>' + button + board(0, preserve=preserve)
        )

    def updates(request):
        response = published_update(request) if published_update else HttpResponse(board(1, preserve=preserve))
        response["Cache-Control"] = "no-store"
        seen.append({"request_type": request.htmx.request_type, "bytes": len(response.content),
                     "command_bytes": len(response.headers.get("HX-Trigger", "").encode())})
        return response

    global urlpatterns
    urlpatterns = [
        path("", page), path("updates", updates), path("htmx.js", script(static)),
        path(module.removeprefix("/"), script(file)),
        path("audit", lambda request: JsonResponse({"requests": seen})),
    ]
    with make_server("127.0.0.1", 0, get_wsgi_application(), server_class=ThreadedServer) as server:
        print(json.dumps({"url": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    with TemporaryDirectory() as workspace:
        run(Path(workspace))
