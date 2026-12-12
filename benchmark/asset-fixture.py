"""Build a Vite release and serve it through Django Vite or WhiteNoise."""
import argparse
import gzip
import json
import os
from pathlib import Path
import random
import subprocess
from tempfile import TemporaryDirectory
from wsgiref.simple_server import make_server


SOURCE = {
    "src/color.css": ".swatch{color:rgb(166,14,25);min-height:30px}",
    "src/left.css": ".swatch{color:rgb(20,60,160);min-height:42px}",
    "src/right.css": "#secondary{font-weight:700}",
    "src/state.ts": (
        "import './color.css';"
        "export function ready(id: string) { document.getElementById(id)!.dataset.active = 'yes'; }"
    ),
    "src/left.ts": "import {ready} from './state'; import './left.css'; ready('primary');",
    "src/right.ts": "import {ready} from './state'; import './right.css'; ready('secondary');",
    "src/detail.css": "#analysis{min-height:42px;color:rgb(20,60,160)}",
    "src/detail.ts": (
        "import './detail.css';"
        "export function show() { const x = document.getElementById('analysis')!;"
        "x.textContent = 'ready'; x.hidden = false; }"
    ),
    "src/optional.ts": (
        "export function audit() { document.getElementById('audit')!.textContent = 'audit ready'; }"
    ),
    "src/shell.ts": (
        "const show = () => import('./detail').then(m => m.show());"
        "document.getElementById('show')!.addEventListener('click',show);"
        "document.getElementById('activate-audit')!.addEventListener('click',"
        "() => import('./optional').then(m => m.audit()));"
        "if (location.search === '?section=analysis') show();"
    ),
}


def build(root):
    vite = Path(os.environ.get("DS_VITE_BIN") or (
        Path(__file__).resolve().parent / "runtime/vite/node_modules/vite/bin/vite.js"
    ))
    for relative, content in SOURCE.items():
        destination = root / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(content)
    # A deterministic payload makes representation differences visible without
    # dependencies on the bandwidth of an external asset server.
    rng = random.Random(7121)
    data = "".join((" telemetry-point-" + str(rng.randrange(80000))) for _ in range(4800))
    (root / "src" / "payload.ts").write_text(
        "const payload = document.getElementById('payload')!;"
        "const prefix = payload.dataset.prefix!;"
        "payload.dataset.points = String((" + json.dumps(data) + ").split('\\u00a0')"
        ".filter(point => point.startsWith(prefix)).length);"
    )
    (root / "vite.config.mjs").write_text(
        "export default {base: '/static/', build: {outDir: 'published', manifest: 'manifest.json',"
        "sourcemap: true, rollupOptions: {input: {left:'src/left.ts',right:'src/right.ts',"
        "shell:'src/shell.ts',payload:'src/payload.ts'}}}};"
    )
    subprocess.run(
        ["node", str(vite), "build", "--logLevel", "error"],
        cwd=root,
        check=True,
        stdout=subprocess.DEVNULL,
    )
    release = root / "published"
    manifest = json.loads((release / "manifest.json").read_text())
    return release, manifest


def django_app(published):
    import django
    from django.conf import settings

    settings.configure(
        SECRET_KEY="local-fixture",
        ALLOWED_HOSTS=["127.0.0.1"],
        ROOT_URLCONF=__name__,
        INSTALLED_APPS=["django.contrib.staticfiles", "django_vite"],
        STATIC_URL="/static/",
        STATIC_ROOT=published,
        DJANGO_VITE={"default": {"dev_mode": False, "manifest_path": published / "manifest.json"}},
        TEMPLATES=[{
            "BACKEND": "django.template.backends.django.DjangoTemplates", "APP_DIRS": True,
        }],
    )
    django.setup()

    from django.core.wsgi import get_wsgi_application
    from django.http import HttpResponse
    from django.template import engines
    from django.urls import path, re_path
    from django.views.static import serve

    def render(request, mode):
        assets = {
            "left": "{% vite_asset 'src/left.ts' %}",
            "right": "{% vite_asset 'src/right.ts' %}",
            "pair": "{% vite_asset 'src/left.ts' %}{% vite_asset 'src/right.ts' %}",
            "reverse": "{% vite_asset 'src/right.ts' %}{% vite_asset 'src/left.ts' %}",
            "shell": "{% vite_asset 'src/shell.ts' %}",
        }[mode]
        source = (
            "{% load django_vite %}<!doctype html><title>Signal review</title>" + assets
            + '<p id="primary" class="swatch">Primary</p><p id="secondary">Secondary</p>'
            + '<button id="show">Show analysis</button><button id="activate-audit">Audit</button>'
            + '<p id="analysis" hidden></p><output id="audit"></output>'
        )
        template = engines["django"].from_string(source)
        return HttpResponse(template.render({}, request))

    global urlpatterns
    urlpatterns = [
        path("preview/<str:mode>/", render),
        re_path(r"^static/(?P<path>.*)$", serve, {"document_root": published}),
    ]
    return get_wsgi_application()


def white_app(published, manifest, mode):
    from whitenoise import WhiteNoise
    import brotli

    payload_url = "/static/" + manifest["src/payload.ts"]["file"]
    for path in sorted((published / "assets").glob("*.js")):
        raw = path.read_bytes()
        gzip_payload = gzip.compress(raw, mtime=0)
        brotli_payload = brotli.compress(raw)
        if mode == "stale" and "/static/" + path.relative_to(published).as_posix() == payload_url:
            source = raw.replace(b"telemetry-point-", b"obsolete-point-")
            brotli_payload = brotli.compress(source)
        path.with_suffix(path.suffix + ".gz").write_bytes(gzip_payload)
        path.with_suffix(path.suffix + ".br").write_bytes(brotli_payload)
    if mode in {"map-orphans", "maps-unfiltered"}:
        for path in (published / "assets").glob("*.map"):
            raw = path.read_bytes()
            path.with_suffix(path.suffix + ".gz").write_bytes(gzip.compress(raw, mtime=0))
            path.with_suffix(path.suffix + ".br").write_bytes(brotli.compress(raw))
            if mode == "map-orphans":
                path.unlink()
    if mode == "uncompressed":
        for path in (published / "assets").iterdir():
            if path.suffix in {".br", ".gz", ".map"}:
                path.unlink()
    html = (
        f'<!doctype html><title>Signal export</title><p id="payload" data-prefix="telemetry-"></p>'
        f'<script src="{payload_url}" type="module"></script>'
    ).encode()

    def app(environ, start_response):
        if environ["PATH_INFO"] == "/preview/":
            start_response("200 OK", [("Content-Type", "text/html"), ("Cache-Control", "no-store")])
            return [html]
        start_response("404 Not Found", [("Content-Type", "text/plain")])
        return [b"not found"]

    exposed = WhiteNoise(app, root=published, prefix="/static/", max_age=0)

    def browser_encoding_fixture(environ, start_response):
        encoding = environ.get("HTTP_X_FIXTURE_EDGE_ENCODING")
        if encoding in {"identity", "gzip", "br"}:
            environ["HTTP_ACCEPT_ENCODING"] = encoding
        return exposed(environ, start_response)

    return browser_encoding_fixture


def run(root, backend, mode):
    published, manifest = build(root)
    app = django_app(published) if backend == "django-vite" else white_app(published, manifest, mode)
    with make_server("127.0.0.1", 0, app) as server:
        print(json.dumps({
            "origin": f"http://127.0.0.1:{server.server_port}",
            "manifest": manifest,
            "published": str(published),
        }), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("backend", choices=["django-vite", "whitenoise"])
    args.add_argument("--mode", default="normal")
    opt = args.parse_args()
    with TemporaryDirectory(prefix="asset-backend-") as directory:
        run(Path(directory), opt.backend, opt.mode)
