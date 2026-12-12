"""Loopback Django application rendering genuine Webpack build references."""
from collections import Counter
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory
from wsgiref.simple_server import make_server
import argparse
import gzip
import json
import subprocess


def start(root, cache, release_format):
    subprocess.run(["node", str(Path(__file__).with_name("webpack-release.mjs")), str(root)], check=True)
    active = root / "active.json"
    copyfile(root / "A.json", active)
    import django
    from django.conf import settings

    published = root / "public"
    if release_format != "raw":
        for release in ("A", "B"):
            path = root / (release + ".json")
            manifest = json.loads(path.read_text())
            packed = {}
            for name, values in manifest["assets"].items():
                name_gz = name + ".gz"
                (published / name_gz).write_bytes(gzip.compress((published / name).read_bytes(), mtime=0))
                packed[name_gz] = {"name": name_gz, "publicPath": values["publicPath"] + ".gz"}
            manifest["assets"] = packed
            manifest["chunks"] = {key: [name + ".gz" for name in values] for key, values in manifest["chunks"].items()}
            path.write_text(json.dumps(manifest))
        copyfile(root / "A.json", active)
    settings.configure(
        SECRET_KEY="webpack-fixture-only",
        ALLOWED_HOSTS=["127.0.0.1"],
        ROOT_URLCONF=__name__,
        INSTALLED_APPS=["django.contrib.staticfiles", "webpack_loader"],
        TEMPLATES=[{
            "BACKEND": "django.template.backends.django.DjangoTemplates",
            "APP_DIRS": True,
            "OPTIONS": {"context_processors": ["django.template.context_processors.request"]},
        }],
        STATIC_URL="/static/",
        STATIC_ROOT=published,
        WEBPACK_LOADER={"DEFAULT": {
            "CACHE": cache,
            "STATS_FILE": str(active),
            "LOADER_CLASS": "__main__.MeasuredLoader",
        }},
    )
    django.setup()

    from django.core.wsgi import get_wsgi_application
    from django.http import FileResponse, JsonResponse, HttpResponse
    from django.template import engines
    from django.urls import path, re_path
    from django.views.static import serve
    from webpack_loader.loaders import WebpackLoader

    stats = Counter()
    releases = {"active": "A"}

    class MeasuredLoader(WebpackLoader):
        def load_assets(self):
            stats[releases["active"]] += 1
            return super().load_assets()

    globals()["MeasuredLoader"] = MeasuredLoader
    contexts = {
        "both": (
            '{% render_bundle "beam" is_preload=True skip_common_chunks=True %}'
            '{% render_bundle "beam" skip_common_chunks=True %}'
        ),
        "script": '{% render_bundle "beam" skip_common_chunks=True %}',
        "typed": '{% render_bundle "beam" "js" %}',
        "inspect": (
            '{% get_files "beam" skip_common_chunks=True as descriptors %}'
            '<meta name="asset-count" content="{{ descriptors|length }}">'
            '{% render_bundle "beam" skip_common_chunks=True %}'
        ),
        "duplicate": (
            '{% render_bundle "beam" is_preload=True %}'
            '{% render_bundle "beam" %}'
            '{% render_bundle "beam" %}'
        ),
        "split": (
            '{% render_bundle "beam" is_preload=True skip_common_chunks=True %}'
            '{% render_bundle "beam" skip_common_chunks=True %}'
            '{% render_bundle "panel" skip_common_chunks=True %}'
        ),
        "plain-pair": (
            '{% render_bundle "beam" skip_common_chunks=True %}'
            '{% render_bundle "panel" skip_common_chunks=True %}'
        ),
    }

    def render(request, variant):
        template = engines["django"].from_string(
            '{% load webpack_loader %}<!doctype html><title>Beam receiver</title>'
            + '<p id="beam" data-prefix="sample-">Connecting...</p><button id="panel">Panel</button>'
            + contexts[variant]
        )
        return HttpResponse(template.render({}, request), headers={"Cache-Control": "no-store"})

    def activate(request, release):
        if request.method != "POST" or release not in {"A", "B"}:
            return HttpResponse(status=405)
        pending = root / "release-pending.json"
        copyfile(root / (release + ".json"), pending)
        pending.replace(active)
        releases["active"] = release
        return JsonResponse(releases)

    def release_asset(request, path):
        if release_format == "encoded" and path.endswith(".js.gz"):
            candidate = published / path
            if candidate.parent == published and candidate.is_file():
                out = FileResponse(candidate.open("rb"), content_type="application/javascript",
                                   headers={"Content-Encoding": "gzip"})
                out["Cache-Control"] = "public, max-age=3600, immutable"
                return out
        out = serve(request, path, document_root=published)
        if out.status_code == 200:
            out["Cache-Control"] = "public, max-age=3600, immutable"
        return out

    global urlpatterns
    urlpatterns = [
        path("preview/<str:variant>/", render),
        path("activate/<str:release>/", activate),
        path("stats/", lambda request: JsonResponse(dict(reads=stats, **releases))),
        re_path(r"^static/(?P<path>.*)$", release_asset),
    ]
    app = get_wsgi_application()
    with make_server("127.0.0.1", 0, app) as server:
        print(json.dumps({"origin": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fresh", action="store_true")
    parser.add_argument("--release-format", choices=["raw", "packed", "encoded"], default="raw")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="webpack-loader-browser-") as directory:
        start(Path(directory), not args.fresh, args.release_format)
