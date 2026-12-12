"""Production script compression and two ordinary inert data blocks."""
import argparse
import json
from pathlib import Path
import re
from wsgiref.simple_server import make_server


PREPARE = (
    'globalThis.createCaption=function(data){return data.label+" ("+data.samples+")";};'
    'globalThis.readyCount=(globalThis.readyCount||0)+1;'
)
PANEL = (
    'const rows=document.querySelector("#record"), meta=document.querySelector("#schema");'
    'document.querySelector("#state").textContent=rows&&meta?'
    'createCaption(JSON.parse(rows.textContent))+" | "+JSON.parse(meta.textContent).caption:"Data unavailable";'
)


def start(root):
    import django
    from django.conf import settings
    static = root / "static"
    static.mkdir(parents=True, exist_ok=True)
    (static / "prepare.js").write_text(PREPARE, encoding="utf-8")
    (static / "panel.js").write_text(PANEL, encoding="utf-8")
    settings.configure(
        SECRET_KEY="harmless-fixture",
        ROOT_URLCONF=__name__,
        ALLOWED_HOSTS=["127.0.0.1"],
        STATIC_ROOT=static,
        STATIC_URL="/static/",
        STATICFILES_FINDERS=[
            "django.contrib.staticfiles.finders.FileSystemFinder",
            "django.contrib.staticfiles.finders.AppDirectoriesFinder",
            "compressor.finders.CompressorFinder",
        ],
        INSTALLED_APPS=["django.contrib.staticfiles", "compressor"],
        COMPRESS_ENABLED=True,
        COMPRESS_ROOT=static,
        COMPRESS_URL="/static/",
        TEMPLATES=[{"BACKEND": "django.template.backends.django.DjangoTemplates", "APP_DIRS": True}],
    )
    django.setup()
    from django.core.wsgi import get_wsgi_application
    from django.http import Http404, HttpResponse
    from django.template import engines
    from django.urls import path

    def response(request, release):
        if release not in ("atlas", "market"):
            raise Http404
        engine = engines["django"]
        first, second = [f'<script src="/static/{name}.js"></script>' for name in ("prepare", "panel")]
        theme = {"atlas": "Atlas sample", "market": "Marché sample"}
        record = json.dumps({"label":theme[release], "samples":30 if release == "atlas" else 42},
                            ensure_ascii=False, indent=2)
        schema = json.dumps({"@type":"Dataset", "caption":release + " notes"}, ensure_ascii=False, indent=2)
        inline_a = '<script id="record" type="application/json">\n' + record + '\n</script>'
        inline_b = '<script id="schema" type="application/ld+json">\n' + schema + '\n</script>'
        original = inline_a + first + inline_b + second

        def compress(body):
            return engine.from_string(
                "{% load compress %}{% compress js %}" + body + "{% endcompress %}"
            ).render({}, request)

        markup = compress(original)
        return HttpResponse('<!doctype html><meta charset=utf-8><title>Report</title><p id="state">Waiting</p>' + markup)

    def asset(request, name):
        if name in ("prepare.js", "panel.js") or re.fullmatch(r"CACHE/js/output\.[0-9a-f]+\.js", name):
            file = static / name
            if file.is_file():
                return HttpResponse(file.read_bytes(), content_type="text/javascript",
                                    headers={"Cache-Control": "public, max-age=3600"})
        raise Http404

    global urlpatterns
    urlpatterns = [path("folio/<slug:release>/", response), path("static/<path:name>", asset)]
    with make_server("127.0.0.1", 0, get_wsgi_application()) as server:
        print(json.dumps({"origin": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    start(args.output.resolve())
