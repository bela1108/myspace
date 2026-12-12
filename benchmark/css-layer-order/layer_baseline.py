"""Run Django Compressor on ordinary CSS layer and import fixtures."""
import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import json
import re


LAYERS = "@layer reset, colors, surface;"
IMPORT = '@import url("charts/warm.css") layer(colors) supports(display: grid) screen and (min-width: 850px);'
SHEETS = {
    "base.css": LAYERS + "\n"
                "@layer reset { .sample { color: rgb(23,65,95); outline: 1px dashed; } }",
    "panel.css": IMPORT + "\n"
                 "@layer surface { .sample { letter-spacing: 2px; } }",
    "charts/warm.css": ".sample { color: rgb(213,86,42); background-color: rgb(240,219,201); }",
}


def build(output, implicit=False):
    import django
    from django.conf import settings
    static = output / "site" / "static"
    static.mkdir(parents=True, exist_ok=True)
    for name, text in SHEETS.items():
        target = static / name
        target.parent.mkdir(parents=True, exist_ok=True)
        if implicit and name == "base.css":
            text = text.removeprefix(LAYERS + "\n")
        target.write_text(text, encoding="utf-8")

    settings.configure(
        SECRET_KEY="local-fixture",
        INSTALLED_APPS=["django.contrib.staticfiles", "compressor"],
        STATIC_ROOT=static,
        STATIC_URL="/static/",
        STATICFILES_FINDERS=[
            "django.contrib.staticfiles.finders.FileSystemFinder",
            "django.contrib.staticfiles.finders.AppDirectoriesFinder",
            "compressor.finders.CompressorFinder",
        ],
        COMPRESS_ROOT=static,
        COMPRESS_URL="/static/",
        COMPRESS_ENABLED=True,
        TEMPLATES=[{"BACKEND": "django.template.backends.django.DjangoTemplates", "APP_DIRS": True}],
    )
    django.setup()
    from django.template import engines
    tags = '<link rel="stylesheet" href="/static/base.css"><link rel="stylesheet" href="/static/panel.css">'
    template = engines["django"].from_string(
        "{% load compress %}{% compress css %}" + tags + "{% endcompress %}"
    )
    rendered = template.render({})
    name = re.search(r'href="/static/([^"]+)"', rendered)[1]
    source = (static / name).read_text(encoding="utf-8")

    html = '<!doctype html><meta charset=utf-8><title>Release chart</title>' + rendered
    html += '<h1>Chart</h1><div class="sample">Wide layout legend</div>'
    (output / "site" / "index.html").write_text(html, encoding="utf-8")
    return {"site": str(output / "site"), "tags": rendered, "generated_css": source}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--serve", action="store_true")
    parser.add_argument("--implicit", action="store_true")
    options = parser.parse_args()
    result = build(options.output.resolve(), options.implicit)
    if options.serve:
        with ThreadingHTTPServer(("127.0.0.1", 0), partial(SimpleHTTPRequestHandler, directory=result["site"])) as server:
            result["origin"] = f"http://127.0.0.1:{server.server_port}"
            print(json.dumps(result), flush=True)
            server.serve_forever()
    else:
        print(json.dumps(result, indent=2))
