"""Two tiny classic scripts consumed by an actual Django compressor template."""
import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re


PARTS = {
    "reports.js": """\
"use strict";
var reportsCount = 7;
function reportMode() { return this === undefined ? "strict" : "legacy"; }
globalThis.steps.push("reports:" + reportMode());
const reportPreset = Object.freeze({title:"Published report"});
try { reportPreset.title = "Preview"; globalThis.writeStatus.push("report:ignored"); }
catch (error) { globalThis.writeStatus.push("report:reported"); }
""",
    "panel.js": """\
var panelCount = 11;
function panelMode() { return this === globalThis ? "legacy" : "strict"; }
globalThis.steps.push("panel:" + panelMode());
const panelPreset = Object.freeze({title:"Published panel"});
try { panelPreset.title = "Preview"; globalThis.writeStatus.push("panel:ignored"); }
catch (error) { globalThis.writeStatus.push("panel:reported"); }
""",
}


def build(output, reverse):
    import django
    from django.conf import settings
    static = output / "site" / "static"
    static.mkdir(parents=True, exist_ok=True)
    names = list(PARTS)
    if reverse:
        names.reverse()
    for name, text in PARTS.items():
        (static / name).write_text(text, encoding="utf-8")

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
    tags = "".join(f'<script src="/static/{name}"></script>' for name in names)
    template = engines["django"].from_string("{% load compress %}{% compress js %}" + tags + "{% endcompress %}")
    rendered = template.render({})
    bundle_name = re.search(r'src="/static/([^"]+)"', rendered)[1]
    source = (static / bundle_name).read_text(encoding="utf-8")

    (output / "site" / "index.html").write_text(
        '<!doctype html><meta charset=utf-8><title>Report status</title>'
        '<div id="status">loading</div><script>globalThis.steps=[];globalThis.writeStatus=[]</script>'
        + rendered
        + '<script>document.querySelector("#status").textContent=JSON.stringify({'
           'steps, writes:writeStatus, scopes:[typeof reportMode,typeof panelMode,typeof reportPreset,typeof panelPreset],'
          'total:(globalThis.reportsCount??0)+(globalThis.panelCount??0)'
          '});</script>',
        encoding="utf-8",
    )
    return {"site": str(output / "site"), "tags": rendered, "generated_js": source}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--reverse", action="store_true")
    parser.add_argument("--serve", action="store_true")
    options = parser.parse_args()
    result = build(options.output.resolve(), options.reverse)
    if options.serve:
        with ThreadingHTTPServer(("127.0.0.1", 0), partial(SimpleHTTPRequestHandler, directory=result["site"])) as server:
            result["origin"] = f"http://127.0.0.1:{server.server_port}"
            print(json.dumps(result), flush=True)
            server.serve_forever()
    else:
        print(json.dumps(result, indent=2))
