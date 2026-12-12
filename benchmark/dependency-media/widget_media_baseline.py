"""Reproduce two normal widget Media dependency lists on one Django page."""
import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path


SCRIPTS = {
    "static/a-grid.js": "globalThis.paletteA = true;",
    "static/b-setup.js": "globalThis.setupB = true;",
    "static/b-grid.js": "globalThis.paletteB = globalThis.setupB === true;",
    "static/core.js": (
        "globalThis.boots = (globalThis.boots || 0) + 1;"
        "globalThis.shared = {a: globalThis.paletteA === true, b: globalThis.paletteB === true};"
    ),
    "static/a-panel.js": (
        'document.querySelector("#alpha").textContent = globalThis.shared?.a ? "A ready" : "A waiting";'
    ),
    "static/b-panel.js": (
        'document.querySelector("#beta").textContent = globalThis.shared?.b ? "B ready" : "B waiting";'
    ),
}
LAYOUTS = [
    ["/static/a-grid.js", "/static/core.js", "/static/a-panel.js"],
    ["/static/b-setup.js", "/static/b-grid.js", "/released/core.js", "/static/b-panel.js"],
]


def publish(folder, reverse):
    from django.conf import settings
    settings.configure(SECRET_KEY="fixture-only", STATIC_URL="/static/")
    import django
    django.setup()
    from django import forms

    scripts = {**SCRIPTS, "released/core.js": SCRIPTS["static/core.js"]}
    folder.mkdir(parents=True, exist_ok=True)
    for name, content in scripts.items():
        target = folder / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    (folder / "release-index.json").write_text(
        json.dumps({"public_core": ["/static/core.js", "/released/core.js"]}),
        encoding="utf-8",
    )

    menus = LAYOUTS[::-1] if reverse else LAYOUTS
    media = forms.Media(js=menus[0]) + forms.Media(js=menus[1])
    rendered = str(media.render())
    page = (
        '<!doctype html><meta charset=utf-8><title>Record widgets</title>'
        '<div id="alpha">A waiting</div><div id="beta">B waiting</div>'
        + rendered
    )
    (folder / "index.html").write_text(page, encoding="utf-8")
    return {"site": str(folder), "tags": rendered}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--reverse", action="store_true")
    parser.add_argument("--serve", action="store_true")
    args = parser.parse_args()
    report = publish(args.output.resolve(), args.reverse)
    if args.serve:
        with ThreadingHTTPServer(("127.0.0.1", 0), partial(SimpleHTTPRequestHandler, directory=report["site"])) as server:
            print(json.dumps({"origin": f"http://127.0.0.1:{server.server_port}"}), flush=True)
            server.serve_forever()
    else:
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
