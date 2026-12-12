"""Merge three real text stylesheets through the existing Webassets bundle."""
import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path

from webassets import Bundle, Environment


FIXTURES = {
    "latin.css": '@charset "windows-1252";\n.latin::after { content:"Crème €"; }\n'.encode("cp1252"),
    "utf.css": (
        '@charset "windows-1252";\n.utf::after { content:"北門 – ✓"; }\n'
    ).encode("utf-8-sig"),
    "help.css": '.help::after { content:\'@charset "UTF-8";\'; }\n'.encode("utf-8"),
}


def serve(root, reverse):
    root.mkdir(parents=True, exist_ok=True)
    paths = list(FIXTURES)
    if reverse:
        paths[0], paths[1] = paths[1], paths[0]

    for name in paths:
        (root / name).write_bytes(FIXTURES[name])

    error = None
    tags = ""
    env = Environment(str(root), "/")
    env.cache = False
    env.manifest = False
    env.register("card", Bundle(*paths, output="dist/card.css"))
    try:
        env["card"].build(force=True)
        tags = '<link rel="stylesheet" href="dist/card.css">'
    except UnicodeDecodeError as exc:
        error = str(exc)

    html = (
        '<!doctype html><meta charset=utf-8><title>Catalogue cards</title>' + tags
        + '<div class="latin"></div><div class="utf"></div><div class="help"></div>'
    )
    (root / "index.html").write_text(html, encoding="utf-8")
    return {"site": str(root), "error": error, "sheet_count": tags.count("<link")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--reverse", action="store_true")
    parser.add_argument("--serve", action="store_true")
    args = parser.parse_args()
    result = serve(args.output.resolve(), args.reverse)
    if args.serve:
        with ThreadingHTTPServer(("127.0.0.1", 0), partial(SimpleHTTPRequestHandler, directory=result["site"])) as server:
            result["origin"] = f"http://127.0.0.1:{server.server_port}"
            print(json.dumps(result), flush=True)
            server.serve_forever()
    else:
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
