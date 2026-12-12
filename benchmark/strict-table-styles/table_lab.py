"""Publish real Mistune tables under a styles policy."""
import json
from wsgiref.simple_server import make_server

import mistune
from mistune.plugins.table import table, table_in_quote

ROWS = 180
SHORT = "# Operator's note\n\nA printed guide is available.\n\n```\n| Rack | 04 |\n| --- | --- |\n```"


def block(name, markers, quoted=False):
    cells = ["| Rack | Label | Setpoint | Note |", "| " + " | ".join(markers) + " |"]
    for i in range(ROWS):
        if i == 0:
            cells.append("| 1 | **Q** | 102 | Pipe \\| gauge |")
        else:
            cells.append(f"| {i+1} | Q | {i+102} | Ready |")
    body = "\n".join(("> " if quoted else "") + line for line in cells)
    return f"## {name}\n\n" + body


FRAGMENTS = (
    block("West cabinet", (":---", ":---:", "---:", ":---")),
    block("Alternate cabinet", ("---:", ":---", ":---:", "---"), quoted=True),
    block("East cabinet", (":---", ":---:", "---:", ":---")),
)


def native(blocks):
    md = mistune.create_markdown(plugins=[table, table_in_quote])
    return [md(source) for source in blocks], ""


def app_for(publisher=native):
    compiled = {}

    def build(kind):
        if kind in compiled:
            return compiled[kind]
        if kind == "reference":
            articles, stylesheet = native(FRAGMENTS)
        else:
            blocks = (SHORT,) if kind == "short" else tuple(reversed(FRAGMENTS)) if kind == "reordered" else FRAGMENTS
            articles, stylesheet = publisher(blocks)
        css = f'<link rel="stylesheet" href="/{kind}/alignment.css">' if stylesheet else ""
        page = (
            '<!doctype html><meta charset="utf-8"><title>Calibration tables</title><link rel="icon" href="data:,">'
            + css + "".join(f'<article data-fragment="{idx}">{article}</article>' for idx, article in enumerate(articles))
        )
        result = {"html": page.encode(), "css": stylesheet.encode()}
        compiled[kind] = result
        return result

    def app(environ, start_response):
        path = environ["PATH_INFO"]
        if path == "/audit":
            payload = json.dumps({name: {key: len(data) for key, data in value.items()}
                                  for name, value in compiled.items()}).encode()
            start_response("200 OK", [("Content-Type", "application/json")])
            return [payload]
        kind = path.split("/")[1] or "strict"
        if kind not in {"strict", "reordered", "short", "reference"}:
            start_response("404 Not Found", [])
            return [b""]
        data = build(kind)
        if path.endswith(".css"):
            start_response("200 OK", [("Content-Type", "text/css"), ("Content-Length", str(len(data["css"])))])
            return [data["css"]]
        headers = [("Content-Type", "text/html; charset=utf-8"), ("Content-Length", str(len(data["html"])))]
        if kind != "reference":
            headers.append(("Content-Security-Policy", "style-src 'self'; style-src-attr 'none'"))
        start_response("200 OK", headers)
        return [data["html"]]

    return app


def serve(publisher=native):
    with make_server("127.0.0.1", 0, app_for(publisher)) as server:
        print(json.dumps({"url": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    serve()
