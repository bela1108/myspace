from __future__ import annotations

import json
from pathlib import Path
import socket
from threading import Event

from flask import Flask, stream_template_string, url_for
from werkzeug.serving import make_server


HERE = Path(__file__).resolve().parent
DIST = HERE / "dist"
ASSETS = json.loads((DIST / "pictures.json").read_text())
app = Flask(__name__, static_folder=str(DIST), static_url_path="/compiled")
GATES = {}

PAGE = """<!doctype html><html><head>
<meta name=viewport content="width=device-width, initial-scale=1">
<title>Workshop proof</title>
{% for hint in hints %}
<link rel=preload as=image{% if hint.media %} media="{{ hint.media }}"{% endif %}
  {% if hint.group %} imagesrcset="{{ hint.group }}" imagesizes="{{ hint.size }}"{% else %} href="{{ hint.url }}"{% endif %}>
{% endfor %}
<script type=module src="{{ entry }}"></script>
</head><body><h1 id=intro>Print shop proof</h1>
<p>The crop should match the label on your approval card.</p>
<!-- {{ padding }} -->
{% for _ in wait() %}
<picture>
<source media="(max-width: 700px)" srcset="{{ compact }}" sizes="320px">
<img id=proof src="{{ fallback }}" srcset="{{ full }}" sizes="800px"
     alt="Workprint for approval" width=800 height=400>
</picture>
{% endfor %}
</body></html>"""


@app.get("/proof/<token>")
def proof(token):
    gate = GATES.setdefault(token, Event())

    def wait():
        try:
            if not gate.wait(6):
                raise RuntimeError("Browser probe did not release the next template region")
            yield None
        finally:
            GATES.pop(token, None)

    def file(key):
        return url_for("static", filename=ASSETS[key])

    compact = f"{file('compact-320')} 320w, {file('compact-640')} 640w"
    full = f"{file('full-800')} 800w, {file('full-1600')} 1600w"
    fallback = file("full-800")
    hints = [{"url": fallback}]
    return stream_template_string(
        PAGE,
        hints=hints, compact=compact, full=full, fallback=fallback, wait=wait,
        entry=file("entry"), padding="0" * 1800,
    )


@app.post("/release/<token>")
def release(token):
    GATES[token].set()
    return "", 204


if __name__ == "__main__":
    with socket.create_server(("127.0.0.1", 0)) as listener:
        print(json.dumps({"port": listener.getsockname()[1]}), flush=True)
        make_server("127.0.0.1", listener.getsockname()[1], app, threaded=True, fd=listener.fileno()).serve_forever()
