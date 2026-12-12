"""Color scheme asset test with an unrelated session preference changing on each visit."""
from __future__ import annotations

import json
from pathlib import Path
import socket

from flask import Flask, make_response, render_template_string, request, session, url_for
from werkzeug.serving import make_server


HERE = Path(__file__).resolve().parent
DIST = HERE / "dist"
STYLE_DIST = HERE / "theme-dist"
THEME_ASSETS = {
    metadata["name"]: STYLE_DIST / metadata["css"][0]
    for metadata in json.loads((STYLE_DIST / ".vite" / "manifest.json").read_text()).values()
    if metadata.get("css")
}
ENTRY = json.loads((DIST / ".vite" / "manifest.json").read_text())["signal.js"]["file"]
app = Flask(__name__, static_folder=str(DIST), static_url_path="/built")
app.config["SECRET_KEY"] = "localhost-theme-experiment"


@app.get("/")
def default():
    return "Calibration theme experiment"


@app.post("/change")
def change():
    scheme = request.form["scheme"]
    assert scheme in {"light", "dark"}
    session["scheme"] = scheme
    session["recents_marker"] = request.form["marker"]
    return "", 204


@app.get("/view/baseline/<int:visit>")
def view(visit):
    markup = '''<!doctype html><meta charset=utf-8><title>Calibration viewer</title>
    <link rel=stylesheet href="{{ style }}">
    <script type=module src="{{ entry }}"></script>
    <section id=viewer aria-label="Calibration viewer">
    <h1 id=status>Calibration viewer</h1>
    <p id=marker>{{ marker }}</p>
    <div class=band data-band=42>Calibration band 42</div>
    </section>'''
    response = make_response(render_template_string(
        markup, style=url_for("style"),
        entry=url_for("static", filename=ENTRY), marker=session.get("recents_marker", ""),
    ))
    response.headers["Cache-Control"] = "private, no-store"
    return response


@app.get("/styles/baseline/viewer.css")
def style():
    scheme = session.get("scheme", "light")
    response = app.response_class(THEME_ASSETS[scheme].read_bytes(), mimetype="text/css")
    response.headers["Cache-Control"] = "public, max-age=600"
    return response


if __name__ == "__main__":
    with socket.create_server(("127.0.0.1", 0)) as listener:
        print(json.dumps({"port": listener.getsockname()[1]}), flush=True)
        server = make_server("127.0.0.1", listener.getsockname()[1], app, fd=listener.fileno())
        server.serve_forever()
