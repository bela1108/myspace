"""Flask-Assets bundle with HTML and SVG styles using local CSS namespaces."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from flask import Flask, jsonify, render_template_string
from flask_assets import Bundle, Environment
from werkzeug.serving import make_server

HTML = "http://www.w3.org/1999/xhtml"
SVG = "http://www.w3.org/2000/svg"
XLINK = "http://www.w3.org/1999/xlink"

SOURCES = {
    "form.css": f'''@namespace mark url("{HTML}");
@namespace url("{HTML}");
mark|span.stamp {{ color: rgb(21,46,91); font-size: 19px; }}
.stamp {{ letter-spacing: 3px; }}
mark|span[data-mark="part|A"] {{ font-style: italic; }}
''',
    "graphic.css": f'''@namespace mark url("{SVG}");
@namespace link url("{XLINK}");
@namespace url("{SVG}");
mark|text.stamp {{ fill: rgb(181,41,72); font-size: 18px; }}
@media (min-width: 800px) {{ mark|text.stamp {{ font-size: 22px; }} }}
.stamp {{ letter-spacing: 1px; }}
mark|a[link|href] :is(mark|text.stamp,mark|text.note) {{ font-weight: 700; }}
''',
    "shared.css": '''.shared { visibility: visible; }
.shared[data-mark="part|A"] { opacity: 0.7; }
''',
}

PAGE = """<!doctype html><meta charset="utf-8"><title>Label standards</title>
<link rel="icon" href="data:,">
{% for url in assets %}<link rel="stylesheet" href="{{ url }}">{% endfor %}
<h1>Label standards</h1>
<span class="stamp shared" id="html" data-mark="part|A">Station</span>
<svg width="260" height="112" xmlns="http://www.w3.org/2000/svg"
     xmlns:xlink="http://www.w3.org/1999/xlink" aria-label="Graphic sample">
  <text id="svg" class="stamp shared" x="10" y="25" data-mark="part|A">Station</text>
  <a xlink:href="#html"><text id="linked" class="stamp" x="10" y="60">Reference</text></a>
  <a href="#html"><text id="direct" class="stamp" x="10" y="98">New link</text></a>
</svg>"""


def app_for(root, publisher=None):
    static = root / "static"
    static.mkdir()
    reference = static / "reference"
    reference.mkdir()
    for name, source in SOURCES.items():
        (reference / name).write_text(source, encoding="utf-8")
    inputs = SOURCES if publisher is None else publisher(SOURCES)
    for name, source in inputs.items():
        (static / name).write_text(source, encoding="utf-8")

    app = Flask(__name__, static_folder=str(static))
    env = Environment(app)
    env.register("board", Bundle(*inputs, output="generated/labels.css"))

    @app.get("/")
    def board():
        return render_template_string(PAGE, assets=env["board"].urls())

    @app.get("/reference")
    def reference():
        return render_template_string(PAGE, assets=["/static/reference/" + name for name in SOURCES])

    @app.get("/audit")
    def audit():
        path = static / "generated/labels.css"
        return jsonify({"styles": {name: len(source.encode()) for name, source in inputs.items()},
                        "published": path.stat().st_size if path.exists() else None})

    return app


if __name__ == "__main__":
    with TemporaryDirectory() as work:
        with make_server("127.0.0.1", 0, app_for(Path(work))) as server:
            print(json.dumps({"url": f"http://127.0.0.1:{server.server_port}"}), flush=True)
            server.serve_forever()
