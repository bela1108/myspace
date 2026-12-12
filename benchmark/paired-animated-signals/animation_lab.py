"""Real Flask-Assets publication of two separately maintained animation packs."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from flask import Flask, jsonify, render_template_string
from flask_assets import Bundle, Environment
from werkzeug.serving import make_server

NAMES = ("assembly", "dispatch")
PAUSE = "0.8s ease-in-out 0.1s 2 alternate-reverse both paused"
PULSE = "\n".join(
    f"  {index}% {{ opacity: {0.1 + (index * 7 % 10) * .087:.3f}; }}" for index in range(101)
)


def pack(scope, span, checkpoint):
    return f'''@keyframes sweep {{
  from {{ transform: translateX(0px); }}
  to {{ transform: translateX({span}px); }}
}}
@keyframes signal {{
{PULSE}
}}
.overlay[data-animation="sweep"].{scope} {{
  --preset: {PAUSE} sweep;
  animation: var(--preset), 7s steps(2, jump-none) paused signal;
}}
.overlay[data-animation="sweep"].{scope}.inspection {{
  animation-name: "hold", signal;
}}
@media (min-width: 740px) {{
  @keyframes "hold" {{
    from {{ transform: translateY(0px); }}
    to {{ transform: translateY({checkpoint}px); }}
  }}
}}
'''


SOURCES = {
    "assembly.css": pack("assembly", 40, 124),
    "dispatch.css": pack("dispatch", 96, 188),
}

PAGE = """<!doctype html><meta charset="utf-8"><title>Dispatch projection</title>
<link rel="icon" href="data:,">
{% for url in assets %}<link rel="stylesheet" href="{{ url }}">{% endfor %}
<style>body{font:20px sans-serif}article{height:210px}.overlay{width:240px;background:#abc}
button{margin:14px}</style>
<h1>Movement check</h1>
{% for name in names %}
<article class="{{ name }}"><button>Show {{ name }} checkpoint</button>
<p class="overlay {{ name }}" data-animation="sweep">{{ name }} marker</p></article>
{% endfor %}
<script>
for(const article of document.querySelectorAll('article')){
 article.querySelector('button').onclick = () => article.querySelector('.overlay').classList.toggle('inspection');
}
</script>"""


def app_for(root, preprocess=lambda sources: sources):
    static = root / "static"
    static.mkdir()
    originals = static / "originals"
    originals.mkdir()
    for name, content in SOURCES.items():
        (originals / name).write_text(content)
    inputs = preprocess(SOURCES)
    for name, content in inputs.items():
        (static / name).write_text(content)
    app = Flask(__name__, static_folder=str(static))
    assets = Environment(app)
    assets.register("projection", Bundle(*inputs, output="generated/projection.css"))

    @app.get("/")
    def combined():
        return render_template_string(PAGE, names=NAMES, assets=assets["projection"].urls())

    @app.get("/reference/<name>")
    def reference(name):
        if name not in NAMES:
            return "", 404
        return render_template_string(PAGE, names=(name,), assets=[f"/static/originals/{name}.css"])

    @app.get("/audit")
    def audit():
        output = static / "generated/projection.css"
        return jsonify({"source": {file:len(content.encode()) for file,content in SOURCES.items()},
                        "published":output.stat().st_size if output.exists() else None})

    return app


def serve(preprocess=lambda sources: sources):
    with TemporaryDirectory() as work:
        with make_server("127.0.0.1", 0, app_for(Path(work), preprocess)) as server:
            print(json.dumps({"url":f"http://127.0.0.1:{server.server_port}"}), flush=True)
            server.serve_forever()


if __name__ == "__main__":
    serve()
