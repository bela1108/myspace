"""A Flask-Assets bundle with nested Jinja includes for two ordinary panels."""
import argparse
from collections import Counter
from pathlib import Path
import json

from flask import Flask, abort, jsonify, render_template_string
from flask_assets import Bundle, Environment, Jinja2Filter
from werkzeug.serving import make_server


ROUTES = ("warm", "cool")


def write(root, relative, content):
    file = root / relative
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(content, encoding="utf-8")


def application(folder):
    assets = folder / "static"
    templates = folder / "templates"
    assets.mkdir(parents=True, exist_ok=True)
    write(
        assets,
        "panel.js.j2",
        '{% from role ~ "/pointer.j2" import selection %}'
        '{% include role ~ "/" ~ selection ~ ".js.j2" %}'
        '{% include "shared.js.j2" %}',
    )
    for role in ROUTES:
        write(templates, f"{role}/pointer.j2", '{% set selection = "one" %}')
        for selection in ("one", "two"):
            write(
                templates,
                f"{role}/{selection}.js.j2",
                '{% include "' + role + "/" + selection + '-label.j2" %}',
            )
            write(templates, f"{role}/{selection}-label.j2",
                  f'document.querySelector("#state").textContent = "{role} {selection}";')
    write(templates, "shared.js.j2", 'document.querySelector("#footer").textContent = "Original footer";')
    app = Flask(__name__, static_folder=str(assets), template_folder=str(templates))
    app.config["TEMPLATES_AUTO_RELOAD"] = True
    environment = Environment(app)
    environment.cache = False
    environment.manifest = False
    environment.versions = "hash"
    calls = Counter()

    class MeasuredJinjaFilter(Jinja2Filter):
        def input(self, input_file, out, source_path, output_path, **kwargs):
            calls[self.context["role"]] += 1
            return super().input(input_file, out, source_path, output_path, **kwargs)

    for role in ROUTES:
        environment.register(role, Bundle("panel.js.j2", filters=MeasuredJinjaFilter({"role": role}),
                                          output=f"generated/{role}.js"))

    @app.get("/view/<role>")
    def view(role):
        if role not in ROUTES:
            abort(404)
        return render_template_string(
            '<!doctype html><meta charset=utf-8><title>Print preview</title>'
            '<p id="state">Waiting</p><p id="footer"></p>'
            '{% assets panel %}<script src="{{ ASSET_URL }}"></script>{% endassets %}',
            panel=role,
        )

    @app.post("/edit/<phase>")
    def edit(phase):
        edits = {
            "selected": ("warm/one-label.j2", 'document.querySelector("#state").textContent = "warm one revised";'),
            "choose": ("warm/pointer.j2", '{% set selection = "two" %}'),
            "newly-selected": ("warm/two-label.j2", 'document.querySelector("#state").textContent = "warm two revised";'),
            "obsolete": ("warm/one-label.j2", 'document.querySelector("#state").textContent = "retired alternate";'),
            "common": ("shared.js.j2", 'document.querySelector("#footer").textContent = "Revised footer";'),
        }
        if phase not in edits:
            abort(404)
        file, content = edits[phase]
        write(templates, file, content)

        return jsonify(updated=phase)

    @app.get("/counts")
    def counts():
        return jsonify(calls)

    return app


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    app = application(args.output.resolve())
    with make_server("127.0.0.1", 0, app) as server:
        print(json.dumps({"origin": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        server.serve_forever()
