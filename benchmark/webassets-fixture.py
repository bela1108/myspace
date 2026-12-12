"""Serve a generated CSS bundle with resolution-dependent icons."""
from pathlib import Path
from tempfile import TemporaryDirectory
from wsgiref.simple_server import make_server
from collections import Counter
import argparse
import base64
import json
import struct
import zlib


PIXEL = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aXioAAAAASUVORK5CYII="
)


def chart_icons(directory):
    parts = []
    for number in range(12):
        data = f"Fixture\x00icon-{number:02}-".encode() + b"chart-sample" * 93
        name = f"plot-{number:02}.png"
        marker = b"tEXt" + data
        (directory / name).write_bytes(
            PIXEL[:-12] + struct.pack("!I", len(data)) + marker
            + struct.pack("!I", zlib.crc32(marker)) + PIXEL[-12:]
        )
        parts.append(f"#plot-{number:02}{{display:inline-block;width:18px;height:18px;background:url('{name}')}}")
    (directory / "chart.css").write_text("\n".join(parts))


def run(root, mode):
    from flask import Blueprint, Flask, jsonify, render_template_string, request, send_from_directory
    from flask_assets import Bundle, Environment
    from werkzeug.middleware.dispatcher import DispatcherMiddleware

    site = root / "site"
    exported = root / "generated"
    icons = root / "capture" / "css"
    for path in (site, exported, icons):
        path.mkdir(parents=True, exist_ok=True)
    (icons / "pin-light.png").write_bytes(PIXEL)
    (icons / "pin-hi.png").write_bytes(PIXEL)
    (icons / "legacy.png").write_bytes(PIXEL)
    (icons / "theme.css").write_text(
        '#cover{width:80px;height:36px;background-image:url("legacy.png");'
        'background-image:image-set("pin-light.png" 1x,"pin-hi.png" 2x);'
        'color:#27335b} #badge{width:18px;height:18px;background-image:url("legacy.png")}'
    )
    chart_icons(icons)
    app = Flask(__name__, static_folder=str(site), static_url_path="/static")
    capture = Blueprint("capture", __name__, static_folder=str(icons.parent), static_url_path="/assets")
    app.register_blueprint(capture, url_prefix="/capture")
    assets = Environment(app)
    if mode in {"external", "rebuild"}:
        assets.directory = str(exported)
        assets.url = "/generated/"
    if mode == "rebuild":
        assets.cache = False
        assets.manifest = "file"
    bundle = Bundle(
        "capture/css/theme.css",
        filters="cssrewrite",
        output="compiled/receiver.%(version)s.css",
    )
    assets.register("capture_theme", bundle)
    filters = ["cssrewrite"] if mode == "chart-external" else ["datauri", "cssrewrite"]
    assets.register("chart_theme", Bundle(
        "capture/css/chart.css", filters=filters, output="compiled/charts.%(version)s.css",
    ))

    counts = Counter()

    @app.get("/fixture-builds/")
    def builds():
        return jsonify(dict(counts))

    @app.get("/preview/<variant>/")
    def preview(variant):
        if variant == "chart":
            def items(first, last):
                return "".join(f'<i id="plot-{i:02}"></i>' for i in range(first, last))
            return render_template_string(
                '<!doctype html><title>Chart inventory</title>'
                '{% assets "chart_theme" %}<link rel="stylesheet" href="{{ ASSET_URL }}">{% endassets %}'
                + items(0, 4) + '<details><summary>Other plots</summary>' + items(4, 12) + '</details>'
            )
        if mode == "rebuild":
            bundle.build(force=True)
            counts[request.script_root] += 1
        markup = '{% assets "capture_theme" %}<link rel="stylesheet" href="{{ ASSET_URL }}">{% endassets %}'
        if variant == "original":
            markup = '<link rel="stylesheet" href="{{ url_for("capture.static", filename="css/theme.css") }}">'
        elif variant == "preloading":
            markup += (
                '<link rel="preload" as="image" href="{{ url_for("capture.static", filename="css/pin-light.png") }}">'
                '<link rel="preload" as="image" href="{{ url_for("capture.static", filename="css/pin-hi.png") }}">'
            )
        return render_template_string(
            "<!doctype html><title>Receiver capture</title>" + markup
            + '<p id="cover">Receiver calibration</p><span id="badge"></span>'
        )

    gateway = Flask("gateway", static_folder=None)

    @gateway.get("/generated/<path:name>")
    def built(name):
        return send_from_directory(exported, name)

    application = DispatcherMiddleware(gateway, {"/field": app, "/lab": app})
    with make_server("127.0.0.1", 0, application) as server:
        print(json.dumps({"origin": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=["same", "external", "rebuild", "chart-external"], default="same")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="flask-webassets-") as folder:
        run(Path(folder), args.mode)
