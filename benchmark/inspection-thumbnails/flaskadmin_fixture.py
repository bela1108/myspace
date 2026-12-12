from __future__ import annotations

import json
from pathlib import Path
import socket
import struct
import time
from types import SimpleNamespace
import zlib

from flask import Flask, Response
from flask_admin import Admin, BaseView, expose
from flask_admin.form.upload import ImageUploadInput
from jinja2 import DictLoader
from werkzeug.serving import make_server

HERE = Path(__file__).resolve().parent
DIST = HERE / "previews-dist"
ENTRY = json.loads((DIST / ".vite" / "manifest.json").read_text())["previews.js"]
app = Flask(__name__, static_folder=str(DIST), static_url_path="/built")
app.config["SECRET_KEY"] = "local-calibration-preview"
app.jinja_loader = DictLoader({
    "previews.html": '''{% extends 'admin/master.html' %}
{% block head_css %}
{{ super() }}
<link rel=stylesheet href="{{ url_for('static', filename=style) }}">
{% endblock %}
{% block body %}
<p id=intro>Current inspection sheet</p>
<form>
  {% for preview in front %}<div class=sheet>{{ preview }}</div>{% endfor %}
  <p id=reference class=viewport-note>Compare these labels with the source record.</p>
  <button type=button id=reveal aria-expanded=false aria-controls=preview-batch>Show archived previews</button>
  <div id=preview-batch hidden>
    {% for preview in archive %}<div class=sheet>{{ preview }}</div>{% endfor %}
  </div>
</form>
{% endblock %}
{% block tail_js %}
{{ super() }}
<script type=module src="{{ url_for('static', filename=script) }}"></script>
{% endblock %}
''',
})


def png_chunk(label, payload):
    return struct.pack(">I", len(payload)) + label + payload + struct.pack(">I", zlib.crc32(label + payload))


def thumbnail(index, width, height):
    # Patterned synthetic inspection tile. The test requires no network photo assets.
    lines = []
    for y in range(height):
        line = bytearray(b"\0")
        for x in range(width):
            line.extend(((x * 2 + index * 13) % 256, (y * 3 + index) % 256, (y + x + index * 3) % 256))
        lines.append(bytes(line))
    return (
        b"\x89PNG\r\n\x1a\n"
        + png_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
        + png_chunk(b"IDAT", zlib.compress(b"".join(lines), level=4))
        + png_chunk(b"IEND", b"")
    )


DIMENSIONS = [(270, 160) if index % 2 == 0 else (145, 240) for index in range(20)]
THUMBNAILS = [thumbnail(index, *size) for index, size in enumerate(DIMENSIONS)]


@app.get("/media/<filename>")
def media(filename):
    try:
        index = int(filename.split(".")[0])
        content = THUMBNAILS[index]
        if index < 0:
            raise IndexError
    except (ValueError, IndexError):
        return "", 404
    time.sleep(0.32)
    return Response(content, mimetype="image/png", headers={"Cache-Control": "no-store"})


def widget_output(index):
    label = "tile_" + str(index)
    field = SimpleNamespace(id=label, name=label, data=f"{index}.png",
                            thumbnail_size=None, url_relative_path=None, endpoint="media")
    return ImageUploadInput()(field)


class InspectionView(BaseView):
    @expose("/")
    def index(self):
        return self.render("previews.html", script=ENTRY["file"], style=ENTRY["css"][0],
                           front=[widget_output(i) for i in range(2)],
                           archive=[widget_output(i) for i in range(2, len(THUMBNAILS))])


admin = Admin(app, name="Inspection console")
admin.add_view(InspectionView(name="Inspection sheet", endpoint="sheet"))


if __name__ == "__main__":
    with socket.create_server(("127.0.0.1", 0)) as listener:
        print(json.dumps({"port": listener.getsockname()[1]}), flush=True)
        make_server("127.0.0.1", listener.getsockname()[1], app, threaded=True, fd=listener.fileno()).serve_forever()
