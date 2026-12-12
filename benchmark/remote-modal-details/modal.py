from __future__ import annotations

import json
from pathlib import Path
import socket
from threading import Event, Lock

from flask import Flask, Response, jsonify, url_for
from flask_admin import Admin, BaseView, expose
import flask_admin
from jinja2 import DictLoader
from werkzeug.serving import make_server


app = Flask(__name__)
admin = Admin(app, name="Sheet register")
GATES = {key:Event() for key in ["east","west"]}
REQUESTS = []
LOCK = Lock()
app.jinja_loader = DictLoader({
    "sheets.html": """{% extends 'admin/master.html' %}
{% import 'admin/lib.html' as lib with context %}
{% block body %}
<h1>Sheet register</h1>
{{ lib.add_modal_button(url=url_for('.card', card='east'), title='East record', content='East', btn_class='open-east btn btn-primary') }}
{{ lib.add_modal_button(url=url_for('.card', card='west'), title='West record', content='West', btn_class='open-west btn btn-primary') }}
{{ lib.add_modal_window() }}
{% endblock %}
{% block tail_js %}
{{ super() }}
<script src="{{ url_for('modal_script') }}"></script>
{% endblock %}
""",
})


class Sheets(BaseView):
    @expose("/")
    def index(self):
        return self.render("sheets.html")

    @expose("/card/<card>")
    def card(self, card):
        if card not in GATES:
            return "Missing sheet", 404
        with LOCK:
            REQUESTS.append(card)
        if not GATES[card].wait(7):
            return "Sheet preparation timed out", 504
        title = "East press sheet" if card == "east" else "West press sheet"
        return (
            f'<div class="modal-header"><h2 data-card="{card}">{title}</h2>'
            '<button type="button" class="close" data-dismiss="modal">×</button></div>'
            f'<div class="modal-body"><p>Proof marker {card}</p></div>'
        )


admin.add_view(Sheets(name="Sheets",endpoint="sheets"))


@app.get("/modal.js")
def modal_script():
    source = Path(flask_admin.__file__).parent / "static" / "admin" / "js" / "bs4_modal.js"
    return Response(source.read_text(), mimetype="text/javascript")


@app.post("/release/<card>")
def release(card):
    GATES[card].set()
    return "",204


@app.get("/trace")
def trace():
    with LOCK:
        return jsonify(REQUESTS)


if __name__ == "__main__":
    app.config["SECRET_KEY"] = "local-modal-calibration"
    with socket.create_server(("127.0.0.1", 0)) as listener:
        print(json.dumps({"port":listener.getsockname()[1]}),flush=True)
        make_server("127.0.0.1", listener.getsockname()[1], app, threaded=True, fd=listener.fileno()).serve_forever()
