from __future__ import annotations

import json
from pathlib import Path
import socket

from flask import Flask, Response
from flask_admin import Admin
from flask_admin.contrib.rediscli import CommandError, RedisCli
import flask_admin
from jinja2 import DictLoader
from werkzeug.serving import make_server


ROOT = Path(flask_admin.__file__).parent
SOURCE = ROOT / "static" / "admin" / "js" / "rediscli.js"
TEMPLATE = ROOT / "templates" / "bootstrap4" / "admin" / "rediscli" / "console.html"


class DemoReadings:
    def ping(self):
        return "Ready"

    def get(self,key):
        if key not in {f"proof-{number}" for number in range(20)}:
            raise CommandError("No such test reading")
        return "Current simulated reading "+key

    def delete(self, *_):
        raise CommandError("This test console is read-only")


app=Flask(__name__)
app.config["SECRET_KEY"]="local-console-calibration"
script="{{ admin_static.url(filename='admin/js/rediscli.js', v='1.0.0') }}"
app.jinja_loader=DictLoader({
    "admin/rediscli/console.html":TEMPLATE.read_text().replace(script,"{{ url_for('script') }}"),
})
admin=Admin(app,name="Press readings")
admin.add_view(RedisCli(DemoReadings(),name="Readings",endpoint="readings"))


@app.get("/console.js")
def script():
    code=SOURCE.read_text()
    return Response(code,mimetype="text/javascript")


if __name__=="__main__":
    with socket.create_server(("127.0.0.1",0)) as listener:
        print(json.dumps({"port":listener.getsockname()[1]}),flush=True)
        make_server("127.0.0.1",listener.getsockname()[1],app,threaded=True,fd=listener.fileno()).serve_forever()
