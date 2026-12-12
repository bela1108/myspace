from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
import socket
import sqlite3
from tempfile import TemporaryDirectory
from threading import Event, Lock

from flask import Flask, Response, jsonify, render_template_string, request
from werkzeug.serving import make_server


HERE = Path(__file__).resolve().parent
DIST = HERE / "dist"
ENTRY = json.loads((DIST / ".vite" / "manifest.json").read_text())["editor.js"]["file"]
ROOT = TemporaryDirectory(prefix="local-editor-sync-")
DB = Path(ROOT.name) / "notes.sqlite3"
TRACE = []
TRACE_LOCK = Lock()
LANDING = Event()

with sqlite3.connect(DB) as db:
    db.execute("CREATE TABLE notes (row text PRIMARY KEY, revision integer NOT NULL, text text NOT NULL)")

app = Flask(__name__, static_folder=str(DIST), static_url_path="/compiled")


@app.get("/")
def editor():
    return render_template_string("""<!doctype html><meta charset=utf-8>
<title>Proof notes</title><body>
<h1>Proof notes</h1><a id=leave href="/finished">Return to jobs</a>
<form>{% for index in range(24) %}
<label for="f-{{ index }}">Record {{ index }}</label>
<textarea name="{{ index }}" id="f-{{ index }}"></textarea>
{% endfor %}</form>
<script type=module src="{{ url_for('static',filename=entry) }}"></script>
</body>""", entry=ENTRY)


@app.post("/sync")
def sync():
    envelope = request.get_json()
    notes = envelope["notes"]
    with sqlite3.connect(DB) as db:
        db.executemany(
            """INSERT INTO notes(row,revision,text) VALUES (?,?,?)
               ON CONFLICT (row) DO UPDATE SET revision=excluded.revision,text=excluded.text
               WHERE excluded.revision > revision""",
            [(note["row"],note["revision"],note["text"]) for note in notes],
        )
    with TRACE_LOCK:
        TRACE.append({"body":request.content_length,"closing":envelope["closing"],"rows":[note["row"] for note in notes]})
    if envelope["closing"]:
        LANDING.wait(5)
    return "",204


@app.get("/finished")
def finished():
    LANDING.set()
    return Response("<!doctype html><title>Jobs</title><h1 id=finished>Print jobs</h1>",mimetype="text/html")


@app.get("/inspection")
def inspection():
    with sqlite3.connect(DB) as db:
        rows = [
            {"row":row,"revision":revision,"digest":sha256(text.encode()).hexdigest()}
            for row,revision,text in db.execute("SELECT row,revision,text FROM notes ORDER BY CAST(row AS integer)")
        ]
    return jsonify({"requests":TRACE,"rows":rows})


if __name__ == "__main__":
    with socket.create_server(("127.0.0.1", 0)) as listener:
        print(json.dumps({"port":listener.getsockname()[1]}),flush=True)
        make_server("127.0.0.1", listener.getsockname()[1], app, threaded=True, fd=listener.fileno()).serve_forever()
