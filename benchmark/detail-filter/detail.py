from __future__ import annotations

import json
from pathlib import Path
import socket
from tempfile import TemporaryDirectory

from flask import Flask, Response, url_for
from flask_admin import Admin
from flask_admin.contrib.sqla import ModelView
import flask_admin
from jinja2 import DictLoader
from sqlalchemy import Integer, String, create_engine
from sqlalchemy.orm import DeclarativeBase, Session, mapped_column
from werkzeug.serving import make_server


WORK = TemporaryDirectory(prefix="local-detail-filter-")
engine = create_engine(f"sqlite:///{Path(WORK.name) / 'inspection.sqlite3'}")


class Base(DeclarativeBase):
    pass


COLUMNS = [f"point_{index:03d}" for index in range(180)]
Manifest = type("Manifest",(Base,),{
    "__tablename__":"manifests",
    "id":mapped_column(Integer,primary_key=True),
    **{name:mapped_column(String) for name in COLUMNS},
})
Base.metadata.create_all(engine)
with Session(engine) as session:
    data={
        name: f"deck-{['red','blue','amber'][index%3]} " + ("inspection point " * (2+index%3))
        for index,name in enumerate(COLUMNS)
    }
    session.add(Manifest(id=1,**data))
    session.commit()


class ManifestView(ModelView):
    can_view_details = True
    column_list=["id"]
    column_details_list=COLUMNS
    details_template="inspection/details.html"


app = Flask(__name__)
app.config["SECRET_KEY"] = "local-inspection-filter"
app.jinja_loader = DictLoader({
    "inspection/details.html": """{% extends 'admin/model/details.html' %}
{% block details_search %}
{{ super() }}
<button id=revise type=button>Receive amended reading</button>
{% endblock %}
{% block tail %}
<script src="{{ url_for('detail_filter') }}"></script>
<script>
document.querySelector('#revise').addEventListener('click',()=> {
    document.querySelector('.searchable tr:nth-last-child(2) td:last-child').textContent='amended deck-amber report';
});
</script>
{% endblock %}
""",
})
admin=Admin(app,name="Inspection register")
session=Session(engine)
admin.add_view(ManifestView(Manifest,session,endpoint="manifests"))


@app.get("/detail-filter.js")
def detail_filter():
    source=Path(flask_admin.__file__).parent / "static" / "admin" / "js" / "details_filter.js"
    script=source.read_text()
    return Response(script,mimetype="text/javascript")


if __name__ == "__main__":
    with socket.create_server(("127.0.0.1",0)) as listener:
        print(json.dumps({"port":listener.getsockname()[1]}),flush=True)
        make_server("127.0.0.1",listener.getsockname()[1],app,threaded=True,fd=listener.fileno()).serve_forever()
