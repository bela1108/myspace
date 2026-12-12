from __future__ import annotations

import json
from pathlib import Path
import re
import socket
from tempfile import TemporaryDirectory

from flask import Flask, jsonify
from flask_admin import Admin
from flask_admin.contrib.sqla import ModelView
from sqlalchemy import create_engine, event, Integer, String
from sqlalchemy.orm import DeclarativeBase, Session, mapped_column, scoped_session, sessionmaker
from werkzeug.serving import make_server


ROOT=TemporaryDirectory(prefix="local-native-pager-")
engine=create_engine(f"sqlite:///{Path(ROOT.name)/'packs.sqlite3'}")
session=scoped_session(sessionmaker(bind=engine))
TRACE=[]


class Base(DeclarativeBase):
    pass


class ProofPack(Base):
    __tablename__="proofpack"
    id=mapped_column(Integer,primary_key=True)
    label=mapped_column(String)
    position=mapped_column(Integer)


Base.metadata.create_all(engine)
with Session(engine) as writer:
    for label,amount in [("amber",12),("teal",11),("silver",20)]:
        writer.add_all([ProofPack(label=f"{label}-{i:02d}",position=i) for i in range(1,amount+1)])
    writer.commit()


@event.listens_for(engine,"before_cursor_execute")
def count(_connection,_cursor,statement,_parameters,_context,_executemany):
    if re.match(r"\s*SELECT",statement,re.I):
        TRACE.append("count" if re.search(r"\bcount\s*\(",statement,re.I) else "rows")


class PackView(ModelView):
    column_list=["label","position"]
    column_searchable_list=["label"]
    column_default_sort=("position",False)
    page_size=6
    can_set_page_size=True
    page_size_options=[5,6]
app=Flask(__name__)
app.config["SECRET_KEY"]="local-pager-proof"
admin=Admin(app,name="Proof packs")
admin.add_view(PackView(ProofPack,session,endpoint="packs"))


@app.get("/trace")
def trace():
    return jsonify(TRACE)


if __name__=="__main__":
    with socket.create_server(("127.0.0.1",0)) as listener:
        print(json.dumps({"port":listener.getsockname()[1]}),flush=True)
        make_server("127.0.0.1",listener.getsockname()[1],app,threaded=True,fd=listener.fileno()).serve_forever()
