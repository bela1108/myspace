from __future__ import annotations

import json
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
from urllib.parse import parse_qs

from sqlalchemy import Integer, String, create_engine
from sqlalchemy.orm import DeclarativeBase, Session, mapped_column
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette_admin.contrib.sqla import Admin, ModelView
import uvicorn


WORK=TemporaryDirectory(prefix="label-search-")
engine=create_engine(f"sqlite:///{Path(WORK.name)/'labels.sqlite3'}")
TRACE=[]


class Base(DeclarativeBase):
    pass


class Label(Base):
    __tablename__="labels"
    id=mapped_column(Integer,primary_key=True)
    title=mapped_column(String)


Base.metadata.create_all(engine)
with Session(engine) as session:
    session.add_all([Label(id=index,title=title) for index,title in enumerate(
        ["東京治具","東西倉庫","Harbor Buffer","Calibration Rack"],1)])
    session.commit()


class LabelView(ModelView):
    fields=["id","title"]
    searchable_fields=("title",)
    search_auto_submit=True


async def trace(request):
    return JSONResponse(TRACE)


app=Starlette(routes=[Route("/trace",trace)])
admin=Admin(engine,secret_key="local-label-search")
admin.add_view(LabelView(Label,key="label"))
admin.mount_to(app)

async def application(scope,receive,send):
    if scope["type"]=="http" and scope["path"]=="/admin/label/list":
        query=parse_qs(scope["query_string"].decode())
        TRACE.append(query.get("q",[""])[0])
    await app(scope,receive,send)


if __name__=="__main__":
    with socket.create_server(("127.0.0.1",0)) as listener:
        print(json.dumps({"port":listener.getsockname()[1]}),flush=True)
        uvicorn.Server(uvicorn.Config(application,log_level="error")).run(sockets=[listener])
