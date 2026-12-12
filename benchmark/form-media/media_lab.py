"""SQLAdmin forms with independent native and declared widget assets."""
import json
import socket
from datetime import date
from typing import Optional

import uvicorn

from sqlalchemy import ForeignKey, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from sqlalchemy.pool import StaticPool
from sqladmin import Admin, ModelView
from sqladmin.editors import FieldMedia
from starlette.applications import Starlette
from starlette.responses import JSONResponse, Response
from starlette.routing import Route
from wtforms import SelectField
from wtforms.validators import DataRequired

BASE = "/desk"
CUSTOM = """$(function() {
  $('select[data-beacon]').each(function() {
    $(this).select2({ minimumResultsForSearch: 0 });
    window.beaconStarted = (window.beaconStarted || 0) + 1;
  });
});"""


class Base(DeclarativeBase):
    pass


class Memo(Base):
    __tablename__ = "memo"
    id: Mapped[int] = mapped_column(primary_key=True)
    caption: Mapped[str]


class Visit(Base):
    __tablename__ = "visit"
    id: Mapped[int] = mapped_column(primary_key=True)
    caption: Mapped[str]
    visit_on: Mapped[date]


class Station(Base):
    __tablename__ = "station"
    id: Mapped[int] = mapped_column(primary_key=True)
    title: Mapped[str]

    def __str__(self):
        return self.title


class Assignment(Base):
    __tablename__ = "assignment"
    id: Mapped[int] = mapped_column(primary_key=True)
    caption: Mapped[str]
    visit_on: Mapped[date]
    station_id: Mapped[Optional[int]] = mapped_column(ForeignKey("station.id"))
    station: Mapped[Optional[Station]] = relationship()
    mode: Mapped[str]


class BeaconSelect(SelectField):
    media = FieldMedia(
        css=[f"{BASE}/statics/css/select2.min.css", "/beacon.css"],
        js=[f"{BASE}/statics/js/select2.full.min.js", "/beacon.js"],
    )


class Memos(ModelView, model=Memo):
    column_list = [Memo.id, Memo.caption]
    form_args = {"caption": {"validators": [DataRequired()]}}


class Visits(ModelView, model=Visit):
    column_list = [Visit.id, Visit.caption, Visit.visit_on]
    form_args = {"caption": {"validators": [DataRequired()]}}


class Stations(ModelView, model=Station):
    column_list = [Station.id, Station.title]
    form_overrides = {"title": BeaconSelect}
    form_args = {"title": {"choices": [("North ridge", "North ridge"), ("South ridge", "South ridge")]}}
    form_widget_args = {"title": {"data-beacon": "1"}}


class Assignments(ModelView, model=Assignment):
    column_list = [Assignment.id, Assignment.caption, Assignment.visit_on, Assignment.station, Assignment.mode]
    form_ajax_refs = {"station": {"fields": ("title",), "order_by": ("id",)}}
    form_columns = [Assignment.caption, Assignment.visit_on, Assignment.station, Assignment.mode]
    form_overrides = {"mode": BeaconSelect}
    form_args = {
        "caption": {"validators": [DataRequired()]},
        "mode": {"choices": [("survey", "Survey"), ("recheck", "Recheck")]},
    }
    form_widget_args = {"mode": {"data-beacon": "1"}}


def fixture(configure=None, templates_dir=None):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    with engine.begin() as conn:
        conn.execute(Station.__table__.insert(), [
            {"id": 1, "title": "North ridge"}, {"id": 2, "title": "South ridge"},
        ])

    async def beacon(request):
        return Response(CUSTOM, media_type="text/javascript")

    async def beacon_css(request):
        return Response('select[data-beacon]+span{min-width:180px}', media_type="text/css")

    report = []

    async def audit(request):
        return JSONResponse(report)

    app = Starlette(routes=[Route("/beacon.js", beacon), Route("/beacon.css", beacon_css), Route("/audit", audit)])
    kwargs = {"templates_dir": str(templates_dir)} if templates_dir is not None else {}
    admin = Admin(app, engine, base_url=BASE, title="Field desk", **kwargs)
    if configure is not None:
        configure(admin)
    for view in [Memos, Visits, Stations, Assignments]:
        admin.add_view(view)

    async def observed(scope, receive, send):
        if scope["type"] != "http" or scope["path"] == "/audit":
            await app(scope, receive, send)
            return
        entry = {"path": scope["path"], "method": scope["method"], "bytes": 0}

        async def traced(message):
            if message["type"] == "http.response.start":
                entry["status"] = message["status"]
            elif message["type"] == "http.response.body":
                entry["bytes"] += len(message.get("body", b""))
            await send(message)

        try:
            await app(scope, receive, traced)
        finally:
            report.append(entry)

    return observed


def serve(app):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    server = uvicorn.Server(uvicorn.Config(app, log_level="error"))
    print(json.dumps({"url": f"http://127.0.0.1:{listener.getsockname()[1]}"}), flush=True)
    server.run(sockets=[listener])


if __name__ == "__main__":
    serve(fixture())
