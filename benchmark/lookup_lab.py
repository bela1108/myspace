"""SQLAdmin list filtering fixture with a local in-memory SQLite catalogue."""
import json
import socket
from contextvars import ContextVar

import uvicorn

from sqlalchemy import ForeignKey, create_engine, event
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.pool import StaticPool
from sqladmin import Admin, ModelView
from sqladmin.filters import AllUniqueStringValuesFilter, BooleanFilter, ForeignKeyFilter
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

ADMIN_PATH = "/backoffice/instruments"
LIST_PATH = ADMIN_PATH + "/reading/list"
DEEP = "station_id=3501&inspected=true&search=night&sortBy=id&sort=desc"
NUM_STATIONS = 3600


class Base(DeclarativeBase):
    pass


class Station(Base):
    __tablename__ = "station"
    id: Mapped[int] = mapped_column(primary_key=True)
    caption: Mapped[str]


class Reading(Base):
    __tablename__ = "reading"
    id: Mapped[int] = mapped_column(primary_key=True)
    station_id: Mapped[int] = mapped_column(ForeignKey("station.id"))
    band: Mapped[str]
    note: Mapped[str]
    inspected: Mapped[bool]
    archived: Mapped[bool]


def seed(engine):
    Base.metadata.create_all(engine)
    stations, readings = [], []
    for index in range(1, NUM_STATIONS + 1):
        label = f"Station {index:04} • Hillside position"
        inspected = index % 2 == 0
        note = "night review"
        band = f"Window {index:04}"
        if 420 <= index <= 456:
            label, inspected = "Twin flight", True
        if index in {3300, 3400, 3420, 3440, 3450}:
            label = "Ridge sensor"
            inspected = index != 3300
        if index == 3501:
            label, inspected = "Cooling station 3501", True
        if index == 3440:
            note = "day review"
        if index in {3300, 3400, 3420, 3440, 3450, 3501}:
            band = "High plateau"
        stations.append({"id": index, "caption": label})
        readings.append({
            "id": index, "station_id": index, "band": band,
            "note": note, "inspected": inspected, "archived": index == 3450,
        })
    with engine.begin() as conn:
        conn.execute(Station.__table__.insert(), stations)
        conn.execute(Reading.__table__.insert(), readings)


def fixture(configure=None, templates_dir=None):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    seed(engine)
    trace = ContextVar("lookup_audit", default=None)
    history = []

    @event.listens_for(engine, "before_cursor_execute")
    def observed_query(conn, cursor, statement, parameters, context, executemany):
        queries = trace.get()
        if queries is not None:
            queries.append({"sql": statement, "parameters": parameters})

    class Readings(ModelView, model=Reading):
        column_list = [Reading.id, Reading.note, Reading.band, Reading.inspected]
        column_searchable_list = [Reading.note]
        column_sortable_list = [Reading.id]
        column_filters = [
            BooleanFilter(Reading.inspected, title="Inspection"),
            ForeignKeyFilter(Reading.station_id, Station.caption, title="Station", parameter_name="station_id"),
            AllUniqueStringValuesFilter(Reading.band, title="Window", parameter_name="band"),
        ]
        page_size = 12
        page_size_options = [12, 24]
        can_create = False
        can_edit = False
        can_delete = False
        can_export = False

        def list_query(self, request):
            return super().list_query(request).where(Reading.archived.is_(False))

    async def audit(request):
        return JSONResponse({"requests": history})

    app = Starlette(routes=[Route("/audit", audit)])
    kwargs = {"templates_dir": str(templates_dir)} if templates_dir is not None else {}
    admin = Admin(app, engine, base_url=ADMIN_PATH, title="Survey review", **kwargs)
    if configure is not None:
        configure(app, Readings, engine)
    admin.add_view(Readings)

    async def run(scope, receive, send):
        if scope["type"] != "http" or scope["path"] == "/audit":
            await app(scope, receive, send)
            return
        entry = {"path": scope["path"], "query": scope["query_string"].decode(), "bytes": 0, "queries": []}
        token = trace.set(entry["queries"])

        async def observed_send(message):
            if message["type"] == "http.response.start":
                entry["status"] = message["status"]
            elif message["type"] == "http.response.body":
                entry["bytes"] += len(message.get("body", b""))
            await send(message)

        try:
            await app(scope, receive, observed_send)
        finally:
            history.append(entry)
            trace.reset(token)
    return run


def serve(app):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    server = uvicorn.Server(uvicorn.Config(app, log_level="error"))
    print(json.dumps({"url": f"http://127.0.0.1:{listener.getsockname()[1]}", "list": LIST_PATH, "deep": DEEP}), flush=True)
    server.run(sockets=[listener])


if __name__ == "__main__":
    serve(fixture())
