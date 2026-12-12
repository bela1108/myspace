from __future__ import annotations

from datetime import date
import json
from pathlib import Path
import socket
from tempfile import TemporaryDirectory

from sqlalchemy import JSON, Integer, String, create_engine
from sqlalchemy.orm import DeclarativeBase, Session, mapped_column
from sqlalchemy.types import TypeDecorator
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette_admin import DateField, ListField
from starlette_admin.contrib.sqla import Admin, ModelView
import uvicorn


workspace = TemporaryDirectory(prefix="local-schedule-adjustment-")
engine = create_engine(f"sqlite:///{Path(workspace.name) / 'windows.sqlite3'}")


class Base(DeclarativeBase):
    pass


class Dates(TypeDecorator):
    impl = JSON
    cache_ok = True

    def process_bind_param(self, value, dialect):
        return [x.isoformat() if isinstance(x, date) else x for x in value or []]

    def process_result_value(self, value, dialect):
        return [date.fromisoformat(x) for x in value or []]


class WindowPlan(Base):
    __tablename__ = "windows"
    id = mapped_column(Integer, primary_key=True)
    name = mapped_column(String)
    inspection = mapped_column(Dates)
    maintenance = mapped_column(Dates)


Base.metadata.create_all(engine)
with Session(engine) as session:
    session.add(WindowPlan(
        id=1, name="East deck",
        inspection=[date(2027, 1, 8), date(2027, 1, 11)],
        maintenance=[date(2027, 1, 21)],
    ))
    session.commit()


class ScheduleView(ModelView):
    fields = ["id", "name", ListField(DateField("inspection")), ListField(DateField("maintenance"))]


async def saved(request):
    with Session(engine) as session:
        plan = session.get(WindowPlan, 1)
        return JSONResponse({key:[x.isoformat() for x in getattr(plan,key)] for key in ["inspection","maintenance"]})


app = Starlette(routes=[Route("/saved", saved)])
admin = Admin(engine, secret_key="local-calendar-calibration")
admin.add_view(ScheduleView(WindowPlan, key="plan"))
admin.mount_to(app)

if __name__ == "__main__":
    with socket.create_server(("127.0.0.1", 0)) as listener:
        print(json.dumps({"port": listener.getsockname()[1]}), flush=True)
        uvicorn.Server(uvicorn.Config(app, log_level="error")).run(sockets=[listener])
