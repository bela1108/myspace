from __future__ import annotations

import json
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
from urllib.parse import parse_qs

from sqlalchemy import Column, ForeignKey, Integer, String, Table, create_engine
from sqlalchemy.orm import DeclarativeBase, Session, mapped_column, relationship
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette_admin.contrib.sqla import Admin, ModelView
import uvicorn


LOOKUPS = []
SETS = [[1, 2], [1, 4], [2, 5], [1, 6]]


class Base(DeclarativeBase):
    pass


class ProbeGauge(Base):
    __tablename__ = "gauges"
    id = mapped_column(Integer, primary_key=True)
    name = mapped_column(String)

    def __str__(self):
        return self.name


class ProbeValve(Base):
    __tablename__ = "valves"
    id = mapped_column(Integer, primary_key=True)
    name = mapped_column(String)

    def __str__(self):
        return self.name


class ShiftPlan(Base):
    __tablename__ = "plans"
    id = mapped_column(Integer, primary_key=True)
    label = mapped_column(String, nullable=False)


TARGETS = {"gauges": ProbeGauge, "valves": ProbeValve}
columns = []
for name, model in TARGETS.items():
    for offset in range(6):
        field = f"{name}_{offset:02d}"
        columns.append(field)
        links = Table(
            f"plan_{field}", Base.metadata,
            Column("plan_id", ForeignKey("plans.id"), primary_key=True),
            Column("part_id", ForeignKey(f"{name}.id"), primary_key=True),
        )
        setattr(ShiftPlan, field, relationship(model, secondary=links, order_by=model.id))


workspace = TemporaryDirectory(prefix="local-relation-seed-")
engine = create_engine(f"sqlite:///{Path(workspace.name) / 'plan.sqlite3'}")
Base.metadata.create_all(engine)
with Session(engine) as session:
    plan = ShiftPlan(id=1, label="Line check")
    for name, model in TARGETS.items():
        choices = {index: model(id=index, name=f"{name[:-1].title()} {index}") for index in range(1, 9)}
        for offset in range(6):
            setattr(plan, f"{name}_{offset:02d}", [choices[index] for index in SETS[offset % len(SETS)]])
        session.add_all(choices.values())
    session.add(plan)
    session.commit()


class CatalogView(ModelView):
    fields = ["id", "name"]


class PlanView(ModelView):
    fields = ["id", "label", *columns]


async def inspection(request):
    with Session(engine) as session:
        plan = session.get(ShiftPlan, 1)
        fields = {field: [part.id for part in getattr(plan, field)] for field in columns}
    return JSONResponse({"calls": LOOKUPS, "saved": fields})


app = Starlette(routes=[Route("/inspection", inspection)])
admin = Admin(engine, secret_key="local-relation-seed-calibration")
gauge_view = CatalogView(ProbeGauge)
valve_view = CatalogView(ProbeValve)
plan_view = PlanView(ShiftPlan, key="plan")
for view in [gauge_view, valve_view, plan_view]:
    admin.add_view(view)
admin.mount_to(app)

async def observe(scope, receive, send):
    if scope["type"] == "http" and scope["path"].endswith("/relation-lookup"):
        params = parse_qs(scope["query_string"].decode())
        LOOKUPS.append({"path": scope["path"], "ids": params.get("pks", []), "query": params.get("q", [])})
    await app(scope, receive, send)


if __name__ == "__main__":
    with socket.create_server(("127.0.0.1", 0)) as listener:
        print(json.dumps({"port": listener.getsockname()[1]}), flush=True)
        uvicorn.Server(uvicorn.Config(observe, log_level="error")).run(sockets=[listener])
