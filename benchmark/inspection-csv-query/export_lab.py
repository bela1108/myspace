"""Native SQLAdmin CSV export versus the active inspection list."""
import json
import socket

import uvicorn
from sqlalchemy import ForeignKey, create_engine, event
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from sqlalchemy.pool import StaticPool
from sqladmin import Admin, ModelView
from sqladmin.filters import StaticValuesFilter
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route


class Base(DeclarativeBase):
    pass


class Bench(Base):
    __tablename__ = "bench"
    id: Mapped[int] = mapped_column(primary_key=True)
    title: Mapped[str]

    def __str__(self):
        return self.title


class Run(Base):
    __tablename__ = "run"
    id: Mapped[int] = mapped_column(primary_key=True)
    title: Mapped[str]
    state: Mapped[str]
    heat: Mapped[int]
    bench_id: Mapped[int] = mapped_column(ForeignKey("bench.id"))
    bench: Mapped[Bench] = relationship()


class Runs(ModelView, model=Run):
    column_list = [Run.title, Run.state, Run.heat, Run.bench]
    column_export_list = [Run.title, Run.state, Run.heat, Run.bench]
    column_labels = {"title":"Inspection", "state":"Status", "heat":"Heat", "bench":"Bench"}
    column_sortable_list = [Run.title, Run.heat]
    column_searchable_list = [Run.title]
    column_filters = [StaticValuesFilter(Run.state, [("passed","Passed"),("queued","Queued")])]
    column_default_sort = [(Run.heat, False), (Run.id, False)]
    export_types = ["csv"]
    use_pretty_export = True
    can_create = can_edit = can_delete = False
    page_size = 12
    page_size_options = [12]


def fixture(configure=lambda admin: None, templates_dir=None):
    engine = create_engine("sqlite://", connect_args={"check_same_thread":False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    with engine.begin() as conn:
        conn.execute(Bench.__table__.insert(), [{"id":i,"title":f"B-{i:02d}"} for i in range(1, 61)])
        conn.execute(Run.__table__.insert(), [
            {"id":i,"title":f"{'East' if i % 11 == 0 else 'West'} run {i:04d}",
             "heat":i % 7, "state":"passed" if i % 3 < 2 else "queued", "bench_id":i % 60 + 1}
            for i in range(1, 661)
        ])
    loaded = {"runs":0, "related":0, "sql":[]}

    @event.listens_for(Run, "load")
    def instrument_run(obj, context):
        loaded["runs"] += 1

    @event.listens_for(Bench, "load")
    def instrument_bench(obj, context):
        loaded["related"] += 1

    @event.listens_for(engine, "after_cursor_execute")
    def queries(conn, cursor, statement, parameters, context, executemany):
        loaded["sql"].append({"query":statement, "parameters":parameters})

    async def results(request):
        result = {**loaded}
        if request.query_params.get("reset"):
            loaded.update({"runs":0,"related":0,"sql":[]})
        return JSONResponse(result)

    app = Starlette(routes=[Route("/audit", results)])
    kwargs = {"templates_dir":str(templates_dir)} if templates_dir else {}
    admin = Admin(app, engine, base_url="/inspection", title="Bench inspection", **kwargs)
    admin.add_view(Runs)
    configure(admin)
    return app


def serve(app):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    print(json.dumps({"url":f"http://127.0.0.1:{listener.getsockname()[1]}"}), flush=True)
    uvicorn.Server(uvicorn.Config(app, log_level="error")).run(sockets=[listener])


if __name__ == "__main__":
    serve(fixture())
