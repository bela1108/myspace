"""Read-only SQLAdmin preview, with long opaque inspection IDs."""
import hashlib
import json
import socket

import uvicorn

from sqlalchemy import create_engine, update
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.pool import StaticPool
from sqladmin import Admin, ModelView, action
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse
from starlette.routing import Route

TOTAL = 487


def identity(index):
    return hashlib.sha256(f"inspection-batch-2026-{index}".encode()).hexdigest()


def result(ids):
    return {
        "count": len(ids),
        "digest": hashlib.sha256("\n".join(ids).encode()).hexdigest(),
    }


class Base(DeclarativeBase):
    pass


class Reading(Base):
    __tablename__ = "reading"
    ref: Mapped[str] = mapped_column(primary_key=True)
    rank: Mapped[int]
    title: Mapped[str]


class Readings(ModelView, model=Reading):
    column_list = [Reading.rank, Reading.title]
    column_sortable_list = [Reading.rank]
    column_default_sort = [(Reading.rank, False)]
    can_create = False
    can_edit = False
    can_delete = False
    can_export = False
    page_size = TOTAL
    page_size_options = [TOTAL]

    @action("preview", label="Preview selected records", add_in_detail=False)
    async def preview(self, request: Request):
        selected = request.query_params.get("pks", "")
        ids = selected.split(",") if selected else []
        preview = result(ids)
        return HTMLResponse(
            '<!doctype html><meta charset="utf-8"><title>Review preview</title><h1>Review preview</h1>'
            f'<output id="selection-result" data-count="{preview["count"]}" data-digest="{preview["digest"]}">'
            f'{preview["count"]} selected</output>'
        )


def fixture(configure=None, templates_dir=None):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    with engine.begin() as conn:
        conn.execute(Reading.__table__.insert(), [
            {"ref": identity(index), "rank": index, "title": f"Bench record {index:03}"}
            for index in range(TOTAL)
        ])

    log = []

    async def audit(request):
        return JSONResponse(log)

    async def refresh_rank(request):
        with engine.begin() as connection:
            connection.execute(update(Reading).where(Reading.ref == identity(0)).values(rank=999))
            connection.execute(update(Reading).where(Reading.ref == identity(6)).values(rank=-1))
        return JSONResponse({"rank_revision": 2})

    app = Starlette(routes=[Route("/audit", audit), Route("/refresh-rank", refresh_rank, methods=["POST"])])
    kwargs = {"templates_dir": str(templates_dir)} if templates_dir else {}
    admin = Admin(app, engine, base_url="/quality", title="Instrument review", **kwargs)
    if configure:
        configure(app, admin, engine)
    admin.add_view(Readings)

    async def observe(scope, receive, send):
        if scope["type"] != "http" or scope["path"] == "/audit":
            await app(scope, receive, send)
            return
        entry = {"path": scope["path"], "query_bytes": len(scope["query_string"]), "method": scope["method"], "body_bytes": 0}

        async def receive_counted():
            incoming = await receive()
            if incoming["type"] == "http.request":
                entry["body_bytes"] += len(incoming.get("body", b""))
            return incoming

        async def send_counted(message):
            if message["type"] == "http.response.start":
                entry["status"] = message["status"]
            await send(message)

        try:
            await app(scope, receive_counted, send_counted)
        finally:
            log.append(entry)

    return observe


def serve(app):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    config = uvicorn.Config(app, log_level="error", h11_max_incomplete_event_size=131072)
    print(json.dumps({"url": f"http://127.0.0.1:{listener.getsockname()[1]}"}), flush=True)
    uvicorn.Server(config).run(sockets=[listener])


if __name__ == "__main__":
    serve(fixture())
