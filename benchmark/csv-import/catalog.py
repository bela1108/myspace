from __future__ import annotations

import csv
import json
from pathlib import Path
from random import Random
import socket
from tempfile import TemporaryDirectory

from sqlalchemy import Integer, String, Text, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Session, mapped_column
from sqlalchemy.pool import StaticPool
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette_admin.contrib.sqla import Admin, ModelView
import uvicorn


REQUESTS: list[dict] = []
WORK = TemporaryDirectory(prefix="local-import-wizard-")
ROOT = Path(WORK.name)


class Base(DeclarativeBase):
    pass


class ShelfItem(Base):
    __tablename__ = "shelf"
    id = mapped_column(Integer, primary_key=True)
    name = mapped_column(String(64), nullable=False)
    note = mapped_column(Text, nullable=True)


class ShelfView(ModelView):
    fields = ["id", "name", "note"]

    def can_import(self, request):
        return True


for batch in ["Draft A", "Final B"]:
    directory = ROOT / batch[0]
    directory.mkdir()
    random = Random(batch)
    with (directory / "guide.csv").open("w", encoding="utf-8", newline="") as out:
        writer = csv.writer(out)
        writer.writerow(["name", "note"])
        for index in range(14):
            text = "".join(random.choices("ABCDEFGHJKLMNPQRSTUVWXYZ", k=24000))
            writer.writerow([f"{batch} {index:02d}", text])

engine = create_engine(
    "sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False},
)
Base.metadata.create_all(engine)


async def stats(request):
    with Session(engine) as session:
        rows = list(session.scalars(select(ShelfItem).order_by(ShelfItem.id)))
        records = [{"name": row.name, "noteSize": len(row.note or "")} for row in rows]
    return JSONResponse({"requests": REQUESTS, "records": records})


app = Starlette(routes=[Route("/stats", stats)])
admin = Admin(engine, secret_key="local-wizard-calibration")
view = ShelfView(ShelfItem)
admin.add_view(view)
admin.mount_to(app)

async def observe(scope, receive, send):
    if scope["type"] != "http" or not scope["path"].endswith("/import"):
        await app(scope, receive, send)
        return
    request = {
        "preview": scope["query_string"] == b"preview=1",
        "body": 0,
        "status": 0,
    }
    REQUESTS.append(request)

    async def record_input():
        message = await receive()
        request["body"] += len(message.get("body", b""))
        return message

    async def record_output(message):
        if message["type"] == "http.response.start":
            request["status"] = message["status"]
        await send(message)

    await app(scope, record_input, record_output)


if __name__ == "__main__":
    with socket.create_server(("127.0.0.1", 0)) as listener:
        print(json.dumps({
            "port": listener.getsockname()[1],
            "route": f"/admin/{view.key}/list",
            "paths": [str(ROOT / bucket / "guide.csv") for bucket in ["D", "F"]],
        }), flush=True)
        uvicorn.Server(uvicorn.Config(observe, log_level="error")).run(sockets=[listener])
