from __future__ import annotations

from functools import partial
import json
import socket

from starlette.applications import Starlette
from starlette_admin import BaseAdmin, CustomView
from starlette_admin.widgets import ChartWidget, ColumnWidget, TabsWidget
import uvicorn




async def series(name, offset, request):
    return [
        {"name": f"{name} observed", "data": [((i * 3 + offset) % 22) + 4 for i in range(70)]},
        {"name": f"{name} reference", "data": [((i // 3 + offset) % 27) + 2 for i in range(70)]},
    ]


def reading(name, offset):
    return ChartWidget(
        title=name,
        chart_type="line",
        height=160,
        options={
            "chart": {"id": name.lower().replace(" ", "-"), "animations": {"enabled": False}},
            "legend": {"show": True},
        },
        series_callback=partial(series, name, offset),
    )


def stack(labels, offset):
    return ColumnWidget([reading(name, offset + index) for index, name in enumerate(labels)])


dashboard = ColumnWidget([
    reading("Ambient", 1),
    TabsWidget([
        ("Overview", stack(["Rack inlet", "Room return"], 3)),
        ("Archive", TabsWidget([
            ("Daily", stack(["Intake log", "Return log"], 6)),
            ("Diagnostics", stack(["Pump drift", "Valve drift"], 9)),
        ])),
        ("Allocation", stack(["Line flow", "Unused load"], 12)),
    ]),
])
app = Starlette()
admin = BaseAdmin(
    title="Building systems", index_view=CustomView(menu_label="Readings", widget=dashboard),
    secret_key="local-dashboard-calibration",
)
admin.mount_to(app)

if __name__ == "__main__":
    with socket.create_server(("127.0.0.1", 0)) as listener:
        print(json.dumps({"port": listener.getsockname()[1]}), flush=True)
        uvicorn.Server(uvicorn.Config(app, log_level="error")).run(sockets=[listener])
