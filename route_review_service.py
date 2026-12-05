from __future__ import annotations

import secrets
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any

from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.route_review import (
    PendingReviewLedger,
    RouteBinding,
    RouteBindingRegistry,
    RouteReviewGate,
    TicketAuthority,
)
from starlette.routing import Host, Mount, Route, Router, WebSocketRoute
from starlette.staticfiles import StaticFiles
from starlette.websockets import WebSocket

ANNOUNCEMENTS_DIR = Path(__file__).resolve().parent / "route_review_announcements"
DEFAULT_SECRET = "route-review-lab-secret-20261206"


@dataclass(frozen=True)
class RoomDocument:
    document_id: str
    title: str
    body: str


@dataclass(frozen=True)
class RoomDefinition:
    key: str
    room_id: str
    name: str
    documents: dict[str, RoomDocument]


@dataclass
class RoomRuntime:
    definition: RoomDefinition
    handler_id: str
    router: Router
    mount: Mount
    canonical_scope: dict[str, Any]
    binding: RouteBinding | None = None


def default_rooms() -> list[RoomDefinition]:
    return [
        RoomDefinition(
            key="a",
            room_id="archive-a",
            name="甲资料室",
            documents={
                "DOC-001": RoomDocument(
                    "DOC-001",
                    "甲室值班交接册",
                    "ARCHIVE_A_CONTENT: 甲资料室的临时复核内容，仅可由 archive-a 票证读取。",
                ),
                "DOC-002": RoomDocument(
                    "DOC-002",
                    "甲室目录索引",
                    "ARCHIVE_A_INDEX: 甲资料室包含两份可复核材料。",
                ),
            },
        ),
        RoomDefinition(
            key="b",
            room_id="archive-b",
            name="乙资料室",
            documents={
                "DOC-001": RoomDocument(
                    "DOC-001",
                    "乙室值班交接册",
                    "ARCHIVE_B_CONTENT: 乙资料室的临时复核内容，不得被 archive-a 票证读取。",
                ),
                "DOC-002": RoomDocument(
                    "DOC-002",
                    "乙室目录索引",
                    "ARCHIVE_B_INDEX: 乙资料室包含两份可复核材料。",
                ),
            },
        ),
    ]


def canonical_scope(*, path: str, host: str, scope_type: str = "http") -> dict[str, Any]:
    return {
        "type": scope_type,
        "http_version": "1.1",
        "method": "GET",
        "path": path,
        "raw_path": path.encode("utf-8"),
        "root_path": "",
        "scheme": "http" if scope_type == "http" else "ws",
        "query_string": b"",
        "headers": [(b"host", host.encode("utf-8")), (b"user-agent", b"route-review-lab")],
        "client": ("127.0.0.1", 50000),
        "server": (host, 80),
        "state": {},
    }


def build_room_router(definition: RoomDefinition) -> Router:
    async def room_summary(request: Request) -> JSONResponse:
        decision = request.scope["route_review"]
        claims = decision.claims or {}
        binding = claims.get("binding", {})
        return JSONResponse(
            {
                "room_id": definition.room_id,
                "room_name": definition.name,
                "officer": claims.get("officer"),
                "ticket_id": decision.ticket_id,
                "binding_id": decision.details.get("binding_id"),
                "route_ref": decision.details.get("route_ref"),
                "handler_id": binding.get("handler_id"),
                "documents": [
                    {"document_id": document.document_id, "title": document.title}
                    for document in definition.documents.values()
                ],
            }
        )

    async def document_detail(request: Request) -> JSONResponse:
        document_id = request.path_params["document_id"]
        document = definition.documents.get(document_id)
        if document is None:
            raise HTTPException(status_code=404, detail=f"资料室 {definition.room_id} 没有文档 {document_id}")
        decision = request.scope["route_review"]
        return JSONResponse(
            {
                "room_id": definition.room_id,
                "room_name": definition.name,
                "document_id": document.document_id,
                "title": document.title,
                "content": document.body,
                "binding_id": decision.details.get("binding_id"),
                "route_ref": decision.details.get("route_ref"),
            }
        )

    async def room_websocket(websocket: WebSocket) -> None:
        decision = websocket.scope["route_review"]
        await websocket.accept()
        await websocket.send_json(
            {
                "type": "room_scope",
                "room_id": definition.room_id,
                "room_name": definition.name,
                "binding_id": decision.details.get("binding_id"),
                "route_ref": decision.details.get("route_ref"),
                "document_ids": list(definition.documents),
            }
        )
        await websocket.close(code=1000)

    return Router(
        routes=[
            Route("/summary", room_summary, methods=["GET"], name="room_summary"),
            Route("/documents/{document_id}", document_detail, methods=["GET"], name="document_detail"),
            WebSocketRoute("/ws", room_websocket, name="room_ws"),
        ]
    )


def build_room_runtime(
    definition: RoomDefinition,
    authority: TicketAuthority,
    registry: RouteBindingRegistry,
    ledger: PendingReviewLedger,
) -> RoomRuntime:
    router = build_room_router(definition)
    mount = Mount(
        f"/rooms/{definition.room_id}",
        router,
        name=f"room_{definition.key}",
        middleware=[
            Middleware(
                RouteReviewGate,
                authority=authority,
                registry=registry,
                ledger=ledger,
            )
        ],
    )
    pre_scope = canonical_scope(path=f"/rooms/{definition.room_id}/", host="records.local")
    match, child_scope = mount.matches(pre_scope)
    if match.name != "FULL":
        raise RuntimeError(f"canonical room route did not fully match: {definition.room_id}")
    canonical_scope_value = {**pre_scope, **child_scope}
    handler_id = f"room-{definition.key}-handler-{secrets.token_hex(8)}"
    return RoomRuntime(
        definition=definition,
        handler_id=handler_id,
        router=router,
        mount=mount,
        canonical_scope=canonical_scope_value,
    )


def build_host_router() -> Router:
    async def host_scope(request: Request) -> JSONResponse:
        decision = request.scope["route_review"]
        claims = decision.claims or {}
        return JSONResponse(
            {
                "host": "duty.records.local",
                "route_name": "duty_desk_host",
                "officer": claims.get("officer"),
                "binding_id": decision.details.get("binding_id"),
                "route_ref": decision.details.get("route_ref"),
            }
        )

    async def host_websocket(websocket: WebSocket) -> None:
        decision = websocket.scope["route_review"]
        await websocket.accept()
        await websocket.send_json(
            {
                "type": "host_scope",
                "host": "duty.records.local",
                "binding_id": decision.details.get("binding_id"),
                "route_ref": decision.details.get("route_ref"),
            }
        )
        await websocket.close(code=1000)

    return Router(
        routes=[
            Route("/scope", host_scope, methods=["GET"], name="duty_host_scope"),
            WebSocketRoute("/ws", host_websocket, name="duty_host_ws"),
        ]
    )


class RecordsRoomService:
    def __init__(
        self,
        *,
        secret: str,
        announcements_dir: Path,
        authority: TicketAuthority,
        registry: RouteBindingRegistry,
        ledger: PendingReviewLedger,
        rooms: list[RoomRuntime],
        host_route: Host,
        host_binding: RouteBinding,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.secret = secret
        self.announcements_dir = announcements_dir
        self.authority = authority
        self.registry = registry
        self.ledger = ledger
        self.rooms = rooms
        self.rooms_by_key = {room.definition.key: room for room in rooms}
        self.rooms_by_id = {room.definition.room_id: room for room in rooms}
        self.host_route = host_route
        self.host_binding = host_binding
        self.clock = clock
        self.app: Starlette | None = None

    @classmethod
    def build(
        cls,
        *,
        secret: str = DEFAULT_SECRET,
        announcements_dir: str | Path = ANNOUNCEMENTS_DIR,
        clock: Callable[[], float] | None = None,
    ) -> RecordsRoomService:
        current_clock = clock or time.time
        ledger = PendingReviewLedger()
        authority = TicketAuthority(secret, clock=current_clock)
        registry = RouteBindingRegistry()

        host_router = build_host_router()
        host_gate = RouteReviewGate(
            host_router,
            authority=authority,
            registry=registry,
            ledger=ledger,
            required_actions={"http": "host:read", "websocket": "host:websocket"},
        )
        host_route = Host("duty.records.local", host_gate, name="duty_desk_host")
        host_pre_scope = canonical_scope(path="/scope", host="duty.records.local")
        _, host_child_scope = host_route.matches(host_pre_scope)
        host_canonical_scope = {**host_pre_scope, **host_child_scope}
        host_binding = registry.bind(
            host_route,
            handler_id=f"duty-host-handler-{secrets.token_hex(8)}",
            resource={"host": "duty.records.local"},
            scope=host_canonical_scope,
            route_ref="Host:duty_desk_host:duty.records.local",
        )

        rooms: list[RoomRuntime] = []
        routes: list[Any] = [host_route]
        for definition in default_rooms():
            runtime = build_room_runtime(definition, authority, registry, ledger)
            runtime.binding = registry.bind(
                runtime.mount,
                handler_id=runtime.handler_id,
                resource={"room_id": definition.room_id, "room_key": definition.key},
                scope=runtime.canonical_scope,
                route_ref=f"Mount:room_{definition.key}:/rooms/{definition.room_id}",
            )
            rooms.append(runtime)
            routes.append(runtime.mount)

        announcements = StaticFiles(directory=str(Path(announcements_dir)), html=True)
        announcements_mount = Mount("/announcements", announcements, name="announcements")
        routes.append(announcements_mount)

        service = cls(
            secret=secret,
            announcements_dir=Path(announcements_dir),
            authority=authority,
            registry=registry,
            ledger=ledger,
            rooms=rooms,
            host_route=host_route,
            host_binding=host_binding,
            clock=current_clock,
        )

        duty_router = Router(
            routes=[
                Route("/tickets", service.create_room_ticket, methods=["POST"], name="issue_room_review_ticket"),
                Route("/host-tickets", service.create_host_ticket, methods=["POST"], name="issue_host_review_ticket"),
                Route("/reviews", service.list_reviews, methods=["GET"], name="list_pending_reviews"),
                Route(
                    "/reviews/{review_id}/resolve",
                    service.resolve_review,
                    methods=["POST"],
                    name="resolve_pending_review",
                ),
            ]
        )
        duty_mount = Mount("/duty", duty_router, name="duty_desk")
        routes.append(duty_mount)
        routes.append(Route("/", service.index, methods=["GET"], name="service_index"))

        service.app = Starlette(routes=routes)
        return service

    async def index(self, request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "service": "records-room-route-review",
                "rooms": [
                    {"room_id": room.definition.room_id, "name": room.definition.name, "mount": room.mount.path}
                    for room in self.rooms
                ],
                "announcements": "/announcements/",
                "duty": "/duty/",
                "host": "http://duty.records.local/scope",
            }
        )

    def issue_room_ticket(
        self,
        room_id: str,
        officer: str = "duty-officer",
        *,
        ttl_seconds: int | None = None,
    ) -> tuple[str, dict[str, Any]]:
        runtime = self.rooms_by_id[room_id]
        if runtime.binding is None:
            raise RuntimeError(f"room {room_id} has no review binding")
        token = self.authority.issue(
            runtime.binding,
            officer=officer,
            actions=["room:read", "room:websocket"],
            ttl_seconds=ttl_seconds,
        )
        claims = self.authority.decode(token, verify_expiration=False)
        return token, claims

    def issue_host_ticket(self, officer: str = "duty-officer") -> tuple[str, dict[str, Any]]:
        token = self.authority.issue(
            self.host_binding,
            officer=officer,
            actions=["host:read", "host:websocket"],
        )
        claims = self.authority.decode(token, verify_expiration=False)
        return token, claims

    async def create_room_ticket(self, request: Request) -> JSONResponse:
        payload = await self._json_body(request)
        room_id = str(payload.get("room_id") or "")
        officer = str(payload.get("officer") or "duty-officer")
        if room_id not in self.rooms_by_id:
            raise HTTPException(status_code=404, detail=f"未知资料室: {room_id}")
        token, claims = self.issue_room_ticket(room_id, officer)
        binding = claims["binding"]
        return JSONResponse(
            {
                "ticket": token,
                "ticket_id": claims["tid"],
                "room_id": room_id,
                "officer": officer,
                "expires_at": claims["exp"],
                "binding_id": binding["id"],
                "route_ref": f"Mount:room_{self.rooms_by_id[room_id].definition.key}:/rooms/{room_id}",
            }
        )

    async def create_host_ticket(self, request: Request) -> JSONResponse:
        payload = await self._json_body(request)
        officer = str(payload.get("officer") or "duty-officer")
        token, claims = self.issue_host_ticket(officer)
        return JSONResponse(
            {
                "ticket": token,
                "ticket_id": claims["tid"],
                "host": "duty.records.local",
                "officer": officer,
                "expires_at": claims["exp"],
                "binding_id": self.host_binding.binding_id,
                "route_ref": self.host_binding.route_ref,
            }
        )

    async def list_reviews(self, request: Request) -> JSONResponse:
        return JSONResponse({"items": [asdict(item) for item in self.ledger.items()]})

    async def resolve_review(self, request: Request) -> JSONResponse:
        review_id = request.path_params["review_id"]
        payload = await self._json_body(request, required=False)
        decision = str(payload.get("decision") or "confirmed")
        reviewer = str(payload.get("reviewer") or "reviewer")
        item = self.ledger.resolve(review_id, decision, reviewer)
        if item is None:
            raise HTTPException(status_code=404, detail=f"未知复核单: {review_id}")
        return JSONResponse(asdict(item))

    def replace_room(
        self,
        room_id: str,
        *,
        documents: dict[str, RoomDocument] | None = None,
    ) -> RoomRuntime:
        if self.app is None:
            raise RuntimeError("service application has not been built")
        old_runtime = self.rooms_by_id[room_id]
        definition = old_runtime.definition
        if documents is not None:
            definition = replace(definition, documents=documents)
        new_runtime = build_room_runtime(definition, self.authority, self.registry, self.ledger)
        new_binding = self.registry.replace(
            old_runtime.mount,
            new_runtime.mount,
            handler_id=new_runtime.handler_id,
            resource={"room_id": definition.room_id, "room_key": definition.key},
            scope=new_runtime.canonical_scope,
            route_ref=f"Mount:room_{definition.key}:/rooms/{definition.room_id}",
        )
        new_runtime.binding = new_binding
        for index, route in enumerate(self.app.router.routes):
            if route is old_runtime.mount:
                self.app.router.routes[index] = new_runtime.mount
                break
        else:
            raise RuntimeError(f"old mount for {room_id} was not found")
        self.rooms_by_key[definition.key] = new_runtime
        self.rooms_by_id[definition.room_id] = new_runtime
        self.rooms = [new_runtime if room is old_runtime else room for room in self.rooms]
        return new_runtime

    def reload(self) -> RecordsRoomService:
        return RecordsRoomService.build(
            secret=self.secret,
            announcements_dir=self.announcements_dir,
            clock=self.clock,
        )

    @staticmethod
    async def _json_body(request: Request, *, required: bool = True) -> dict[str, Any]:
        try:
            payload = await request.json()
        except Exception as exc:
            if required:
                raise HTTPException(status_code=400, detail="请求体必须是 JSON 对象") from exc
            return {}
        if not isinstance(payload, dict):
            if required:
                raise HTTPException(status_code=400, detail="请求体必须是 JSON 对象")
            return {}
        return payload


def create_app() -> Starlette:
    service = RecordsRoomService.build()
    assert service.app is not None
    return service.app


app = create_app()
