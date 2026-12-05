from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from route_review_service import RecordsRoomService, RoomDocument
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.route_review import (
    PendingReviewLedger,
    ReviewStatus,
    RouteBindingRegistry,
    RouteReviewGate,
    TicketAuthority,
    evaluate_review_ticket,
)
from starlette.routing import NoMatchFound, WebSocketRoute
from starlette.testclient import TestClient
from starlette.websockets import WebSocket, WebSocketDisconnect


@pytest.fixture
def announcements_dir(tmp_path: Path) -> Path:
    directory = tmp_path / "announcements"
    directory.mkdir()
    (directory / "notice.txt").write_text("PUBLIC_ANNOUNCEMENT_BODY", encoding="utf-8")
    return directory


@pytest.fixture
def service(announcements_dir: Path) -> RecordsRoomService:
    return RecordsRoomService.build(secret="route-review-test-secret", announcements_dir=announcements_dir)


@pytest.fixture
def client(service: RecordsRoomService) -> Iterator[TestClient]:
    assert service.app is not None
    with TestClient(service.app, base_url="http://records.local") as test_client:
        yield test_client


def test_announcements_remain_public_without_ticket(client: TestClient) -> None:
    response = client.get("/announcements/notice.txt")

    assert response.status_code == 200
    assert response.text == "PUBLIC_ANNOUNCEMENT_BODY"


def test_duplicate_route_names_are_resolved_by_qualified_mount(client: TestClient, service: RecordsRoomService) -> None:
    room_a = service.rooms_by_id["archive-a"]
    room_b = service.rooms_by_id["archive-b"]
    assert service.app is not None

    assert room_a.router.routes[1].name == "document_detail"
    assert room_b.router.routes[1].name == "document_detail"
    assert service.app.url_path_for("room_a:document_detail", document_id="DOC-001") == (
        "/rooms/archive-a/documents/DOC-001"
    )
    assert service.app.url_path_for("room_b:document_detail", document_id="DOC-001") == (
        "/rooms/archive-b/documents/DOC-001"
    )
    with pytest.raises(NoMatchFound):
        service.app.url_path_for("document_detail", document_id="DOC-001")


def test_room_ticket_is_bound_to_designated_room(client: TestClient, service: RecordsRoomService) -> None:
    ticket_a = service.issue_room_ticket("archive-a", officer="值班员林")[0]
    ticket_b = service.issue_room_ticket("archive-b", officer="值班员林")[0]

    response_a = client.get("/rooms/archive-a/summary", headers={"X-Review-Ticket": ticket_a})
    assert response_a.status_code == 200
    assert response_a.json()["room_id"] == "archive-a"

    document_a = client.get("/rooms/archive-a/documents/DOC-001", headers={"X-Review-Ticket": ticket_a})
    assert document_a.status_code == 200
    assert "ARCHIVE_A_CONTENT" in document_a.json()["content"]

    cross_from_a = client.get("/rooms/archive-b/documents/DOC-001", headers={"X-Review-Ticket": ticket_a})
    assert cross_from_a.status_code == 403
    assert cross_from_a.json()["review_status"] == ReviewStatus.ROUTE_MISMATCH.value
    assert "ARCHIVE_B_CONTENT" not in cross_from_a.text

    document_b = client.get("/rooms/archive-b/documents/DOC-001", headers={"X-Review-Ticket": ticket_b})
    assert document_b.status_code == 200
    assert "ARCHIVE_B_CONTENT" in document_b.json()["content"]

    cross_from_b = client.get("/rooms/archive-a/documents/DOC-001", headers={"X-Review-Ticket": ticket_b})
    assert cross_from_b.status_code == 403
    assert cross_from_b.json()["review_status"] == ReviewStatus.ROUTE_MISMATCH.value
    assert "ARCHIVE_A_CONTENT" not in cross_from_b.text

    issued = client.post(
        "/duty/tickets",
        json={"room_id": "archive-a", "officer": "值班员周"},
    )
    assert issued.status_code == 200
    assert issued.json()["room_id"] == "archive-a"
    assert issued.json()["ticket"].count(".") == 2


def test_invalid_tickets_are_rejected_before_handler(client: TestClient, service: RecordsRoomService) -> None:
    missing = client.get("/rooms/archive-a/summary")
    assert missing.status_code == 401
    assert missing.json()["review_status"] == ReviewStatus.MISSING.value

    malformed = client.get("/rooms/archive-a/summary", headers={"X-Review-Ticket": "not-a-ticket"})
    assert malformed.status_code == 401
    assert malformed.json()["review_status"] == ReviewStatus.MALFORMED.value

    runtime_a = service.rooms_by_id["archive-a"]
    wrong_authority = TicketAuthority("another-secret")
    forged = wrong_authority.issue(runtime_a.binding, officer="attacker", actions=["room:read", "room:websocket"])
    bad_signature = client.get("/rooms/archive-a/summary", headers={"X-Review-Ticket": forged})
    assert bad_signature.status_code == 401
    assert bad_signature.json()["review_status"] == ReviewStatus.BAD_SIGNATURE.value

    expired = service.authority.issue(runtime_a.binding, officer="expired", ttl_seconds=-1)
    expired_response = client.get("/rooms/archive-a/summary", headers={"X-Review-Ticket": expired})
    assert expired_response.status_code == 401
    assert expired_response.json()["review_status"] == ReviewStatus.EXPIRED.value


def test_scope_changes_break_ticket_binding(service: RecordsRoomService) -> None:
    runtime = service.rooms_by_id["archive-a"]
    token = service.issue_room_ticket("archive-a")[0]
    scope = dict(runtime.canonical_scope)
    scope["route"] = runtime.mount

    valid = evaluate_review_ticket(
        token,
        authority=service.authority,
        registry=service.registry,
        scope=scope,
        ledger=service.ledger,
        required_action="room:read",
    )
    assert valid.ok is True

    changed_root = dict(scope)
    changed_root["root_path"] = "/changed-mount"
    root_decision = evaluate_review_ticket(
        token,
        authority=service.authority,
        registry=service.registry,
        scope=changed_root,
        ledger=service.ledger,
        required_action="room:read",
    )
    assert root_decision.status is ReviewStatus.SCOPE_MISMATCH

    changed_host = dict(scope)
    changed_host["headers"] = [(b"host", b"attacker.example")]
    host_decision = evaluate_review_ticket(
        token,
        authority=service.authority,
        registry=service.registry,
        scope=changed_host,
        ledger=service.ledger,
        required_action="room:read",
    )
    assert host_decision.status is ReviewStatus.SCOPE_MISMATCH

    changed_params = dict(scope)
    changed_params["path_params"] = {"room_id": "archive-b"}
    params_decision = evaluate_review_ticket(
        token,
        authority=service.authority,
        registry=service.registry,
        scope=changed_params,
        ledger=service.ledger,
        required_action="room:read",
    )
    assert params_decision.status is ReviewStatus.SCOPE_MISMATCH


def test_room_websocket_uses_same_route_scope(client: TestClient, service: RecordsRoomService) -> None:
    ticket_a = service.issue_room_ticket("archive-a")[0]
    ticket_b = service.issue_room_ticket("archive-b")[0]
    url_a = f"ws://records.local/rooms/archive-a/ws?review_ticket={ticket_a}"

    with client.websocket_connect(url_a) as websocket:
        message = websocket.receive_json()
        assert message["type"] == "room_scope"
        assert message["room_id"] == "archive-a"

    with pytest.raises(WebSocketDisconnect) as missing_exc:
        with client.websocket_connect("ws://records.local/rooms/archive-a/ws"):
            pass
    assert missing_exc.value.code == 4401

    with pytest.raises(WebSocketDisconnect) as cross_exc:
        with client.websocket_connect(f"ws://records.local/rooms/archive-a/ws?review_ticket={ticket_b}"):
            pass
    assert cross_exc.value.code == 4403
    assert cross_exc.value.reason == ReviewStatus.ROUTE_MISMATCH.value


def test_host_route_can_interpret_ticket_scope(client: TestClient, service: RecordsRoomService) -> None:
    host_ticket = service.issue_host_ticket("值班员赵")[0]

    response = client.get(
        "http://duty.records.local/scope",
        headers={"X-Review-Ticket": host_ticket},
    )
    assert response.status_code == 200
    assert response.json()["host"] == "duty.records.local"
    assert response.json()["route_name"] == "duty_desk_host"

    with client.websocket_connect(
        "/ws",
        headers={"host": "duty.records.local", "X-Review-Ticket": host_ticket},
    ) as websocket:
        message = websocket.receive_json()
        assert message["type"] == "host_scope"
        assert message["host"] == "duty.records.local"


def test_direct_websocket_route_has_its_own_route_binding() -> None:
    ledger = PendingReviewLedger()
    authority = TicketAuthority("direct-websocket-secret")
    registry = RouteBindingRegistry()

    async def review_socket(websocket: WebSocket) -> None:
        await websocket.accept()
        await websocket.send_json({"route_name": websocket.scope["route"].name})
        await websocket.close(code=1000)

    route = WebSocketRoute(
        "/review-ws",
        review_socket,
        name="direct_review_ws",
        middleware=[
            Middleware(
                RouteReviewGate,
                authority=authority,
                registry=registry,
                ledger=ledger,
            )
        ],
    )
    canonical_scope = {
        "type": "websocket",
        "root_path": "",
        "headers": [(b"host", b"review-ws.local")],
        "path_params": {},
    }
    binding = registry.bind(
        route,
        resource={"channel": "review-ws"},
        scope=canonical_scope,
        route_ref="WebSocketRoute:direct_review_ws",
    )
    app = Starlette(routes=[route])
    ticket = authority.issue(binding, officer="ws-officer")

    with TestClient(app) as client:
        with client.websocket_connect("ws://review-ws.local/review-ws?review_ticket=" + ticket) as websocket:
            assert websocket.receive_json() == {"route_name": "direct_review_ws"}

        with pytest.raises(WebSocketDisconnect) as missing_exc:
            with client.websocket_connect("ws://review-ws.local/review-ws"):
                pass
        assert missing_exc.value.code == 4401


def test_room_replacement_marks_old_ticket_pending_and_keeps_announcements(
    client: TestClient,
    service: RecordsRoomService,
    announcements_dir: Path,
) -> None:
    old_ticket = service.issue_room_ticket("archive-a", officer="换版前值班员")[0]
    old_runtime = service.rooms_by_id["archive-a"]

    replacement_documents = {
        "DOC-001": RoomDocument("DOC-001", "新版甲册", "REPLACED_A_CONTENT_AFTER_APP_SWAP"),
    }
    new_runtime = service.replace_room("archive-a", documents=replacement_documents)
    assert new_runtime.mount is not old_runtime.mount
    assert new_runtime.binding is not None
    assert old_runtime.binding is not None
    assert new_runtime.binding.binding_id != old_runtime.binding.binding_id
    assert service.app is not None
    assert service.app.url_path_for("room_a:document_detail", document_id="DOC-001") == (
        "/rooms/archive-a/documents/DOC-001"
    )

    stale_response = client.get("/rooms/archive-a/summary", headers={"X-Review-Ticket": old_ticket})
    assert stale_response.status_code == 409
    stale_payload = stale_response.json()
    assert stale_payload["review_status"] == ReviewStatus.PENDING_REVIEW.value
    review_id = stale_payload["review_id"]
    assert review_id

    with pytest.raises(WebSocketDisconnect) as ws_exc:
        with client.websocket_connect(f"ws://records.local/rooms/archive-a/ws?review_ticket={old_ticket}"):
            pass
    assert ws_exc.value.code == 4409

    reviews = client.get("/duty/reviews")
    assert reviews.status_code == 200
    assert any(item["review_id"] == review_id and item["status"] == "open" for item in reviews.json()["items"])

    resolved = client.post(
        f"/duty/reviews/{review_id}/resolve",
        json={"decision": "confirmed", "reviewer": "复核员周"},
    )
    assert resolved.status_code == 200
    assert resolved.json()["status"] == "resolved"

    new_ticket = service.issue_room_ticket("archive-a", officer="换版后值班员")[0]
    new_document = client.get("/rooms/archive-a/documents/DOC-001", headers={"X-Review-Ticket": new_ticket})
    assert new_document.status_code == 200
    assert new_document.json()["content"] == "REPLACED_A_CONTENT_AFTER_APP_SWAP"

    announcement = client.get("/announcements/notice.txt")
    assert announcement.status_code == 200
    assert announcement.text == "PUBLIC_ANNOUNCEMENT_BODY"

    replacement_notice = announcements_dir / "notice.txt"
    assert replacement_notice.exists()


def test_full_reload_unknown_binding_goes_pending_but_public_announcements_stay_available(
    service: RecordsRoomService,
    announcements_dir: Path,
) -> None:
    old_ticket = service.issue_room_ticket("archive-a")[0]
    reloaded_service = service.reload()
    assert reloaded_service.app is not None

    with TestClient(reloaded_service.app, base_url="http://records.local") as client:
        stale = client.get("/rooms/archive-a/summary", headers={"X-Review-Ticket": old_ticket})
        assert stale.status_code == 409
        assert stale.json()["review_status"] == ReviewStatus.PENDING_REVIEW.value
        assert reloaded_service.ledger.open_items()

        announcement = client.get("/announcements/notice.txt")
        assert announcement.status_code == 200
        assert announcement.text == "PUBLIC_ANNOUNCEMENT_BODY"

        new_ticket = reloaded_service.issue_room_ticket("archive-a")[0]
        current = client.get("/rooms/archive-a/summary", headers={"X-Review-Ticket": new_ticket})
        assert current.status_code == 200
        assert current.json()["room_id"] == "archive-a"
