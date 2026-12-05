# Route-Bound Review Tickets

The optional Starlette route-review module adds a signed review credential whose scope is derived from the route object selected by Starlette. It supports temporary duty-officer access to one records room while keeping Mount, Host, HTTP, and WebSocket routing on the same binding model. The module does not replace routing; it reads scope["route"] after matching and fails closed when the ticket does not identify the current route and handler generation.

The reference service in route_review_service.py mounts two records-room subapplications at /rooms/archive-a and /rooms/archive-b, a duty desk on duty.records.local, and public static announcements at /announcements/. Both room subapplications reuse child route names such as document_detail and room_ws, so route names alone are not treated as authorization scope.

## Why route names are not enough

Route names are useful for reverse URL generation, but they are not stable identities across reloaded applications or duplicated subapplications. Two Mount instances can contain a child route named document_detail; after an application swap, a name may resolve to a new handler with different data. The ticket therefore binds to a random route binding ID, a handler instance ID, a canonical routing-scope digest, and an explicit resource such as room_id=archive-a.

A valid ticket must pass signature and expiration checks, action checks for HTTP or WebSocket, current binding comparison against scope["route"], normalized scope digest comparison, and resource comparison. A ticket for room A presented to room B is denied as a different active route scope.

## Running the acceptance matrix

The repository includes tests/test_route_review.py and a direct runner. The runner includes a read-only path-probe compatibility shim for restricted sandboxes where traversing a denied parent directory can interrupt pytest collection.

~~~shell
.venv/bin/python check_route_review.py
~~~

In a normal development environment, the focused pytest module can also be run directly.

~~~shell
.venv/bin/python -m pytest tests/test_route_review.py -q
~~~

The matrix covers public announcements, duplicate route names, HTTP and WebSocket access, cross-room replay, forged and expired tickets, scope mutation, Host routing, room replacement, and full service reload.

## Creating the service

RecordsRoomService.build() creates the signing authority, binding registry, pending-review ledger, two room mounts, the Host duty desk, the static announcement mount, and the duty ticket and review endpoints. The service keeps the runtime registries used by the gate and replacement workflow.

~~~python
from starlette.testclient import TestClient
from route_review_service import RecordsRoomService

service = RecordsRoomService.build(secret="change-this-secret")
ticket, claims = service.issue_room_ticket("archive-a", officer="duty-officer-01")

with TestClient(service.app, base_url="http://records.local") as client:
    response = client.get(
        "/rooms/archive-a/documents/DOC-001",
        headers={"X-Review-Ticket": ticket},
    )
    assert response.status_code == 200
~~~

In production, the secret should come from environment configuration or a secret manager. Tickets can be sent through X-Review-Ticket, the RouteReview authorization scheme, or the review_ticket query parameter for WebSocket handshakes.

## Protecting a Mount

RouteReviewGate is an ASGI application that can be installed as middleware on a Mount. Starlette has already selected the mount and updated root_path and path parameters before the gate runs. The registry maps the exact Mount object to its binding; the ticket is issued from that same binding rather than from a display name.

~~~python
from starlette.middleware import Middleware
from starlette.routing import Mount
from starlette.route_review import RouteReviewGate

room_mount = Mount(
    "/rooms/archive-a",
    room_router,
    name="room_a",
    middleware=[
        Middleware(
            RouteReviewGate,
            authority=authority,
            registry=registry,
            ledger=ledger,
        )
    ],
)

binding = registry.bind(
    room_mount,
    handler_id=room_handler_id,
    resource={"room_id": "archive-a"},
    scope=canonical_mount_scope,
)
~~~

Because the gate compares binding IDs instead of only route.name, a ticket issued to room_a cannot be replayed through room_b even when both mounted routers define a child route called document_detail. Qualified reverse names such as room_a:document_detail and room_b:document_detail remain useful for URL generation, while the credential enforces the security boundary.

## Host and WebSocket scope

The same gate works when the selected route is a Host or WebSocketRoute boundary. HTTP denials return JSON with a stable review_status; WebSocket denials send a close message before acceptance. Missing or invalid credentials use close code 4401, active cross-scope attempts use 4403, and replaced or unknown bindings use 4409.

~~~python
response = client.get(
    "http://duty.records.local/scope",
    headers={"X-Review-Ticket": host_ticket},
)

with client.websocket_connect(
    "ws://records.local/rooms/archive-a/ws?review_ticket=" + room_ticket
) as websocket:
    scope_message = websocket.receive_json()
~~~

Starlette TestClient.websocket_connect() joins relative URLs against ws://testserver. Checks that depend on a specific Host scope should use an absolute ws://records.local URL or set the Host header explicitly.

## Reload and application replacement

Replacing a room builds a new router and Mount object, creates new handler and binding IDs, replaces the route in Starlette.router.routes, and marks the previous binding as replaced. A reload builds a fresh service and registry while retaining the configured signing secret when the service reload helper is used.

Old signed tickets remain cryptographically readable, but their binding IDs are no longer current. The gate records them in PendingReviewLedger and returns HTTP 409 or WebSocket close 4409 with review_status=pending_review. This differs from a cross-room attack: an active ticket for another current route returns 403 route_mismatch, while a stale binding enters the review queue.

~~~python
new_runtime = service.replace_room(
    "archive-a",
    documents={"DOC-001": replacement_document},
)

stale = client.get(
    "/rooms/archive-a/summary",
    headers={"X-Review-Ticket": old_ticket},
)
assert stale.status_code == 409
assert stale.json()["review_status"] == "pending_review"
~~~

The public announcements mount uses StaticFiles and has no review gate. Replacing a room or reloading the room registry therefore leaves /announcements/ accessible without a ticket.

## Decision states

The evaluator returns a ReviewDecision with one of the following statuses. HTTP and WebSocket denial codes are mapped in HTTP_STATUS_BY_STATUS and WEBSOCKET_CLOSE_BY_STATUS.

- valid: signature, expiration, action, binding, scope digest, and resource all match.
- missing, malformed, bad_signature, or expired: the credential itself cannot establish authority.
- scope_mismatch: normalized routing facts changed after issuance.
- route_mismatch: the ticket identifies another active route selection.
- resource_forbidden or action_forbidden: the ticket is valid but does not cover the requested room or connection action.
- pending_review: the bound handler was replaced or the binding is unknown after reload, so the ticket is queued for reconciliation.

## API entry points

The reusable objects are TicketAuthority for issuing and verifying HMAC tickets, RouteBindingRegistry for route and handler identities, PendingReviewLedger for stale-ticket reconciliation, and RouteReviewGate as the ASGI enforcement boundary. evaluate_review_ticket() performs the same decision outside ASGI and is useful for unit tests and custom servers.

The reference service exposes demonstration endpoints under /duty/tickets, /duty/host-tickets, /duty/reviews, and /duty/reviews/review_id/resolve. A production deployment should add duty-officer authentication, audit logging, key rotation, and a formal review workflow.
