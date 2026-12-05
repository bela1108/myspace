from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from collections.abc import Callable, Collection
from dataclasses import dataclass, field, replace
from enum import StrEnum
from typing import Any

from starlette._utils import parse_host_header
from starlette.datastructures import Headers, QueryParams
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

TOKEN_PREFIX = "RVT1"


class ReviewStatus(StrEnum):
    VALID = "valid"
    MISSING = "missing"
    MALFORMED = "malformed"
    BAD_SIGNATURE = "bad_signature"
    EXPIRED = "expired"
    SCOPE_MISMATCH = "scope_mismatch"
    ROUTE_MISMATCH = "route_mismatch"
    RESOURCE_FORBIDDEN = "resource_forbidden"
    ACTION_FORBIDDEN = "action_forbidden"
    PENDING_REVIEW = "pending_review"


HTTP_STATUS_BY_STATUS = {
    ReviewStatus.MISSING: 401,
    ReviewStatus.MALFORMED: 401,
    ReviewStatus.BAD_SIGNATURE: 401,
    ReviewStatus.EXPIRED: 401,
    ReviewStatus.SCOPE_MISMATCH: 403,
    ReviewStatus.ROUTE_MISMATCH: 403,
    ReviewStatus.RESOURCE_FORBIDDEN: 403,
    ReviewStatus.ACTION_FORBIDDEN: 403,
    ReviewStatus.PENDING_REVIEW: 409,
}


WEBSOCKET_CLOSE_BY_STATUS = {
    ReviewStatus.MISSING: 4401,
    ReviewStatus.MALFORMED: 4401,
    ReviewStatus.BAD_SIGNATURE: 4401,
    ReviewStatus.EXPIRED: 4401,
    ReviewStatus.SCOPE_MISMATCH: 4403,
    ReviewStatus.ROUTE_MISMATCH: 4403,
    ReviewStatus.RESOURCE_FORBIDDEN: 4403,
    ReviewStatus.ACTION_FORBIDDEN: 4403,
    ReviewStatus.PENDING_REVIEW: 4409,
}


class TicketError(Exception):
    status = ReviewStatus.MALFORMED


class TicketSignatureError(TicketError):
    status = ReviewStatus.BAD_SIGNATURE


class TicketExpiredError(TicketError):
    status = ReviewStatus.EXPIRED


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def digest_value(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def _b64encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


def normalized_host(scope: Scope) -> str:
    host_header = Headers(scope=scope).get("host")
    parsed_host = parse_host_header(host_header)
    if parsed_host is not None:
        return parsed_host.host.lower()
    return (host_header or "").split(":", 1)[0].lower()


def scope_facts(route: Any, scope: Scope, resource: dict[str, str] | None = None) -> dict[str, Any]:
    pattern = getattr(route, "path_format", None) or getattr(route, "host_format", None)
    path_params = scope.get("path_params", {})
    return {
        "host": normalized_host(scope),
        "root_path": scope.get("root_path", ""),
        "route_kind": type(route).__name__,
        "route_name": getattr(route, "name", None),
        "route_pattern": pattern,
        "path_params": dict(path_params) if isinstance(path_params, dict) else {},
        "resource": dict(resource or {}),
    }


def fingerprint_scope(route: Any, scope: Scope, resource: dict[str, str] | None = None) -> str:
    return digest_value(scope_facts(route, scope, resource))


@dataclass(frozen=True)
class RouteBinding:
    binding_id: str
    route_kind: str
    route_name: str | None
    route_pattern: str | None
    handler_id: str
    generation: int
    resource: dict[str, str]
    scope_digest: str
    route_ref: str
    replaced_by: str | None = None


class RouteBindingRegistry:
    def __init__(self, generation: int = 1) -> None:
        self.generation = generation
        self._route_bindings: dict[int, str] = {}
        self._bindings: dict[str, RouteBinding] = {}

    def bind(
        self,
        route: Any,
        *,
        handler_id: str | None = None,
        resource: dict[str, str] | None = None,
        scope: Scope | None = None,
        route_ref: str | None = None,
    ) -> RouteBinding:
        resource_value = dict(resource or {})
        binding_id = f"rb_{secrets.token_hex(12)}"
        handler_value = handler_id or f"app_{secrets.token_hex(12)}"
        facts_scope = scope if scope is not None else {"type": "http", "path": "/", "root_path": "", "headers": []}
        scope_digest = fingerprint_scope(route, facts_scope, resource_value)
        route_name = getattr(route, "name", None)
        pattern = getattr(route, "path_format", None) or getattr(route, "host_format", None)
        if route_ref is None:
            route_ref = f"{type(route).__name__}:{route_name or pattern or binding_id}"
        binding = RouteBinding(
            binding_id=binding_id,
            route_kind=type(route).__name__,
            route_name=route_name,
            route_pattern=pattern,
            handler_id=handler_value,
            generation=self.generation,
            resource=resource_value,
            scope_digest=scope_digest,
            route_ref=route_ref,
        )
        self._route_bindings[id(route)] = binding_id
        self._bindings[binding_id] = binding
        return binding

    def get_for_route(self, route: Any) -> RouteBinding | None:
        if route is None:
            return None
        binding_id = self._route_bindings.get(id(route))
        return self._bindings.get(binding_id) if binding_id is not None else None

    def get(self, binding_id: str) -> RouteBinding | None:
        return self._bindings.get(binding_id)

    def replace(
        self,
        old_route: Any,
        new_route: Any,
        *,
        handler_id: str | None = None,
        resource: dict[str, str] | None = None,
        scope: Scope | None = None,
        route_ref: str | None = None,
    ) -> RouteBinding:
        old_binding = self.get_for_route(old_route)
        new_binding = self.bind(
            new_route,
            handler_id=handler_id,
            resource=resource,
            scope=scope,
            route_ref=route_ref,
        )
        if old_binding is not None:
            replaced = replace(old_binding, replaced_by=new_binding.binding_id)
            self._bindings[old_binding.binding_id] = replaced
        return new_binding

    def all(self) -> list[RouteBinding]:
        return list(self._bindings.values())


@dataclass(frozen=True)
class PendingReviewItem:
    review_id: str
    ticket_id: str
    reason: str
    claimed_binding_id: str | None
    current_binding_id: str | None
    resource: dict[str, str] = field(default_factory=dict)
    created_at: float = field(default_factory=time.time)
    status: str = "open"
    resolution: str | None = None
    reviewer: str | None = None


class PendingReviewLedger:
    def __init__(self) -> None:
        self._items: list[PendingReviewItem] = []

    def record(
        self,
        *,
        ticket_id: str,
        reason: str,
        claimed_binding_id: str | None,
        current_binding_id: str | None,
        resource: dict[str, str] | None = None,
    ) -> PendingReviewItem:
        for item in self._items:
            if item.ticket_id == ticket_id and item.status == "open":
                return item
        item = PendingReviewItem(
            review_id=f"rv_{secrets.token_hex(10)}",
            ticket_id=ticket_id or "unknown",
            reason=reason,
            claimed_binding_id=claimed_binding_id,
            current_binding_id=current_binding_id,
            resource=dict(resource or {}),
        )
        self._items.append(item)
        return item

    def items(self) -> list[PendingReviewItem]:
        return list(self._items)

    def open_items(self) -> list[PendingReviewItem]:
        return [item for item in self._items if item.status == "open"]

    def resolve(self, review_id: str, decision: str, reviewer: str) -> PendingReviewItem | None:
        for index, item in enumerate(self._items):
            if item.review_id == review_id:
                resolved = replace(item, status="resolved", resolution=decision, reviewer=reviewer)
                self._items[index] = resolved
                return resolved
        return None


class TicketAuthority:
    def __init__(
        self,
        secret: str | bytes,
        *,
        issuer: str = "starlette-route-review",
        ttl_seconds: int = 900,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.secret = secret.encode("utf-8") if isinstance(secret, str) else secret
        self.issuer = issuer
        self.ttl_seconds = ttl_seconds
        self.clock = clock

    def issue(
        self,
        binding: RouteBinding,
        *,
        officer: str,
        actions: Collection[str] | None = None,
        ttl_seconds: int | None = None,
        now: float | None = None,
        ticket_id: str | None = None,
    ) -> str:
        issued_at = int(self.clock() if now is None else now)
        lifetime = self.ttl_seconds if ttl_seconds is None else ttl_seconds
        claims = {
            "v": 1,
            "tid": ticket_id or f"ticket_{secrets.token_hex(16)}",
            "iss": self.issuer,
            "officer": officer,
            "iat": issued_at,
            "exp": issued_at + lifetime,
            "actions": sorted(actions or ["room:read", "room:websocket"]),
            "resource": dict(binding.resource),
            "binding": {
                "id": binding.binding_id,
                "kind": binding.route_kind,
                "name": binding.route_name,
                "pattern": binding.route_pattern,
                "handler_id": binding.handler_id,
                "generation": binding.generation,
                "scope_digest": binding.scope_digest,
                "resource": dict(binding.resource),
            },
            "nonce": secrets.token_hex(8),
        }
        payload = _b64encode(canonical_json(claims))
        signing_input = f"{TOKEN_PREFIX}.{payload}".encode("ascii")
        signature = hmac.new(self.secret, signing_input, hashlib.sha256).digest()
        return f"{TOKEN_PREFIX}.{payload}.{_b64encode(signature)}"

    def decode(self, token: str, *, now: float | None = None, verify_expiration: bool = True) -> dict[str, Any]:
        parts = token.split(".")
        if len(parts) != 3 or parts[0] != TOKEN_PREFIX or not parts[1] or not parts[2]:
            raise TicketError("review ticket has an invalid format")
        version, payload_text, signature_text = parts
        try:
            payload_bytes = _b64decode(payload_text)
            provided_signature = _b64decode(signature_text)
        except ValueError as exc:
            raise TicketError("review ticket encoding is invalid") from exc
        expected_signature = hmac.new(
            self.secret,
            f"{version}.{payload_text}".encode("ascii"),
            hashlib.sha256,
        ).digest()
        if not hmac.compare_digest(expected_signature, provided_signature):
            raise TicketSignatureError("review ticket signature does not match the route authority")
        try:
            claims = json.loads(payload_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise TicketError("review ticket claims are not valid JSON") from exc
        if not isinstance(claims, dict) or claims.get("v") != 1:
            raise TicketError("review ticket claims version is unsupported")
        if verify_expiration:
            current = int(self.clock() if now is None else now)
            expiration = claims.get("exp")
            if not isinstance(expiration, int) or current >= expiration:
                raise TicketExpiredError("review ticket has expired")
        return claims


@dataclass(frozen=True)
class ReviewDecision:
    status: ReviewStatus
    ok: bool
    reason: str
    ticket_id: str | None = None
    review_id: str | None = None
    claims: dict[str, Any] | None = None
    details: dict[str, Any] = field(default_factory=dict)


def extract_review_ticket(scope: Scope) -> str | None:
    headers = Headers(scope=scope)
    authorization = headers.get("authorization")
    if authorization:
        scheme, separator, value = authorization.partition(" ")
        if separator and scheme.lower() == "route-review" and value.strip():
            return value.strip()
    ticket_header = headers.get("x-review-ticket")
    if ticket_header:
        return ticket_header.strip()
    query_params = QueryParams(scope.get("query_string", b""))
    ticket = query_params.get("review_ticket") or query_params.get("ticket")
    return ticket.strip() if ticket else None


def _claim_binding(claims: dict[str, Any]) -> dict[str, Any]:
    binding = claims.get("binding")
    return binding if isinstance(binding, dict) else {}


def _resource_matches(claim_resource: dict[str, Any], binding: RouteBinding, scope: Scope) -> bool:
    if claim_resource != binding.resource:
        for key, value in claim_resource.items():
            if binding.resource.get(key) != value:
                return False
    path_params = scope.get("path_params", {})
    if isinstance(path_params, dict):
        for key, value in claim_resource.items():
            if key in path_params and str(path_params[key]) != str(value):
                return False
    return True


def evaluate_review_ticket(
    token: str,
    *,
    authority: TicketAuthority,
    registry: RouteBindingRegistry,
    scope: Scope,
    ledger: PendingReviewLedger | None = None,
    required_action: str = "room:read",
) -> ReviewDecision:
    try:
        claims = authority.decode(token)
    except TicketError as exc:
        return ReviewDecision(status=exc.status, ok=False, reason=str(exc))

    ticket_id = str(claims.get("tid") or "")
    claim_binding = _claim_binding(claims)
    claimed_binding_id = claim_binding.get("id")
    claimed_handler_id = claim_binding.get("handler_id")
    actions = claims.get("actions")
    if required_action and (not isinstance(actions, list) or required_action not in actions):
        return ReviewDecision(
            status=ReviewStatus.ACTION_FORBIDDEN,
            ok=False,
            reason=f"ticket does not grant {required_action}",
            ticket_id=ticket_id,
            claims=claims,
        )

    current_route = scope.get("route")
    current_binding = registry.get_for_route(current_route)
    if current_binding is None:
        item = None
        if ledger is not None:
            item = ledger.record(
                ticket_id=ticket_id,
                reason="current route is not registered with the review authority",
                claimed_binding_id=str(claimed_binding_id) if claimed_binding_id else None,
                current_binding_id=None,
                resource=_string_resource(claim_binding.get("resource")),
            )
        return ReviewDecision(
            status=ReviewStatus.PENDING_REVIEW,
            ok=False,
            reason="the selected route has no current review binding",
            ticket_id=ticket_id,
            review_id=item.review_id if item else None,
            claims=claims,
        )

    if claimed_binding_id != current_binding.binding_id or claimed_handler_id != current_binding.handler_id:
        old_binding = registry.get(str(claimed_binding_id)) if claimed_binding_id else None
        if old_binding is not None and old_binding.replaced_by is None:
            return ReviewDecision(
                status=ReviewStatus.ROUTE_MISMATCH,
                ok=False,
                reason="ticket is bound to a different active route selection",
                ticket_id=ticket_id,
                claims=claims,
                details={
                    "claimed_binding_id": claimed_binding_id,
                    "current_binding_id": current_binding.binding_id,
                    "claimed_route_ref": old_binding.route_ref,
                    "current_route_ref": current_binding.route_ref,
                },
            )

        reason = (
            "bound handler was replaced"
            if old_binding is not None and old_binding.replaced_by
            else "bound route binding is no longer current"
        )
        item = None
        if ledger is not None:
            item = ledger.record(
                ticket_id=ticket_id,
                reason=reason,
                claimed_binding_id=str(claimed_binding_id) if claimed_binding_id else None,
                current_binding_id=current_binding.binding_id,
                resource=current_binding.resource,
            )
        return ReviewDecision(
            status=ReviewStatus.PENDING_REVIEW,
            ok=False,
            reason=reason,
            ticket_id=ticket_id,
            review_id=item.review_id if item else None,
            claims=claims,
            details={
                "claimed_binding_id": claimed_binding_id,
                "current_binding_id": current_binding.binding_id,
                "replaced_by": old_binding.replaced_by if old_binding else None,
            },
        )

    current_digest = fingerprint_scope(current_route, scope, current_binding.resource)
    claimed_digest = claim_binding.get("scope_digest")
    if not isinstance(claimed_digest, str) or not hmac.compare_digest(current_digest, claimed_digest):
        return ReviewDecision(
            status=ReviewStatus.SCOPE_MISMATCH,
            ok=False,
            reason="routing scope no longer matches the scope attested by the ticket",
            ticket_id=ticket_id,
            claims=claims,
            details={"current_scope_digest": current_digest},
        )

    claim_resource = _string_resource(claim_binding.get("resource") or claims.get("resource"))
    if not _resource_matches(claim_resource, current_binding, scope):
        return ReviewDecision(
            status=ReviewStatus.RESOURCE_FORBIDDEN,
            ok=False,
            reason="ticket resource scope does not match the selected room",
            ticket_id=ticket_id,
            claims=claims,
        )

    return ReviewDecision(
        status=ReviewStatus.VALID,
        ok=True,
        reason="route-bound review ticket is valid",
        ticket_id=ticket_id,
        claims=claims,
        details={"binding_id": current_binding.binding_id, "route_ref": current_binding.route_ref},
    )


def _string_resource(value: Any) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {str(key): str(item) for key, item in value.items()}


class RouteReviewGate:
    def __init__(
        self,
        app: ASGIApp,
        *,
        authority: TicketAuthority,
        registry: RouteBindingRegistry,
        ledger: PendingReviewLedger | None = None,
        required_actions: dict[str, str] | None = None,
    ) -> None:
        self.app = app
        self.authority = authority
        self.registry = registry
        self.ledger = ledger
        self.required_actions = required_actions or {
            "http": "room:read",
            "websocket": "room:websocket",
        }

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self.app(scope, receive, send)
            return

        token = extract_review_ticket(scope)
        if token is None:
            decision = ReviewDecision(
                status=ReviewStatus.MISSING,
                ok=False,
                reason="missing route review ticket",
            )
        else:
            required_action = self.required_actions.get(str(scope["type"]), "room:read")
            decision = evaluate_review_ticket(
                token,
                authority=self.authority,
                registry=self.registry,
                scope=scope,
                ledger=self.ledger,
                required_action=required_action,
            )

        if decision.ok:
            scope["route_review"] = decision
            scope["route_review_ticket"] = token
            await self.app(scope, receive, send)
            return

        await self._deny(scope, receive, send, decision)

    async def _deny(self, scope: Scope, receive: Receive, send: Send, decision: ReviewDecision) -> None:
        payload = {
            "error": "route_review_denied",
            "review_status": decision.status.value,
            "reason": decision.reason,
            "ticket_id": decision.ticket_id,
        }
        if decision.review_id is not None:
            payload["review_id"] = decision.review_id
        if decision.details:
            payload["details"] = decision.details

        if scope["type"] == "websocket":
            code = WEBSOCKET_CLOSE_BY_STATUS[decision.status]
            await send({"type": "websocket.close", "code": code, "reason": decision.status.value})
            return

        response = JSONResponse(status_code=HTTP_STATUS_BY_STATUS[decision.status], content=payload)
        await response(scope, receive, send)
