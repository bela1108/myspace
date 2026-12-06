"""
Optional capability receipts and receipt-aware dispatch for ``wsproto``.

This application integration layer sits above :class:`wsproto.WSConnection`.
It does not replace the WebSocket protocol implementation.  A capability
receipt is an optional application object created from the actual
``AcceptConnection`` event, so its accepted subprotocol is always the one
negotiated by ``wsproto`` rather than the list that was requested.

The dispatch table records one decision per pipeline layer.  This makes it
possible to distinguish a missing subscription from a missing receipt,
insufficient capability, absent route, or failed handler.
"""

from __future__ import annotations

import base64
import json
import time
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any

from .connection import ConnectionType

from . import WSConnection
from .events import (
    AcceptConnection,
    BytesMessage,
    Event,
    RejectConnection,
    Request,
    TextMessage,
)

if TYPE_CHECKING:
    from .typing import Headers

__all__ = [
    "APP_MESSAGE_KIND_IMAGE",
    "APP_MESSAGE_KIND_SUMMARY",
    "CAPABILITY_FAST_IMAGE",
    "CAPABILITY_SUMMARY_TABLE",
    "CAPABILITY_TOKENS",
    "LAYER_BATCH_OWNERSHIP",
    "LAYER_CAPABILITY_GRANT",
    "LAYER_DELIVERY",
    "LAYER_RECEIPT",
    "LAYER_ROUTE",
    "LAYER_SUBPROTOCOL",
    "LAYER_SUBSCRIPTION",
    "PROTOCOL_PROFILE_SUBPROTOCOL",
    "AppMessage",
    "BatchBacklog",
    "CapabilityBindingError",
    "CapabilityDispatchDenied",
    "CapabilityReceipt",
    "CapabilitySession",
    "DispatchDecision",
    "DispatchOutcome",
    "DispatchTable",
    "LocalCapabilityPair",
    "MessageDispatcher",
    "PendingBatch",
    "accept_capability_handshake",
]

#: Business capability for low-latency image frames.
CAPABILITY_FAST_IMAGE = "fast-image"

#: Business capability for the summary table channel.
CAPABILITY_SUMMARY_TABLE = "summary-table"

CAPABILITY_TOKENS: tuple[str, ...] = (
    CAPABILITY_FAST_IMAGE,
    CAPABILITY_SUMMARY_TABLE,
)

#: The single WebSocket subprotocol used by the duty-console application.
#: Business capabilities are carried by the optional receipt, while this
#: profile is the value actually accepted by the WebSocket handshake.
PROTOCOL_PROFILE_SUBPROTOCOL = "myspace-duty-console.v1"

RECEIPT_HEADER_NAME = b"x-capability-receipt"

APP_MESSAGE_KIND_IMAGE = "image"
APP_MESSAGE_KIND_SUMMARY = "summary"

MESSAGE_CAPABILITIES: dict[str, str] = {
    APP_MESSAGE_KIND_IMAGE: CAPABILITY_FAST_IMAGE,
    APP_MESSAGE_KIND_SUMMARY: CAPABILITY_SUMMARY_TABLE,
}

DEFAULT_CHANNELS: dict[str, str] = {
    APP_MESSAGE_KIND_IMAGE: APP_MESSAGE_KIND_IMAGE,
    APP_MESSAGE_KIND_SUMMARY: APP_MESSAGE_KIND_SUMMARY,
}

LAYER_BATCH_OWNERSHIP = "batch_ownership"
LAYER_SUBSCRIPTION = "subscription"
LAYER_RECEIPT = "capability_receipt"
LAYER_SUBPROTOCOL = "accepted_subprotocol"
LAYER_CAPABILITY_GRANT = "capability_grant"
LAYER_ROUTE = "route"
LAYER_DELIVERY = "delivery"


class CapabilityReceiptError(Exception):
    """Base class for capability receipt and dispatch errors."""


class CapabilityBindingError(CapabilityReceiptError):
    """A receipt does not match the accepted WebSocket subprotocol."""


class ReceiptDecodeError(CapabilityReceiptError):
    """A receipt header or serialized receipt cannot be decoded."""


class AppMessageDecodeError(CapabilityReceiptError):
    """A JSON application message cannot be decoded."""


class BatchOwnershipError(CapabilityReceiptError):
    """A batch or message is attributed to the wrong original connection."""


@dataclass(frozen=True, slots=True)
class CapabilityReceipt:
    """Optional authorization evidence for one WebSocket connection.

    The receipt records both the capabilities requested during the handshake
    and the single subprotocol actually accepted by ``wsproto``.  Dispatch
    checks use ``granted_capabilities``; they never infer a grant from the
    requested list.
    """

    connection_id: str
    accepted_subprotocol: str | None
    requested_capabilities: tuple[str, ...] = ()
    granted_capabilities: frozenset[str] = frozenset()
    receipt_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    issuer: str = "duty-capability-authority"
    issued_at: float = field(default_factory=time.time)

    def allows(self, capability: str) -> bool:
        """Return whether this receipt grants one business capability."""
        return capability in self.granted_capabilities

    def permits_kind(self, message_kind: str) -> bool:
        """Return whether this receipt permits an application message kind."""
        required = MESSAGE_CAPABILITIES.get(message_kind)
        return required is None or self.allows(required)

    def bind_to_acceptance(self, acceptance: AcceptConnection) -> None:
        """Bind the receipt to the subprotocol in an actual acceptance event."""
        if self.accepted_subprotocol != acceptance.subprotocol:
            raise CapabilityBindingError(
                "Receipt subprotocol "
                f"{self.accepted_subprotocol!r} does not match accepted "
                f"subprotocol {acceptance.subprotocol!r}",
            )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe representation of the receipt."""
        return {
            "version": 1,
            "receipt_id": self.receipt_id,
            "connection_id": self.connection_id,
            "accepted_subprotocol": self.accepted_subprotocol,
            "requested_capabilities": list(self.requested_capabilities),
            "granted_capabilities": sorted(self.granted_capabilities),
            "issuer": self.issuer,
            "issued_at": self.issued_at,
        }

    def to_wire_value(self) -> str:
        """Serialize the receipt as a URL-safe base64 JSON header value."""
        payload = json.dumps(
            self.to_dict(),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        encoded = base64.urlsafe_b64encode(payload).decode("ascii")
        return encoded.rstrip("=")

    @classmethod
    def from_wire_value(cls, value: str | bytes) -> CapabilityReceipt:
        """Decode a receipt produced by :meth:`to_wire_value`."""
        if isinstance(value, bytes):
            text = value.decode("ascii")
        else:
            text = value
        try:
            padded = text + "=" * (-len(text) % 4)
            payload = base64.urlsafe_b64decode(padded.encode("ascii"))
            data = json.loads(payload.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ReceiptDecodeError("Invalid capability receipt encoding") from exc

        if not isinstance(data, dict):
            raise ReceiptDecodeError("Capability receipt payload must be an object")

        try:
            requested = data.get("requested_capabilities", ())
            granted = data.get("granted_capabilities", ())
            if not isinstance(requested, list) or not isinstance(granted, list):
                raise TypeError("Capability lists must be JSON arrays")
            accepted = data.get("accepted_subprotocol")
            if accepted is not None and not isinstance(accepted, str):
                raise TypeError("accepted_subprotocol must be a string or null")
            return cls(
                connection_id=str(data["connection_id"]),
                accepted_subprotocol=accepted,
                requested_capabilities=tuple(str(item) for item in requested),
                granted_capabilities=frozenset(str(item) for item in granted),
                receipt_id=str(data.get("receipt_id", uuid.uuid4().hex)),
                issuer=str(data.get("issuer", "duty-capability-authority")),
                issued_at=float(data.get("issued_at", time.time())),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ReceiptDecodeError("Invalid capability receipt fields") from exc

    def as_header(self) -> Headers:
        """Return the HTTP header tuple used to carry the receipt."""
        return [(RECEIPT_HEADER_NAME, self.to_wire_value().encode("ascii"))]

    @classmethod
    def from_headers(cls, headers: Headers) -> CapabilityReceipt | None:
        """Extract an optional receipt from handshake response headers."""
        for name, value in headers:
            if name.lower() == RECEIPT_HEADER_NAME:
                return cls.from_wire_value(value)
        return None


@dataclass(frozen=True, slots=True)
class AppMessage:
    """JSON application envelope carried inside a WebSocket text message."""

    message_id: str
    kind: str
    payload: dict[str, Any] = field(default_factory=dict)
    channel: str | None = None
    batch_id: str | None = None
    origin_connection_id: str | None = None

    @property
    def channel_name(self) -> str:
        """Return the subscription channel for this message."""
        return self.channel or DEFAULT_CHANNELS.get(self.kind, self.kind)

    @property
    def required_capability(self) -> str | None:
        """Return the capability required by this message kind, if any."""
        return MESSAGE_CAPABILITIES.get(self.kind)

    def to_json(self) -> str:
        """Serialize the envelope as compact UTF-8 JSON."""
        return json.dumps(
            {
                "message_id": self.message_id,
                "kind": self.kind,
                "payload": self.payload,
                "channel": self.channel,
                "batch_id": self.batch_id,
                "origin_connection_id": self.origin_connection_id,
            },
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )

    @classmethod
    def from_json(cls, raw: str | bytes | bytearray) -> AppMessage:
        """Parse an envelope produced by :meth:`to_json`."""
        if isinstance(raw, (bytes, bytearray)):
            text = bytes(raw).decode("utf-8")
        else:
            text = raw
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise AppMessageDecodeError("Invalid application JSON message") from exc

        if not isinstance(data, dict):
            raise AppMessageDecodeError("Application message must be a JSON object")

        payload = data.get("payload", {})
        if payload is None:
            payload = {}
        if not isinstance(payload, dict):
            raise AppMessageDecodeError("Application message payload must be an object")

        try:
            return cls(
                message_id=str(data["message_id"]),
                kind=str(data["kind"]),
                payload=payload,
                channel=data.get("channel"),
                batch_id=data.get("batch_id"),
                origin_connection_id=data.get("origin_connection_id"),
            )
        except KeyError as exc:
            raise AppMessageDecodeError(f"Missing application message field {exc}") from exc


@dataclass(frozen=True, slots=True)
class DispatchDecision:
    """One gate evaluation in a dispatch pipeline."""

    attempt_id: str
    message_id: str
    connection_id: str | None
    layer: str
    allowed: bool
    reason: str
    capability: str | None = None
    channel: str | None = None
    handler: str | None = None
    created_at: float = field(default_factory=time.time)


@dataclass(frozen=True, slots=True)
class DispatchOutcome:
    """Result of one message dispatch attempt."""

    attempt_id: str
    message: AppMessage
    connection_id: str
    decisions: tuple[DispatchDecision, ...]
    delivered: bool = False

    @property
    def accepted(self) -> bool:
        """Whether the message reached a registered handler."""
        return self.delivered

    @property
    def blocking_layers(self) -> tuple[str, ...]:
        """Return all layers that rejected the attempt, in pipeline order."""
        return tuple(decision.layer for decision in self.decisions if not decision.allowed)

    @property
    def first_blocking_layer(self) -> str | None:
        """Return the first rejecting layer, or ``None`` when delivered."""
        for decision in self.decisions:
            if not decision.allowed:
                return decision.layer
        return None


@dataclass(frozen=True, slots=True)
class Delivery:
    """A successful handler delivery record."""

    attempt_id: str
    connection_id: str
    message: AppMessage
    delivered_at: float = field(default_factory=time.time)


class DispatchTable:
    """Append-only table of dispatch attempts and per-layer decisions."""

    def __init__(self) -> None:
        self.decisions: list[DispatchDecision] = []
        self.outcomes: list[DispatchOutcome] = []

    def record_outcome(self, outcome: DispatchOutcome) -> None:
        """Store an outcome and all of its layer decisions."""
        self.outcomes.append(outcome)
        self.decisions.extend(outcome.decisions)

    def trace(self, attempt_id: str) -> list[DispatchDecision]:
        """Return the ordered decisions for one dispatch attempt."""
        return [decision for decision in self.decisions if decision.attempt_id == attempt_id]

    def outcome_for(self, attempt_id: str) -> DispatchOutcome | None:
        """Return a stored outcome by attempt ID."""
        for outcome in self.outcomes:
            if outcome.attempt_id == attempt_id:
                return outcome
        return None

    def first_failed_layer(self, attempt_id: str) -> str | None:
        """Return the first failed layer for one attempt."""
        for decision in self.trace(attempt_id):
            if not decision.allowed:
                return decision.layer
        return None

    def failed_layers(self, attempt_id: str) -> list[str]:
        """Return all failed layers for one attempt."""
        return [decision.layer for decision in self.trace(attempt_id) if not decision.allowed]

    def render_attempt(self, outcome: DispatchOutcome) -> str:
        """Render one attempt as a compact, inspectable layer trace."""
        status = "DELIVERED" if outcome.delivered else "BLOCKED"
        lines = [
            f"dispatch={outcome.attempt_id} message={outcome.message.message_id} "
            f"connection={outcome.connection_id} result={status}",
        ]
        for decision in outcome.decisions:
            marker = "PASS" if decision.allowed else "MISS"
            lines.append(f"  [{marker:4}] {decision.layer:22} {decision.reason}")
        return "\n".join(lines)

    def render(self) -> str:
        """Render every stored dispatch attempt."""
        return "\n\n".join(self.render_attempt(outcome) for outcome in self.outcomes)


class CapabilityDispatchDenied(CapabilityReceiptError):
    """Raised when a dispatcher is configured to raise on denial."""

    def __init__(self, outcome: DispatchOutcome) -> None:
        self.outcome = outcome
        super().__init__(
            f"Dispatch {outcome.attempt_id} blocked at {outcome.first_blocking_layer}",
        )


MessageHandler = Callable[[AppMessage], None]


class MessageDispatcher:
    """Bind receipts, subscriptions, routes, and handler delivery."""

    def __init__(
        self,
        table: DispatchTable | None = None,
        *,
        require_receipt: bool = True,
        raise_on_deny: bool = False,
    ) -> None:
        self.table = table if table is not None else DispatchTable()
        self.require_receipt = require_receipt
        self.raise_on_deny = raise_on_deny
        self.receipts: dict[str, CapabilityReceipt] = {}
        self.accepted_subprotocols: dict[str, str | None] = {}
        self.subscriptions: dict[str, set[str]] = {}
        self.handlers: dict[str, MessageHandler] = {}
        self.deliveries: list[Delivery] = []

    def bind_receipt(
        self,
        receipt: CapabilityReceipt,
        *,
        accepted_subprotocol: str | None = None,
    ) -> None:
        """Register a receipt and the accepted subprotocol from its handshake."""
        self.receipts[receipt.connection_id] = receipt
        self.accepted_subprotocols[receipt.connection_id] = (
            receipt.accepted_subprotocol
            if accepted_subprotocol is None
            else accepted_subprotocol
        )

    def subscribe(self, connection_id: str, channels: Sequence[str]) -> frozenset[str]:
        """Add channels to a connection's subscription set."""
        current = self.subscriptions.setdefault(connection_id, set())
        current.update(channels)
        return frozenset(current)

    def unsubscribe(self, connection_id: str, channels: Sequence[str]) -> frozenset[str]:
        """Remove channels from a connection's subscription set."""
        current = self.subscriptions.setdefault(connection_id, set())
        current.difference_update(channels)
        return frozenset(current)

    def subscribed_channels(self, connection_id: str) -> frozenset[str]:
        """Return the channels currently subscribed by a connection."""
        return frozenset(self.subscriptions.get(connection_id, set()))

    def register_handler(self, message_kind: str, handler: MessageHandler) -> None:
        """Register the receiver handler for one application message kind."""
        self.handlers[message_kind] = handler

    def dispatch(
        self,
        message: AppMessage,
        *,
        connection_id: str,
        receipt: CapabilityReceipt | None = None,
        ownership_receipt: CapabilityReceipt | None = None,
        attempt_id: str | None = None,
    ) -> DispatchOutcome:
        """Evaluate all dispatch layers and deliver only when every gate passes."""
        attempt_id = attempt_id or f"dispatch-{uuid.uuid4().hex[:12]}"
        decisions: list[DispatchDecision] = []

        def add_decision(
            layer: str,
            allowed: bool,
            reason: str,
            *,
            capability: str | None = None,
            channel: str | None = None,
            handler: str | None = None,
        ) -> None:
            decisions.append(
                DispatchDecision(
                    attempt_id=attempt_id,
                    message_id=message.message_id,
                    connection_id=connection_id,
                    layer=layer,
                    allowed=allowed,
                    reason=reason,
                    capability=capability,
                    channel=channel,
                    handler=handler,
                ),
            )

        if ownership_receipt is None:
            add_decision(
                LAYER_BATCH_OWNERSHIP,
                True,
                "No original batch receipt context; transport attribution applies",
            )
        else:
            ownership_matches = (
                ownership_receipt.connection_id == message.origin_connection_id
            )
            add_decision(
                LAYER_BATCH_OWNERSHIP,
                ownership_matches,
                "Original batch receipt "
                f"{ownership_receipt.connection_id} -> message origin "
                f"{message.origin_connection_id}",
            )

        channel = message.channel_name
        subscribed_channels = self.subscriptions.get(connection_id, set())
        subscription_ok = channel in subscribed_channels
        add_decision(
            LAYER_SUBSCRIPTION,
            subscription_ok,
            f"Channel {channel!r} subscriptions for {connection_id}: "
            f"{sorted(subscribed_channels)}",
            channel=channel,
        )

        effective_receipt = receipt if receipt is not None else self.receipts.get(connection_id)
        required_capability = message.required_capability

        if effective_receipt is None:
            if self.require_receipt:
                add_decision(
                    LAYER_RECEIPT,
                    False,
                    f"Connection {connection_id} has no bound capability receipt",
                )
                add_decision(
                    LAYER_SUBPROTOCOL,
                    False,
                    "No receipt is available to bind to an accepted subprotocol",
                )
                if required_capability is not None:
                    add_decision(
                        LAYER_CAPABILITY_GRANT,
                        False,
                        f"Capability {required_capability!r} cannot be checked without a receipt",
                        capability=required_capability,
                    )
            else:
                add_decision(
                    LAYER_RECEIPT,
                    True,
                    "Capability receipt is optional and no receipt was supplied",
                )
                add_decision(
                    LAYER_SUBPROTOCOL,
                    True,
                    "Receipt/subprotocol binding is not required in optional mode",
                )
                add_decision(
                    LAYER_CAPABILITY_GRANT,
                    True,
                    "Optional receipt mode does not enforce business capabilities",
                    capability=required_capability,
                )
        else:
            add_decision(
                LAYER_RECEIPT,
                True,
                f"Bound receipt {effective_receipt.receipt_id} for {connection_id}",
            )
            actual_subprotocol = self.accepted_subprotocols.get(
                connection_id,
                effective_receipt.accepted_subprotocol,
            )
            subprotocol_ok = (
                effective_receipt.accepted_subprotocol is not None
                and effective_receipt.accepted_subprotocol == actual_subprotocol
            )
            add_decision(
                LAYER_SUBPROTOCOL,
                subprotocol_ok,
                "Receipt subprotocol "
                f"{effective_receipt.accepted_subprotocol!r} matches accepted "
                f"subprotocol {actual_subprotocol!r}",
            )

            if required_capability is None:
                add_decision(
                    LAYER_CAPABILITY_GRANT,
                    True,
                    f"Message kind {message.kind!r} has no capability requirement",
                )
            elif effective_receipt.allows(required_capability):
                add_decision(
                    LAYER_CAPABILITY_GRANT,
                    True,
                    f"Receipt grants {required_capability!r}; granted="
                    f"{sorted(effective_receipt.granted_capabilities)}",
                    capability=required_capability,
                )
            else:
                add_decision(
                    LAYER_CAPABILITY_GRANT,
                    False,
                    f"Receipt lacks {required_capability!r}; granted="
                    f"{sorted(effective_receipt.granted_capabilities)}",
                    capability=required_capability,
                )

        handler = self.handlers.get(message.kind)
        add_decision(
            LAYER_ROUTE,
            handler is not None,
            f"Handler for message kind {message.kind!r}: "
            f"{handler.__name__ if handler is not None else 'not registered'}",
            handler=handler.__name__ if handler is not None else None,
        )

        gates_allowed = all(decision.allowed for decision in decisions)
        delivered = False
        if gates_allowed and handler is not None:
            try:
                handler(message)
            except Exception as exc:  # noqa: BLE001 - record and preserve failure
                add_decision(
                    LAYER_DELIVERY,
                    False,
                    f"Handler {handler.__name__} failed: {type(exc).__name__}: {exc}",
                    handler=handler.__name__,
                )
                outcome = DispatchOutcome(
                    attempt_id=attempt_id,
                    message=message,
                    connection_id=connection_id,
                    decisions=tuple(decisions),
                    delivered=False,
                )
                self.table.record_outcome(outcome)
                raise
            add_decision(
                LAYER_DELIVERY,
                True,
                f"Handler {handler.__name__} delivered message {message.message_id}",
                handler=handler.__name__,
            )
            delivered = True
            self.deliveries.append(
                Delivery(
                    attempt_id=attempt_id,
                    connection_id=connection_id,
                    message=message,
                ),
            )

        outcome = DispatchOutcome(
            attempt_id=attempt_id,
            message=message,
            connection_id=connection_id,
            decisions=tuple(decisions),
            delivered=delivered,
        )
        self.table.record_outcome(outcome)
        if not delivered and self.raise_on_deny:
            raise CapabilityDispatchDenied(outcome)
        return outcome


@dataclass
class PendingBatch:
    """A backend batch that has not yet been allocated to a live consumer."""

    batch_id: str
    owner_connection_id: str
    receipt: CapabilityReceipt
    messages: list[AppMessage]
    state: str = "pending_allocation"
    allocated_connection_id: str | None = None
    replays: list[DispatchOutcome] = field(default_factory=list)


class BatchBacklog:
    """Attribute pending backend work to the receipt of its original connection."""

    def __init__(self) -> None:
        self.batches: dict[str, PendingBatch] = {}

    def add(self, batch: PendingBatch) -> PendingBatch:
        """Add a pending batch."""
        self.batches[batch.batch_id] = batch
        return batch

    def get(self, batch_id: str) -> PendingBatch:
        """Return a batch or raise ``BatchOwnershipError``."""
        try:
            return self.batches[batch_id]
        except KeyError as exc:
            raise BatchOwnershipError(f"Unknown batch {batch_id!r}") from exc

    def owner_receipt(self, batch_id: str) -> CapabilityReceipt:
        """Return the immutable receipt that owns a batch."""
        return self.get(batch_id).receipt

    def assert_owned_by(self, batch_id: str, connection_id: str) -> CapabilityReceipt:
        """Ensure a reconnect connection is not treated as the original owner."""
        batch = self.get(batch_id)
        if batch.owner_connection_id != connection_id:
            raise BatchOwnershipError(
                f"Batch {batch_id} belongs to {batch.owner_connection_id!r}, "
                f"not {connection_id!r}",
            )
        return batch.receipt

    def replay_frame(
        self,
        batch_id: str,
        session: CapabilitySession,
        frame: bytes,
        *,
        attempt_id: str | None = None,
    ) -> DispatchOutcome:
        """Replay one original batch frame through a receiver session.

        The batch's original receipt is supplied as ownership context only.
        The destination session's own receipt and subscriptions remain the
        authority for delivery on that transport.
        """
        batch = self.get(batch_id)
        outcomes = session.receive(
            frame,
            ownership_receipt=batch.receipt,
            attempt_id=attempt_id,
        )
        if len(outcomes) != 1:
            raise BatchOwnershipError(
                f"Expected one dispatch outcome for batch {batch_id}, got {len(outcomes)}",
            )
        batch.replays.append(outcomes[0])
        return outcomes[0]

    def mark_allocated(self, batch_id: str, connection_id: str) -> PendingBatch:
        """Mark a batch allocated after successful original-owner delivery."""
        batch = self.get(batch_id)
        batch.state = "allocated"
        batch.allocated_connection_id = connection_id
        return batch


class CapabilitySession:
    """A ``WSConnection`` plus optional receipt handshake and message pump."""

    def __init__(
        self,
        connection_type: ConnectionType = ConnectionType.CLIENT,
        *,
        dispatcher: MessageDispatcher | None = None,
        require_receipt: bool = True,
    ) -> None:
        self.ws = WSConnection(connection_type)
        self.dispatcher = dispatcher if dispatcher is not None else MessageDispatcher(
            require_receipt=require_receipt,
        )
        self.receipt: CapabilityReceipt | None = None
        self.acceptance: AcceptConnection | None = None
        self.rejection: RejectConnection | None = None
        self.request: Request | None = None
        self.connection_id: str | None = None
        self.requested_capabilities: tuple[str, ...] = ()
        self._fragment = bytearray()

    def create_client_request(
        self,
        *,
        connection_id: str,
        capabilities: Sequence[str] = CAPABILITY_TOKENS,
        host: str = "duty-console.example",
        target: str = "/duty",
        profile_subprotocol: str | None = PROTOCOL_PROFILE_SUBPROTOCOL,
        extra_headers: Headers | None = None,
    ) -> bytes:
        """Build and send the client opening request through ``wsproto``."""
        self.connection_id = connection_id
        self.requested_capabilities = tuple(capabilities)
        subprotocols: list[str] = []
        if profile_subprotocol:
            subprotocols.append(profile_subprotocol)
        subprotocols.extend(capability for capability in capabilities if capability not in subprotocols)

        request = Request(
            host=host,
            target=target,
            subprotocols=subprotocols,
            extra_headers=extra_headers or [],
        )
        self.request = request
        return self.ws.send(request)

    def poll_handshake(self, data: bytes | None = None) -> list[Event]:
        """Feed handshake bytes and drain ``wsproto`` handshake events."""
        if data is not None:
            self.ws.receive_data(data)
        events = list(self.ws.events())

        for event in events:
            if isinstance(event, Request):
                self.request = event
            elif isinstance(event, AcceptConnection):
                receipt = CapabilityReceipt.from_headers(event.extra_headers)
                if receipt is not None:
                    receipt.bind_to_acceptance(event)
                    if self.connection_id is None:
                        self.connection_id = receipt.connection_id
                    self.receipt = receipt
                    self.dispatcher.bind_receipt(
                        receipt,
                        accepted_subprotocol=event.subprotocol,
                    )
                self.acceptance = event
            elif isinstance(event, RejectConnection):
                self.rejection = event
        return events

    def send_app_message(self, message: AppMessage) -> bytes:
        """Encode and send an application envelope as a text WebSocket frame."""
        return self.ws.send(TextMessage(data=message.to_json()))

    def receive(
        self,
        data: bytes,
        *,
        ownership_receipt: CapabilityReceipt | None = None,
        attempt_id: str | None = None,
    ) -> list[DispatchOutcome]:
        """Feed received WebSocket bytes, reassemble messages, and dispatch."""
        self.ws.receive_data(data)
        outcomes: list[DispatchOutcome] = []

        for event in self.ws.events():
            if isinstance(event, TextMessage):
                self._fragment.extend(event.data.encode("utf-8"))
                if event.message_finished:
                    message = AppMessage.from_json(bytes(self._fragment))
                    self._fragment.clear()
                    outcomes.append(
                        self._dispatch_message(
                            message,
                            ownership_receipt,
                            attempt_id,
                        ),
                    )
            elif isinstance(event, BytesMessage):
                self._fragment.extend(bytes(event.data))
                if event.message_finished:
                    message = AppMessage.from_json(bytes(self._fragment))
                    self._fragment.clear()
                    outcomes.append(
                        self._dispatch_message(
                            message,
                            ownership_receipt,
                            attempt_id,
                        ),
                    )
        return outcomes

    def _dispatch_message(
        self,
        message: AppMessage,
        ownership_receipt: CapabilityReceipt | None,
        attempt_id: str | None,
    ) -> DispatchOutcome:
        connection_id = self.connection_id or (
            self.receipt.connection_id if self.receipt is not None else "unknown"
        )
        return self.dispatcher.dispatch(
            message,
            connection_id=connection_id,
            receipt=self.receipt,
            ownership_receipt=ownership_receipt,
            attempt_id=attempt_id,
        )


def accept_capability_handshake(
    server: WSConnection,
    request: Request,
    *,
    connection_id: str,
    granted_capabilities: Sequence[str],
    profile_subprotocol: str | None = PROTOCOL_PROFILE_SUBPROTOCOL,
    receipt: CapabilityReceipt | None = None,
) -> bytes:
    """Accept a request and attach an optional capability receipt header."""
    accepted_subprotocol = (
        profile_subprotocol
        if profile_subprotocol is not None and profile_subprotocol in request.subprotocols
        else request.subprotocols[0]
        if request.subprotocols
        else None
    )
    requested_capabilities = tuple(
        token for token in request.subprotocols if token in CAPABILITY_TOKENS
    )

    if receipt is None:
        issued_receipt = CapabilityReceipt(
            connection_id=connection_id,
            accepted_subprotocol=accepted_subprotocol,
            requested_capabilities=requested_capabilities,
            granted_capabilities=frozenset(granted_capabilities),
        )
    else:
        issued_receipt = replace(
            receipt,
            accepted_subprotocol=accepted_subprotocol,
            requested_capabilities=requested_capabilities,
        )

    acceptance = AcceptConnection(
        subprotocol=accepted_subprotocol,
        extra_headers=issued_receipt.as_header(),
    )
    return server.send(acceptance)


@dataclass
class LocalCapabilityPair:
    """An in-memory client/server pair driven entirely by ``wsproto`` bytes."""

    client: CapabilitySession
    server: WSConnection
    request: Request

    @classmethod
    def create(
        cls,
        *,
        connection_id: str,
        granted_capabilities: Sequence[str],
        dispatcher: MessageDispatcher | None = None,
        requested_capabilities: Sequence[str] = CAPABILITY_TOKENS,
        profile_subprotocol: str | None = PROTOCOL_PROFILE_SUBPROTOCOL,
    ) -> LocalCapabilityPair:
        """Complete a local handshake and return both protocol endpoints."""
        client = CapabilitySession(ConnectionType.CLIENT, dispatcher=dispatcher)
        request_bytes = client.create_client_request(
            connection_id=connection_id,
            capabilities=requested_capabilities,
            profile_subprotocol=profile_subprotocol,
        )

        server = WSConnection(ConnectionType.SERVER)
        server.receive_data(request_bytes)
        server_events = list(server.events())
        request = next(event for event in server_events if isinstance(event, Request))
        assert isinstance(request, Request)

        response_bytes = accept_capability_handshake(
            server,
            request,
            connection_id=connection_id,
            granted_capabilities=granted_capabilities,
            profile_subprotocol=profile_subprotocol,
        )
        client.poll_handshake(response_bytes)
        return cls(client=client, server=server, request=request)

    def send_json_frame(self, message: AppMessage) -> bytes:
        """Encode an application message on the server endpoint."""
        return self.server.send(TextMessage(data=message.to_json()))

    def deliver(
        self,
        message: AppMessage,
        *,
        ownership_receipt: CapabilityReceipt | None = None,
        attempt_id: str | None = None,
    ) -> list[DispatchOutcome]:
        """Send a JSON frame from server to client and pump the receiver."""
        frame = self.send_json_frame(message)
        return self.client.receive(
            frame,
            ownership_receipt=ownership_receipt,
            attempt_id=attempt_id,
        )
