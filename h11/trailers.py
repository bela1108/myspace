"""Trailer-aware delivery of HTTP response entities.

h11 itself deliberately stops at the level of parsing :class:`Data` and
:class:`EndOfMessage` events.  This module adds a small, opinionated layer for
applications that need to make a delivery decision only after the complete
trailer section has arrived: it associates one response entity with the
trailer fields that *that response* declared it would use, and keeps the
decision scoped to a single keep-alive request/response cycle.

The standard path for public documents remains streaming: callers can keep
handing events to their existing outlet as they arrive.  Gated documents are
buffered until :class:`EndOfMessage`; only a complete, independently signed
entity is handed to an :class:`EvidenceVault`.  Every rejected or interrupted
entity produces a :class:`TransportConclusion` in a :class:`TransportScratch`,
where it remains available for transport-level diagnosis.
"""

from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple, Union, cast

from ._events import ConnectionClosed, Data, EndOfMessage, Event, Response
from ._headers import Headers, get_comma_header
from ._util import bytesify

__all__ = [
    "APPROVED",
    "DeliveryReceipt",
    "DeliveryRelay",
    "DeliveryStateError",
    "EntityRelay",
    "EvidenceVault",
    "INCOMPLETE_TRAILERS",
    "INTERRUPTED",
    "INVALID_SIGNOFF",
    "MISSING_SIGNOFF",
    "MISSING_TRAILERS",
    "PUBLIC_ROUTE",
    "ResponseEntity",
    "SCRATCH_ROUTE",
    "SIGNOFF_NOT_DECLARED",
    "STREAMED",
    "StreamOutlet",
    "TrailerDecision",
    "TrailerFields",
    "TrailerPolicy",
    "TransportConclusion",
    "TransportScratch",
    "VAULT_ROUTE",
]

TrailerField = Tuple[bytes, bytes]
TrailerFields = Tuple[TrailerField, ...]

APPROVED = "approved"
MISSING_TRAILERS = "missing-trailers"
SIGNOFF_NOT_DECLARED = "signoff-not-declared"
MISSING_SIGNOFF = "missing-signoff"
INCOMPLETE_TRAILERS = "incomplete-trailers"
INVALID_SIGNOFF = "invalid-signoff"
INTERRUPTED = "interrupted"
STREAMED = "streamed"

PUBLIC_ROUTE = "public"
VAULT_ROUTE = "vault"
SCRATCH_ROUTE = "scratch"

Verifier = Callable[[TrailerFields, Response], bool]
PublicPredicate = Callable[[Response], bool]
StreamSink = Callable[[Event], None]


class DeliveryStateError(RuntimeError):
    """The event stream does not match the response boundaries expected here."""


def _field_name(value: Union[bytes, str]) -> bytes:
    return bytesify(value).lower()


def _dedupe(values: Iterable[bytes]) -> Tuple[bytes, ...]:
    seen: Set[bytes] = set()
    result: List[bytes] = []
    for value in values:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return tuple(result)


def _trailer_fields(headers: Iterable[TrailerField]) -> TrailerFields:
    return tuple((_field_name(name), bytesify(value)) for name, value in headers)


@dataclass(frozen=True, init=False)
class TrailerPolicy:
    """Decide whether a response's trailer section signs off its entity.

    The response's own ``Trailer`` header is the list of field names that the
    producer has approved for use with this entity.  A response is signed off
    only when:

    * it declares the configured sign-off field in that same response;
    * every declared trailer field is actually present on ``EndOfMessage``;
    * and the optional *independent* verifier accepts the permitted fields.

    Fields present on the wire but not declared by the response are retained
    in audit records as diagnostics, but are never attached to the entity as
    approved trailer fields.
    """

    signoff_field: bytes
    verify: Optional[Verifier]

    def __init__(
        self,
        signoff_field: Union[bytes, str] = b"x-trailer-signoff",
        verify: Optional[Verifier] = None,
    ) -> None:
        object.__setattr__(self, "signoff_field", _field_name(signoff_field))
        object.__setattr__(self, "verify", verify)

    def evaluate(
        self, response: Response, trailers: Iterable[TrailerField]
    ) -> "TrailerDecision":
        received = _trailer_fields(trailers)
        declared = _dedupe(get_comma_header(response.headers, b"trailer"))
        declared_set = set(declared)
        received_names = {name for name, _ in received}

        permitted = tuple(
            (name, value) for name, value in received if name in declared_set
        )
        diagnostics = tuple(
            (name, value) for name, value in received if name not in declared_set
        )
        signoff = tuple(
            (name, value) for name, value in received if name == self.signoff_field
        )

        if not received:
            return TrailerDecision(
                approved=False,
                reason=MISSING_TRAILERS,
                declared=declared,
                permitted=(),
                diagnostics=(),
                signoff=(),
                missing=declared,
            )

        if not declared_set or self.signoff_field not in declared_set:
            return TrailerDecision(
                approved=False,
                reason=SIGNOFF_NOT_DECLARED,
                declared=declared,
                permitted=permitted,
                diagnostics=diagnostics,
                signoff=signoff,
                missing=declared,
            )

        missing = tuple(name for name in declared if name not in received_names)
        if missing:
            reason = (
                MISSING_SIGNOFF
                if self.signoff_field in missing
                else INCOMPLETE_TRAILERS
            )
            return TrailerDecision(
                approved=False,
                reason=reason,
                declared=declared,
                permitted=permitted,
                diagnostics=diagnostics,
                signoff=signoff,
                missing=missing,
            )

        if not signoff:
            # Defensive: completeness above should already have caught this.
            return TrailerDecision(
                approved=False,
                reason=MISSING_SIGNOFF,
                declared=declared,
                permitted=permitted,
                diagnostics=diagnostics,
                signoff=(),
                missing=(self.signoff_field,),
            )

        if self.verify is not None and not self.verify(permitted, response):
            return TrailerDecision(
                approved=False,
                reason=INVALID_SIGNOFF,
                declared=declared,
                permitted=permitted,
                diagnostics=diagnostics,
                signoff=signoff,
                missing=(),
            )

        return TrailerDecision(
            approved=True,
            reason=APPROVED,
            declared=declared,
            permitted=permitted,
            diagnostics=diagnostics,
            signoff=signoff,
            missing=(),
        )


@dataclass(frozen=True)
class TrailerDecision:
    """The result of applying a :class:`TrailerPolicy` to one response."""

    approved: bool
    reason: str
    declared: Tuple[bytes, ...]
    permitted: TrailerFields
    diagnostics: TrailerFields
    signoff: TrailerFields
    missing: Tuple[bytes, ...]


@dataclass(frozen=True)
class ResponseEntity:
    """A complete response body together with its approved trailer fields."""

    entity_id: int
    response: Response
    body: bytes
    chunks: Tuple[bytes, ...]
    received_trailers: TrailerFields
    trailers: TrailerFields
    diagnostic_trailers: TrailerFields
    decision: TrailerDecision

    @property
    def approved(self) -> bool:
        return self.decision.approved


@dataclass(frozen=True)
class TransportConclusion:
    """The transport-level record for an entity that was not delivered."""

    entity_id: int
    response: Optional[Response]
    body: bytes
    chunks: Tuple[bytes, ...]
    received_trailers: TrailerFields
    trailers: TrailerFields
    diagnostic_trailers: TrailerFields
    declared: Tuple[bytes, ...]
    missing_fields: Tuple[bytes, ...]
    reason: str
    complete: bool
    decision: Optional[TrailerDecision] = None


@dataclass(frozen=True)
class DeliveryReceipt:
    """The outcome of finishing one response entity."""

    entity_id: int
    route: str
    reason: str
    entity: Optional[ResponseEntity] = None
    conclusion: Optional[TransportConclusion] = None


class StreamOutlet:
    """A tiny in-memory stand-in for an application's existing stream outlet."""

    def __init__(self) -> None:
        self._events: List[Event] = []

    def __call__(self, event: Event) -> None:
        self._events.append(event)

    @property
    def events(self) -> Tuple[Event, ...]:
        return tuple(self._events)


class EvidenceVault:
    """Append-only store that accepts only independently approved entities."""

    def __init__(self) -> None:
        self._entities: Dict[int, ResponseEntity] = {}

    def deposit(self, entity: ResponseEntity) -> None:
        if not entity.approved:
            raise ValueError("only a signed entity may enter the evidence vault")
        if entity.entity_id in self._entities:
            raise ValueError(f"entity {entity.entity_id} is already in the vault")
        self._entities[entity.entity_id] = entity

    def lookup(self, entity_id: int) -> Optional[ResponseEntity]:
        return self._entities.get(entity_id)

    @property
    def entities(self) -> Tuple[ResponseEntity, ...]:
        return tuple(self._entities.values())

    @property
    def ids(self) -> Tuple[int, ...]:
        return tuple(self._entities)

    def __len__(self) -> int:
        return len(self._entities)

    def __iter__(self) -> Iterable[ResponseEntity]:
        return iter(self._entities.values())

    def __contains__(self, entity_id: object) -> bool:
        return isinstance(entity_id, int) and entity_id in self._entities


class TransportScratch:
    """Internal, non-vault area for transport conclusions and rejected bodies."""

    def __init__(self) -> None:
        self._conclusions: Dict[int, TransportConclusion] = {}

    def record(self, conclusion: TransportConclusion) -> None:
        if conclusion.entity_id in self._conclusions:
            raise ValueError(
                f"conclusion for entity {conclusion.entity_id} already exists"
            )
        self._conclusions[conclusion.entity_id] = conclusion

    def lookup(self, entity_id: int) -> Optional[TransportConclusion]:
        return self._conclusions.get(entity_id)

    @property
    def conclusions(self) -> Tuple[TransportConclusion, ...]:
        return tuple(self._conclusions.values())

    def __len__(self) -> int:
        return len(self._conclusions)

    def __iter__(self) -> Iterable[TransportConclusion]:
        return iter(self._conclusions.values())

    def __contains__(self, entity_id: object) -> bool:
        return isinstance(entity_id, int) and entity_id in self._conclusions


def _default_is_public(response: Response) -> bool:
    for name, value in response.headers:
        if name == b"x-document-class":
            return value.strip().lower() in (b"public", b"open")
        if name == b"x-public" and value.strip().lower() in (
            b"1",
            b"true",
            b"yes",
        ):
            return True
    return False


@dataclass
class _CurrentEntity:
    entity_id: int
    response: Response
    public: bool
    chunks: List[bytes] = field(default_factory=list)


class DeliveryRelay:
    """Route h11 response events through a trailer-aware delivery policy.

    Feed every event returned by :meth:`h11.Connection.next_event` to
    :meth:`feed`.  Public responses are handed to ``stream`` immediately, so
    existing streaming consumers keep working unchanged.  Other responses are
    buffered until ``EndOfMessage``; their body is delivered to an
    :class:`EvidenceVault` only if the same response's declared trailer fields
    are complete and independently signed off.  Otherwise a
    :class:`TransportConclusion` is recorded in :class:`TransportScratch`.

    A new :class:`Response` always starts a new entity.  This is what keeps a
    trailer section from one keep-alive cycle from being associated with the
    next cycle's body.
    """

    def __init__(
        self,
        *,
        policy: Optional[TrailerPolicy] = None,
        is_public: Optional[PublicPredicate] = None,
        stream: Optional[StreamSink] = None,
        vault: Optional[EvidenceVault] = None,
        scratch: Optional[TransportScratch] = None,
    ) -> None:
        self.policy = policy or TrailerPolicy()
        self.is_public = is_public or _default_is_public
        self.stream: StreamSink = stream or StreamOutlet()
        self.vault = vault or EvidenceVault()
        self.scratch = scratch or TransportScratch()
        self._next_entity_id = 1
        self._current: Optional[_CurrentEntity] = None
        self._receipts: List[DeliveryReceipt] = []

    @property
    def receipts(self) -> Tuple[DeliveryReceipt, ...]:
        return tuple(self._receipts)

    def feed(self, event: Event) -> Optional[DeliveryReceipt]:
        if type(event) is Response:
            response = cast(Response, event)
            if self._current is not None:
                self._interrupt_current()
            self._begin(response)
            if self._current is not None and self._current.public:
                self.stream(event)
            return None

        if type(event) is Data:
            return self._feed_data(cast(Data, event))

        if type(event) is EndOfMessage:
            return self._finish(cast(EndOfMessage, event))

        if type(event) is ConnectionClosed:
            if self._current is None:
                return None
            receipt = self._interrupt_current()
            if receipt is not None and receipt.route == PUBLIC_ROUTE:
                self.stream(event)
            return receipt

        # Informational responses, requests, and connection housekeeping do
        # not carry a response entity and do not disturb the current one.
        return None

    def _begin(self, response: Response) -> None:
        entity_id = self._next_entity_id
        self._next_entity_id += 1
        self._current = _CurrentEntity(
            entity_id=entity_id,
            response=response,
            public=bool(self.is_public(response)),
        )

    def _require_current(self, event_name: str) -> _CurrentEntity:
        if self._current is None:
            raise DeliveryStateError(
                f"{event_name} received without a preceding Response event"
            )
        return self._current

    def _feed_data(self, event: Data) -> Optional[DeliveryReceipt]:
        current = self._require_current("Data")
        if current.public:
            self.stream(event)
            return None
        current.chunks.append(bytes(event.data))
        return None

    def _finish(self, event: EndOfMessage) -> Optional[DeliveryReceipt]:
        current = self._require_current("EndOfMessage")
        self._current = None

        if current.public:
            self.stream(event)
            receipt = DeliveryReceipt(
                entity_id=current.entity_id,
                route=PUBLIC_ROUTE,
                reason=STREAMED,
            )
            self._receipts.append(receipt)
            return receipt

        received = _trailer_fields(event.headers)
        decision = self.policy.evaluate(current.response, received)
        body = b"".join(current.chunks)
        entity = ResponseEntity(
            entity_id=current.entity_id,
            response=current.response,
            body=body,
            chunks=tuple(current.chunks),
            received_trailers=received,
            trailers=decision.permitted,
            diagnostic_trailers=decision.diagnostics,
            decision=decision,
        )

        if decision.approved:
            self.vault.deposit(entity)
            receipt = DeliveryReceipt(
                entity_id=current.entity_id,
                route=VAULT_ROUTE,
                reason=decision.reason,
                entity=entity,
            )
        else:
            conclusion = TransportConclusion(
                entity_id=current.entity_id,
                response=current.response,
                body=body,
                chunks=tuple(current.chunks),
                received_trailers=received,
                trailers=decision.permitted,
                diagnostic_trailers=decision.diagnostics,
                declared=decision.declared,
                missing_fields=decision.missing,
                reason=decision.reason,
                complete=True,
                decision=decision,
            )
            self.scratch.record(conclusion)
            receipt = DeliveryReceipt(
                entity_id=current.entity_id,
                route=SCRATCH_ROUTE,
                reason=decision.reason,
                conclusion=conclusion,
            )

        self._receipts.append(receipt)
        return receipt

    def _interrupt_current(self) -> Optional[DeliveryReceipt]:
        current = self._current
        self._current = None
        if current is None:
            return None

        if current.public:
            receipt = DeliveryReceipt(
                entity_id=current.entity_id,
                route=PUBLIC_ROUTE,
                reason=INTERRUPTED,
            )
            self._receipts.append(receipt)
            return receipt

        conclusion = TransportConclusion(
            entity_id=current.entity_id,
            response=current.response,
            body=b"".join(current.chunks),
            chunks=tuple(current.chunks),
            received_trailers=(),
            trailers=(),
            diagnostic_trailers=(),
            declared=tuple(get_comma_header(current.response.headers, b"trailer")),
            missing_fields=(),
            reason=INTERRUPTED,
            complete=False,
        )
        self.scratch.record(conclusion)
        receipt = DeliveryReceipt(
            entity_id=current.entity_id,
            route=SCRATCH_ROUTE,
            reason=INTERRUPTED,
            conclusion=conclusion,
        )
        self._receipts.append(receipt)
        return receipt


# A more explicit name for callers that think in terms of entities rather than
# delivery mechanics.
EntityRelay = DeliveryRelay
