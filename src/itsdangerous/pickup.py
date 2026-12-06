from __future__ import annotations

import collections.abc as cabc
import secrets
import typing as t
import uuid
from dataclasses import dataclass
from dataclasses import field
from dataclasses import replace
from datetime import datetime
from datetime import timezone

from .exc import BadPayload
from .exc import BadSignature
from .exc import BadTimeSignature
from .exc import SignatureExpired
from .signer import Signer
from .timed import TimedSerializer
from .timed import TimestampSigner


STATUS_ALLOWED = "allowed"
STATUS_CANCELLED = "cancelled"
STATUS_SUPERSEDED = "superseded"
STATUS_REDEEMED = "redeemed"

_EVENT_ISSUE = "issue"
_EVENT_CANCEL = "cancel"
_EVENT_REDEEM = "redeem"

_SHORT_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


class PickupLedgerError(Exception):
    """Raised when an event id is reused for a different ledger event."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _generate_short_code() -> str:
    return "".join(secrets.choice(_SHORT_CODE_ALPHABET) for _ in range(6))


def _require_str(data: dict[t.Any, t.Any], key: str) -> str:
    value = data.get(key)

    if not isinstance(value, str) or not value:
        raise BadPayload(f"Pickup payload field {key!r} is missing or invalid")

    return value


def _require_int(data: dict[t.Any, t.Any], key: str, *, minimum: int) -> int:
    value = data.get(key)

    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise BadPayload(f"Pickup payload field {key!r} is missing or invalid")

    return value


@dataclass(frozen=True)
class PickupCode:
    """The immutable content carried by a signed pickup token.

    ``generation`` is assigned by :class:`PickupLedger` and increases each
    time the same shipment is issued a new pickup. The signature only proves
    that this content was signed; the ledger decides whether it is still the
    pickup currently allowed for the shipment.
    """

    shipment_id: str
    pickup_id: str
    generation: int
    short_code: str
    issued_at: datetime

    def to_payload(self) -> dict[str, str | int]:
        """Return the JSON-compatible payload that gets signed."""
        return {
            "shipment_id": self.shipment_id,
            "pickup_id": self.pickup_id,
            "generation": self.generation,
            "short_code": self.short_code,
            "issued_at": int(self.issued_at.timestamp()),
        }

    @classmethod
    def from_payload(cls, payload: t.Any) -> PickupCode:
        """Build a code from a signed payload.

        :raises ~itsdangerous.exc.BadPayload: If the payload is not a
            well-formed pickup code.
        """
        if not isinstance(payload, dict):
            raise BadPayload("Pickup payload must be a mapping")

        try:
            issued_at = datetime.fromtimestamp(
                _require_int(payload, "issued_at", minimum=1), tz=timezone.utc
            )
        except (ValueError, OSError, OverflowError) as exc:
            raise BadPayload("Pickup payload issued_at is invalid") from exc

        return cls(
            shipment_id=_require_str(payload, "shipment_id"),
            pickup_id=_require_str(payload, "pickup_id"),
            generation=_require_int(payload, "generation", minimum=1),
            short_code=_require_str(payload, "short_code"),
            issued_at=issued_at,
        )


@dataclass(frozen=True)
class PickupEntry:
    """A recorded pickup generation and its current status."""

    code: PickupCode
    status: str = STATUS_ALLOWED
    issue_event_id: str | None = None
    cancel_event_id: str | None = None
    redeem_event_id: str | None = None
    updated_at: datetime | None = None


@dataclass(frozen=True)
class PickupEvent:
    """An applied ledger event, kept for local traceability."""

    event_id: str
    kind: str
    shipment_id: str
    pickup_id: str
    generation: int
    short_code: str
    occurred_at: datetime


@dataclass(frozen=True)
class ShipmentSnapshot:
    """A point-in-time view of one shipment's ledger record."""

    shipment_id: str
    generation: int
    current_pickup_id: str | None
    entries: tuple[PickupEntry, ...]
    events: tuple[PickupEvent, ...]


@dataclass(frozen=True)
class PickupEventResult:
    """The result of an issue or cancel event."""

    applied: bool
    duplicate: bool
    reason: str
    entry: PickupEntry | None = None


@dataclass(frozen=True)
class PickupLedgerDecision:
    """The ledger-only decision for a redemption request."""

    accepted: bool
    duplicate: bool
    reason: str
    entry: PickupEntry | None = None


@dataclass(frozen=True)
class PickupVerification:
    """The cryptographic facts about a signed pickup token.

    ``signature_valid`` reports whether a configured signer, including an
    older fallback signer, matched the token. ``age_valid`` separately reports
    whether the timestamp was inside the requested maximum age. A cancelled
    pickup can still have ``signature_valid`` set to ``True``.
    """

    signature_valid: bool
    age_valid: bool
    code: PickupCode | None
    signed_at: datetime | None
    reason: str


@dataclass(frozen=True)
class PickupDecision:
    """The combined signature and ledger decision for a redemption."""

    signature_valid: bool
    age_valid: bool
    ledger_accepted: bool
    reason: str
    code: PickupCode | None = None
    signed_at: datetime | None = None
    duplicate: bool = False


@dataclass(frozen=True)
class IssuedPickup:
    """A newly issued pickup code and its locally signed token."""

    code: PickupCode
    token: str
    event: PickupEventResult

    @property
    def duplicate(self) -> bool:
        return self.event.duplicate


@dataclass
class _ShipmentState:
    shipment_id: str
    generation: int = 0
    current_pickup_id: str | None = None
    entries: dict[str, PickupEntry] = field(default_factory=dict)
    events: list[PickupEvent] = field(default_factory=list)


@dataclass(frozen=True)
class _AppliedEvent:
    event: PickupEvent
    entry: PickupEntry


class PickupCodec:
    """Sign and verify :class:`PickupCode` payloads.

    This is the cryptographic half of the pickup flow. It is intentionally
    independent of the ledger so that a token whose signature still verifies
    can be reported as such even when the ledger no longer allows that pickup.

    ``fallback_signers`` has the same meaning as on
    :class:`~itsdangerous.serializer.Serializer`. In particular, a token made
    with an older digest method or signing algorithm can remain verifiable
    while new tokens are signed with the current configuration.
    """

    default_salt = b"itsdangerous.PickupCode"

    def __init__(
        self,
        secret_key: str | bytes | cabc.Iterable[str] | cabc.Iterable[bytes],
        *,
        salt: str | bytes | None = default_salt,
        signer: type[Signer] = TimestampSigner,
        signer_kwargs: dict[str, t.Any] | None = None,
        fallback_signers: list[
            dict[str, t.Any] | tuple[type[Signer], dict[str, t.Any]] | type[Signer]
        ]
        | None = None,
    ) -> None:
        self.serializer: TimedSerializer[str] = TimedSerializer(
            secret_key,
            salt=salt,
            signer=signer,
            signer_kwargs=signer_kwargs,
            fallback_signers=fallback_signers,
        )

    def dumps(self, code: PickupCode) -> str:
        """Sign a pickup code and return the token."""
        return self.serializer.dumps(code.to_payload())

    def loads(
        self, token: str | bytes, *, max_age: int | None = None
    ) -> tuple[PickupCode, datetime]:
        """Verify a token and return its code and signing time.

        :raises ~itsdangerous.exc.SignatureExpired: If the token is older
            than ``max_age``.
        :raises ~itsdangerous.exc.BadSignature: If the signature is invalid.
        """
        payload, timestamp = self.serializer.loads(
            token, max_age=max_age, return_timestamp=True
        )
        return PickupCode.from_payload(payload), timestamp

    def verify(
        self, token: str | bytes, *, max_age: int | None = None
    ) -> PickupVerification:
        """Report signature and age facts without consulting any ledger."""
        try:
            payload, timestamp = self.serializer.loads(
                token, max_age=max_age, return_timestamp=True
            )
        except SignatureExpired as exc:
            return PickupVerification(
                signature_valid=True,
                age_valid=False,
                code=self._recover_code(exc.payload),
                signed_at=exc.date_signed,
                reason="expired",
            )
        except BadTimeSignature as exc:
            return PickupVerification(
                signature_valid=False,
                age_valid=False,
                code=None,
                signed_at=exc.date_signed,
                reason="bad-signature",
            )
        except BadSignature:
            return PickupVerification(
                signature_valid=False,
                age_valid=False,
                code=None,
                signed_at=None,
                reason="bad-signature",
            )
        except BadPayload:
            return PickupVerification(
                signature_valid=True,
                age_valid=True,
                code=None,
                signed_at=None,
                reason="bad-payload",
            )

        try:
            code = PickupCode.from_payload(payload)
        except BadPayload:
            return PickupVerification(
                signature_valid=True,
                age_valid=True,
                code=None,
                signed_at=timestamp,
                reason="bad-payload",
            )

        return PickupVerification(
            signature_valid=True,
            age_valid=True,
            code=code,
            signed_at=timestamp,
            reason="ok",
        )

    def _recover_code(self, payload: t.Any) -> PickupCode | None:
        if payload is None:
            return None

        try:
            decoded = self.serializer.load_payload(payload)
            return PickupCode.from_payload(decoded)
        except Exception:
            return None


class PickupLedger:
    """Local per-shipment pickup generations, cancellations, and replays.

    The ledger owns no cryptographic keys. It records which pickup generation
    is currently allowed for each shipment and keeps a history of issue,
    cancel, and redeem events. Event ids make duplicate delivery idempotent:
    the same logical event can be applied again without creating another
    generation or recording another redemption.
    """

    def __init__(self) -> None:
        self._shipments: dict[str, _ShipmentState] = {}
        self._applied: dict[str, _AppliedEvent] = {}

    def issue(
        self,
        shipment_id: str,
        *,
        pickup_id: str | None = None,
        short_code: str | None = None,
        event_id: str | None = None,
        at: datetime | None = None,
    ) -> PickupEventResult:
        """Issue a new generation for a shipment.

        An older generation that was still allowed is marked superseded. A
        generation that was explicitly cancelled keeps that status. Repeating
        the same ``event_id`` returns the already-applied result.
        """
        resolved_pickup_id = pickup_id or uuid.uuid4().hex
        resolved_short_code = short_code or _generate_short_code()
        resolved_event_id = event_id or uuid.uuid4().hex
        previous = self._applied.get(resolved_event_id)

        if previous is not None:
            if (
                previous.event.kind != _EVENT_ISSUE
                or previous.event.shipment_id != shipment_id
                or previous.event.pickup_id != resolved_pickup_id
                or previous.event.short_code != resolved_short_code
            ):
                raise PickupLedgerError(
                    f"Event id {resolved_event_id!r} was already used for"
                    " a different issue event"
                )

            return PickupEventResult(
                applied=False,
                duplicate=True,
                reason="duplicate-event",
                entry=self._current_entry(previous),
            )

        now = at or _now()
        state = self._shipments.setdefault(shipment_id, _ShipmentState(shipment_id))

        if state.current_pickup_id is not None:
            current = state.entries[state.current_pickup_id]

            if current.status == STATUS_ALLOWED:
                state.entries[current.code.pickup_id] = replace(
                    current, status=STATUS_SUPERSEDED, updated_at=now
                )

        state.generation += 1
        code = PickupCode(
            shipment_id=shipment_id,
            pickup_id=resolved_pickup_id,
            generation=state.generation,
            short_code=resolved_short_code,
            issued_at=datetime.fromtimestamp(int(now.timestamp()), tz=timezone.utc),
        )
        entry = PickupEntry(
            code=code,
            status=STATUS_ALLOWED,
            issue_event_id=resolved_event_id,
            updated_at=now,
        )
        state.entries[resolved_pickup_id] = entry
        state.current_pickup_id = resolved_pickup_id

        event = PickupEvent(
            event_id=resolved_event_id,
            kind=_EVENT_ISSUE,
            shipment_id=shipment_id,
            pickup_id=resolved_pickup_id,
            generation=state.generation,
            short_code=resolved_short_code,
            occurred_at=now,
        )
        state.events.append(event)
        self._applied[resolved_event_id] = _AppliedEvent(event=event, entry=entry)

        return PickupEventResult(
            applied=True, duplicate=False, reason="issued", entry=entry
        )

    def cancel(
        self,
        shipment_id: str,
        *,
        pickup_id: str | None = None,
        event_id: str | None = None,
        at: datetime | None = None,
    ) -> PickupEventResult:
        """Cancel a pickup, defaulting to the currently allowed one."""
        resolved_event_id = event_id or uuid.uuid4().hex
        previous = self._applied.get(resolved_event_id)

        if previous is not None:
            if (
                previous.event.kind != _EVENT_CANCEL
                or previous.event.shipment_id != shipment_id
                or (pickup_id is not None and previous.event.pickup_id != pickup_id)
            ):
                raise PickupLedgerError(
                    f"Event id {resolved_event_id!r} was already used for"
                    " a different cancel event"
                )

            return PickupEventResult(
                applied=False,
                duplicate=True,
                reason="duplicate-event",
                entry=self._current_entry(previous),
            )

        state = self._shipments.get(shipment_id)

        if state is None:
            return PickupEventResult(
                applied=False, duplicate=False, reason="unknown-shipment"
            )

        target_pickup_id = pickup_id or state.current_pickup_id

        if target_pickup_id is None:
            return PickupEventResult(
                applied=False, duplicate=False, reason="no-active-pickup"
            )

        entry = state.entries.get(target_pickup_id)

        if entry is None:
            return PickupEventResult(
                applied=False, duplicate=False, reason="unknown-pickup"
            )

        if entry.status == STATUS_CANCELLED:
            return PickupEventResult(
                applied=False,
                duplicate=False,
                reason="already-cancelled",
                entry=entry,
            )

        if entry.status == STATUS_REDEEMED:
            return PickupEventResult(
                applied=False,
                duplicate=False,
                reason="already-redeemed",
                entry=entry,
            )

        now = at or _now()
        cancelled = replace(
            entry,
            status=STATUS_CANCELLED,
            cancel_event_id=resolved_event_id,
            updated_at=now,
        )
        state.entries[target_pickup_id] = cancelled

        if state.current_pickup_id == target_pickup_id:
            state.current_pickup_id = None

        event = PickupEvent(
            event_id=resolved_event_id,
            kind=_EVENT_CANCEL,
            shipment_id=shipment_id,
            pickup_id=target_pickup_id,
            generation=cancelled.code.generation,
            short_code=cancelled.code.short_code,
            occurred_at=now,
        )
        state.events.append(event)
        self._applied[resolved_event_id] = _AppliedEvent(
            event=event, entry=cancelled
        )

        return PickupEventResult(
            applied=True, duplicate=False, reason="cancelled", entry=cancelled
        )

    def redeem(
        self,
        code: PickupCode,
        *,
        event_id: str | None = None,
        at: datetime | None = None,
    ) -> PickupLedgerDecision:
        """Check a verified code against the currently allowed pickup."""
        resolved_event_id = event_id or uuid.uuid4().hex
        previous = self._applied.get(resolved_event_id)

        if previous is not None:
            if (
                previous.event.kind != _EVENT_REDEEM
                or previous.event.shipment_id != code.shipment_id
                or previous.event.pickup_id != code.pickup_id
            ):
                raise PickupLedgerError(
                    f"Event id {resolved_event_id!r} was already used for"
                    " a different redeem event"
                )

            return PickupLedgerDecision(
                accepted=True,
                duplicate=True,
                reason="duplicate-event",
                entry=self._current_entry(previous),
            )

        state = self._shipments.get(code.shipment_id)

        if state is None:
            return PickupLedgerDecision(
                accepted=False, duplicate=False, reason="unknown-shipment"
            )

        entry = state.entries.get(code.pickup_id)

        if entry is None:
            return PickupLedgerDecision(
                accepted=False, duplicate=False, reason="unknown-pickup"
            )

        if entry.code.generation != code.generation:
            return PickupLedgerDecision(
                accepted=False,
                duplicate=False,
                reason="generation-mismatch",
                entry=entry,
            )

        if entry.status == STATUS_CANCELLED:
            return PickupLedgerDecision(
                accepted=False,
                duplicate=False,
                reason="cancelled",
                entry=entry,
            )

        if entry.status == STATUS_REDEEMED:
            return PickupLedgerDecision(
                accepted=False,
                duplicate=False,
                reason="already-redeemed",
                entry=entry,
            )

        if entry.status == STATUS_SUPERSEDED:
            return PickupLedgerDecision(
                accepted=False,
                duplicate=False,
                reason="superseded",
                entry=entry,
            )

        if state.current_pickup_id != code.pickup_id:
            return PickupLedgerDecision(
                accepted=False,
                duplicate=False,
                reason="not-current",
                entry=entry,
            )

        if entry.code.short_code != code.short_code:
            return PickupLedgerDecision(
                accepted=False,
                duplicate=False,
                reason="short-code-mismatch",
                entry=entry,
            )

        if entry.code.issued_at != code.issued_at:
            return PickupLedgerDecision(
                accepted=False,
                duplicate=False,
                reason="issued-at-mismatch",
                entry=entry,
            )

        now = at or _now()
        redeemed = replace(
            entry,
            status=STATUS_REDEEMED,
            redeem_event_id=resolved_event_id,
            updated_at=now,
        )
        state.entries[code.pickup_id] = redeemed
        state.current_pickup_id = None

        event = PickupEvent(
            event_id=resolved_event_id,
            kind=_EVENT_REDEEM,
            shipment_id=code.shipment_id,
            pickup_id=code.pickup_id,
            generation=code.generation,
            short_code=code.short_code,
            occurred_at=now,
        )
        state.events.append(event)
        self._applied[resolved_event_id] = _AppliedEvent(event=event, entry=redeemed)

        return PickupLedgerDecision(
            accepted=True, duplicate=False, reason="redeemed", entry=redeemed
        )

    def snapshot(self, shipment_id: str) -> ShipmentSnapshot | None:
        """Return a traceable snapshot for one shipment, if it exists."""
        state = self._shipments.get(shipment_id)

        if state is None:
            return None

        return ShipmentSnapshot(
            shipment_id=shipment_id,
            generation=state.generation,
            current_pickup_id=state.current_pickup_id,
            entries=tuple(state.entries.values()),
            events=tuple(state.events),
        )

    def events(self, shipment_id: str | None = None) -> tuple[PickupEvent, ...]:
        """Return the applied event log, optionally for one shipment."""
        if shipment_id is not None:
            state = self._shipments.get(shipment_id)
            return tuple(state.events) if state is not None else ()

        return tuple(
            event for state in self._shipments.values() for event in state.events
        )

    def _current_entry(self, previous: _AppliedEvent) -> PickupEntry:
        state = self._shipments.get(previous.event.shipment_id)

        if state is not None:
            entry = state.entries.get(previous.event.pickup_id)

            if entry is not None:
                return entry

        return previous.entry


class PickupService:
    """Combine signed pickup tokens with a local cancellation ledger.

    Verification and acceptance are deliberately separate. :meth:`verify`
    only reports the signature and age facts. :meth:`redeem` first verifies
    the token, then asks the ledger whether that exact pickup generation is
    still the one currently allowed for the shipment. A valid signature for a
    cancelled or superseded generation is therefore reported as valid but is
    not allowed to release the shipment.
    """

    def __init__(
        self,
        codec: PickupCodec,
        *,
        ledger: PickupLedger | None = None,
        max_age: int | None = None,
    ) -> None:
        self.codec = codec
        self.ledger = PickupLedger() if ledger is None else ledger
        self.max_age = max_age

    def issue(
        self,
        shipment_id: str,
        *,
        pickup_id: str | None = None,
        short_code: str | None = None,
        event_id: str | None = None,
    ) -> IssuedPickup:
        """Issue the next generation and sign its pickup code."""
        result = self.ledger.issue(
            shipment_id,
            pickup_id=pickup_id,
            short_code=short_code,
            event_id=event_id,
        )
        entry = result.entry

        if entry is None:
            raise PickupLedgerError("Issue event did not produce a pickup entry")

        return IssuedPickup(
            code=entry.code, token=self.codec.dumps(entry.code), event=result
        )

    def cancel(
        self,
        shipment_id: str,
        *,
        pickup_id: str | None = None,
        event_id: str | None = None,
    ) -> PickupEventResult:
        """Cancel the named pickup, or the currently allowed one."""
        return self.ledger.cancel(
            shipment_id, pickup_id=pickup_id, event_id=event_id
        )

    def reissue(
        self,
        shipment_id: str,
        *,
        pickup_id: str | None = None,
        short_code: str | None = None,
        event_id: str | None = None,
    ) -> IssuedPickup:
        """Cancel the current pickup, then issue a new generation."""
        root = event_id or uuid.uuid4().hex
        self.ledger.cancel(shipment_id, event_id=f"{root}:cancel")
        return self.issue(
            shipment_id,
            pickup_id=pickup_id,
            short_code=short_code,
            event_id=f"{root}:issue",
        )

    def verify(
        self, token: str | bytes, *, max_age: int | None = None
    ) -> PickupVerification:
        """Verify the token without applying any ledger decision."""
        if max_age is None:
            max_age = self.max_age

        return self.codec.verify(token, max_age=max_age)

    def redeem(
        self,
        token: str | bytes,
        *,
        max_age: int | None = None,
        event_id: str | None = None,
    ) -> PickupDecision:
        """Verify a token and only release if the ledger still allows it."""
        check = self.verify(token, max_age=max_age)

        if not check.signature_valid:
            return PickupDecision(
                signature_valid=False,
                age_valid=False,
                ledger_accepted=False,
                reason=check.reason,
                code=check.code,
                signed_at=check.signed_at,
            )

        if not check.age_valid:
            return PickupDecision(
                signature_valid=True,
                age_valid=False,
                ledger_accepted=False,
                reason=check.reason,
                code=check.code,
                signed_at=check.signed_at,
            )

        code = check.code

        if code is None:
            return PickupDecision(
                signature_valid=True,
                age_valid=True,
                ledger_accepted=False,
                reason=check.reason,
                code=None,
                signed_at=check.signed_at,
            )

        decision = self.ledger.redeem(code, event_id=event_id)

        return PickupDecision(
            signature_valid=True,
            age_valid=True,
            ledger_accepted=decision.accepted,
            reason=decision.reason,
            code=code,
            signed_at=check.signed_at,
            duplicate=decision.duplicate,
        )

    def snapshot(self, shipment_id: str) -> ShipmentSnapshot | None:
        """Return the local ledger snapshot for one shipment."""
        return self.ledger.snapshot(shipment_id)

    def events(self, shipment_id: str | None = None) -> tuple[PickupEvent, ...]:
        """Return the local ledger event log."""
        return self.ledger.events(shipment_id)
