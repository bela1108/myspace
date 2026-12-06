"""Layered operator attribution for audit log entries."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import Any, Mapping

from dateutil.parser import parse as parse_datetime
from django.contrib.auth import get_user_model
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

DEFAULT_SEAT_CREDENTIAL_TTL = timedelta(hours=2)

REASON_INDEPENDENT_REAL_NAME = "independent_real_name"
REASON_AUTHORIZED_REPRESENTATIVE = "authorized_representative"
REASON_SEAT_IDENTIFIED = "seat_identified"
REASON_EXPIRED_SEAT = "expired_seat_credential"
REASON_INVALID_SEAT = "invalid_seat_credential"
REASON_ANONYMOUS_OPERATOR = "anonymous_operator"

ATTRIBUTION_REASON_CHOICES = (
    (REASON_INDEPENDENT_REAL_NAME, _("Independent real-name operation")),
    (REASON_AUTHORIZED_REPRESENTATIVE, _("Authorized representative")),
    (REASON_SEAT_IDENTIFIED, _("Identified duty seat without representative")),
    (REASON_EXPIRED_SEAT, _("Expired duty-seat credential")),
    (REASON_INVALID_SEAT, _("Invalid duty-seat credential")),
    (REASON_ANONYMOUS_OPERATOR, _("Anonymous operator")),
)

SEAT_STATUS_VALID = "valid"
SEAT_STATUS_EXPIRED = "expired"
SEAT_STATUS_INVALID = "invalid"


def coerce_datetime(value: Any) -> datetime | None:
    """Coerce a datetime-like value to an aware datetime."""
    if value is None or isinstance(value, datetime):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return datetime.fromtimestamp(value, tz=timezone.utc)
    if isinstance(value, str):
        parsed = parse_datetime(value)
        if timezone.is_naive(parsed):
            parsed = timezone.make_aware(parsed)
        return parsed
    raise TypeError(f"Unsupported datetime value: {type(value).__name__}")


def current_time(now: datetime | None = None, clock: Any = None) -> datetime:
    """Return the evaluation clock, allowing tests to inject a frozen clock."""
    if isinstance(now, datetime):
        return now
    if callable(clock):
        return coerce_datetime(clock()) or timezone.now()
    return timezone.now()


def resolve_user(value: Any) -> Any:
    """Resolve a user instance or primary key without failing hard."""
    if value is None or isinstance(value, get_user_model()):
        return value
    if isinstance(value, (int, str)) and not isinstance(value, bool):
        try:
            return get_user_model().objects.filter(pk=value).first()
        except Exception:
            return value
    return value


def isoformat(value: datetime | None) -> str | None:
    return value.isoformat() if isinstance(value, datetime) else None


@dataclass(frozen=True)
class SeatCredential:
    """A time-boxed duty-seat operator context."""

    seat_id: str
    issued_at: datetime
    representative: Any = None
    expires_at: datetime | None = None
    ttl: timedelta = DEFAULT_SEAT_CREDENTIAL_TTL
    source: str = "trusted_seat_context"
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "issued_at", coerce_datetime(self.issued_at))
        object.__setattr__(self, "expires_at", coerce_datetime(self.expires_at))

    @property
    def expiry_at(self) -> datetime:
        if self.expires_at is not None:
            return self.expires_at
        return self.issued_at + self.ttl

    def evaluate(self, now: datetime | None = None) -> tuple[str, datetime, datetime]:
        """Return status, checked time and expiry time for this credential."""
        checked_at = current_time(now)
        if not str(self.seat_id or "").strip() or self.issued_at is None:
            return SEAT_STATUS_INVALID, checked_at, checked_at
        expiry_at = self.expiry_at
        if checked_at >= expiry_at:
            return SEAT_STATUS_EXPIRED, checked_at, expiry_at
        return SEAT_STATUS_VALID, checked_at, expiry_at


@dataclass(frozen=True)
class AttributionDecision:
    """The resolved, public-safe attribution for one audit log entry."""

    reason: str
    actor: Any = None
    representative: Any = None
    seat_id: str | None = None
    issued_at: datetime | None = None
    expires_at: datetime | None = None
    seat_status: str | None = None
    credential_source: str | None = None
    details: Mapping[str, Any] = field(default_factory=dict)

    @property
    def authorizes_representative(self) -> bool:
        return self.reason == REASON_AUTHORIZED_REPRESENTATIVE

    @classmethod
    def from_direct_actor(cls, actor: Any) -> "AttributionDecision":
        if actor is not None and getattr(actor, "is_authenticated", False):
            return cls(reason=REASON_INDEPENDENT_REAL_NAME, actor=actor)
        return cls(reason=REASON_ANONYMOUS_OPERATOR, actor=actor)

    @classmethod
    def from_credential(
        cls, credential: SeatCredential, actor: Any = None, now: datetime | None = None
    ) -> "AttributionDecision":
        status, checked_at, expiry_at = credential.evaluate(now)
        common = {
            "actor": resolve_user(actor),
            "seat_id": str(credential.seat_id) if credential.seat_id else None,
            "issued_at": credential.issued_at,
            "expires_at": expiry_at,
            "seat_status": status,
            "credential_source": credential.source,
        }

        if status == SEAT_STATUS_EXPIRED:
            return cls(
                reason=REASON_EXPIRED_SEAT,
                representative=None,
                details={
                    "checked_at": checked_at,
                    "expired_at": expiry_at,
                    "representative_attributed": False,
                },
                **common,
            )

        if status == SEAT_STATUS_INVALID:
            return cls(
                reason=REASON_INVALID_SEAT,
                representative=None,
                details={
                    "checked_at": checked_at,
                    "representative_attributed": False,
                },
                **common,
            )

        representative = resolve_user(credential.representative)
        if representative is None:
            return cls(
                reason=REASON_SEAT_IDENTIFIED,
                representative=None,
                details={"checked_at": checked_at},
                **common,
            )

        return cls(
            reason=REASON_AUTHORIZED_REPRESENTATIVE,
            representative=representative,
            details={"checked_at": checked_at, "representative_attributed": True},
            **common,
        )

    def public_payload(self) -> dict[str, Any]:
        """Return only information that is safe to expose on a public stream."""
        payload: dict[str, Any] = {
            "reason": self.reason,
            "seat_status": self.seat_status,
            "seat_id": self.seat_id,
            "issued_at": isoformat(self.issued_at),
            "expires_at": isoformat(self.expires_at),
            "representative_attributed": self.authorizes_representative,
        }
        for key, value in self.details.items():
            if key in {"checked_at", "expired_at"}:
                payload[key] = (
                    isoformat(value) if isinstance(value, datetime) else value
                )
        return {key: value for key, value in payload.items() if value is not None}

    def log_kwargs(self, model: type | None = None) -> dict[str, Any]:
        """Return field defaults for the log entry manager."""
        field_names = None
        if model is not None and hasattr(model, "_meta"):
            field_names = {field.name for field in model._meta.get_fields()}

        def has_field(name: str) -> bool:
            return field_names is None or name in field_names

        kwargs: dict[str, Any] = {}
        if has_field("attribution_reason"):
            kwargs["attribution_reason"] = self.reason
        if has_field("seat_id"):
            kwargs["seat_id"] = self.seat_id or ""
        if has_field("representative") and self.authorizes_representative:
            kwargs["representative"] = self.representative
        if has_field("attribution_data"):
            kwargs["attribution_data"] = self.public_payload()
        return kwargs

    def apply_to_instance(self, instance: Any, *, enforce: bool = False) -> None:
        """Apply the decision to a LogEntry instance during pre_save."""
        if hasattr(instance, "attribution_reason") and (
            enforce or not instance.attribution_reason
        ):
            instance.attribution_reason = self.reason

        if hasattr(instance, "seat_id") and (enforce or not instance.seat_id):
            instance.seat_id = self.seat_id or ""

        if hasattr(instance, "representative"):
            if self.authorizes_representative:
                if enforce or getattr(instance, "representative_id", None) is None:
                    instance.representative = self.representative
            elif enforce or getattr(instance, "representative_id", None) is None:
                # An expired/invalid credential must never leave a representative
                # foreign key on the audit record.
                instance.representative = None

        if hasattr(instance, "attribution_data"):
            current = instance.attribution_data
            if not isinstance(current, dict):
                current = {}
            current["auditlog_attribution"] = self.public_payload()
            instance.attribution_data = current

        additional_data = getattr(instance, "additional_data", None)
        if isinstance(additional_data, dict):
            additional_data["auditlog_attribution"] = self.public_payload()
            instance.additional_data = additional_data


def _credential_from_mapping(source: Mapping[str, Any]) -> SeatCredential | None:
    seat_id = (
        source.get("seat_id")
        or source.get("seat_identifier")
        or source.get("seat")
        or source.get("id")
    )
    issued_at = (
        source.get("issued_at")
        or source.get("issued")
        or source.get("issued_at_timestamp")
        or source.get("created_at")
    )
    if seat_id is None and issued_at is None:
        return None

    ttl = source.get("ttl", DEFAULT_SEAT_CREDENTIAL_TTL)
    if isinstance(ttl, (int, float)) and not isinstance(ttl, bool):
        ttl = timedelta(seconds=ttl)
    if not isinstance(ttl, timedelta):
        ttl = DEFAULT_SEAT_CREDENTIAL_TTL

    return SeatCredential(
        seat_id=str(seat_id or ""),
        issued_at=coerce_datetime(issued_at) or timezone.now(),
        representative=(
            source.get("representative")
            or source.get("legal_representative")
            or source.get("representative_user")
            or source.get("representative_id")
        ),
        expires_at=(
            source.get("expires_at")
            or source.get("expiry_at")
            or source.get("valid_until")
        ),
        ttl=ttl,
        source=str(source.get("source", "mapping")),
        metadata=source,
    )


def attribution_from_source(
    source: Any = None,
    *,
    actor: Any = None,
    now: datetime | None = None,
    clock: Any = None,
) -> AttributionDecision:
    """Normalize a credential, mapping or decision into a decision."""
    evaluated_at = current_time(now, clock)

    if source is None:
        return AttributionDecision.from_direct_actor(actor)

    if isinstance(source, AttributionDecision):
        if actor is not None and source.actor is None:
            return replace(source, actor=resolve_user(actor))
        return source

    if isinstance(source, SeatCredential):
        return AttributionDecision.from_credential(
            source, actor=actor, now=evaluated_at
        )

    if isinstance(source, Mapping):
        mapping_actor = (
            source.get("actual_user")
            or source.get("actual_login")
            or source.get("login_user")
            or source.get("actor")
            or actor
        )
        credential = _credential_from_mapping(source)
        if credential is not None:
            return AttributionDecision.from_credential(
                credential, actor=mapping_actor, now=evaluated_at
            )

        representative = (
            source.get("representative")
            or source.get("legal_representative")
            or source.get("representative_user")
        )
        if representative is not None:
            return AttributionDecision(
                reason=REASON_AUTHORIZED_REPRESENTATIVE,
                actor=resolve_user(mapping_actor),
                representative=resolve_user(representative),
                seat_id=str(source.get("seat_id")) if source.get("seat_id") else None,
            )
        return AttributionDecision.from_direct_actor(mapping_actor)

    credential = SeatCredential(
        seat_id=str(getattr(source, "seat_id", getattr(source, "id", ""))),
        issued_at=getattr(source, "issued_at", timezone.now()),
        representative=getattr(source, "representative", None),
        expires_at=getattr(source, "expires_at", None),
        ttl=getattr(source, "ttl", DEFAULT_SEAT_CREDENTIAL_TTL),
        source=type(source).__name__,
    )
    return AttributionDecision.from_credential(
        credential, actor=actor, now=evaluated_at
    )


def resolve_context_attribution(
    context_data: Mapping[str, Any], *, now: datetime | None = None
) -> AttributionDecision:
    """Resolve attribution from the current top context layer."""
    clock = context_data.get("attribution_clock")
    evaluated_at = current_time(now, clock)
    source = context_data.get("attribution_source")

    if source is not None:
        return attribution_from_source(
            source, actor=context_data.get("actor"), now=evaluated_at
        )

    seat_keys = {
        "seat_id",
        "seat_credential",
        "seat_context",
        "representative",
        "issued_at",
        "expires_at",
    }
    if seat_keys.intersection(context_data):
        source_data = {
            key: context_data[key] for key in seat_keys if key in context_data
        }
        return attribution_from_source(
            source_data, actor=context_data.get("actor"), now=evaluated_at
        )

    return AttributionDecision.from_direct_actor(context_data.get("actor"))
