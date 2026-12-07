from __future__ import annotations

import collections.abc as cabc
import enum
import time
import typing as t
from dataclasses import dataclass
from datetime import date
from datetime import datetime
from datetime import time as dt_time
from datetime import timedelta
from datetime import timezone
from datetime import tzinfo

from .encoding import want_bytes
from .exc import BadPayload
from .exc import BadSignature
from .exc import EntitlementExpired
from .exc import EntitlementPolicyRejected
from .exc import EntitlementRejected
from .exc import RejectionCategory
from .serializer import _TSerialized
from .signer import Signer
from .timed import TimedSerializer

#: The reserved key that marks a ticket as a versioned entitlement rather
#: than a historical plain timed token.
_TICKET_KEY = "__itsdangerous_entitlement__"
_DATA_KEY = "data"
_FORMAT_VERSION = 1

#: A callable returning seconds since the UNIX epoch.
Clock = t.Callable[[], float]


def _coerce_clock_value(value: float | str | datetime | date, tz: tzinfo) -> float:
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            value = date.fromisoformat(value)

    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=tz)

        return value.timestamp()

    if isinstance(value, date):
        return datetime.combine(value, dt_time.min, tzinfo=tz).timestamp()

    return float(value)


class ManualClock:
    """A local fake clock for tests and deterministic replay.

    A manual clock is a regular callable, so it can be passed as the
    ``clock`` or ``sunset_clock`` of an :class:`EntitlementSerializer` or
    as the ``clock`` of a :class:`~itsdangerous.timed.TimestampSigner`.
    Nothing in the entitlement layer reads the real system clock unless a
    clock is omitted.

    .. versionadded:: 2.3
    """

    def __init__(self, now: float | str | datetime | date = 0.0):
        self._seconds = _coerce_clock_value(now, timezone.utc)

    def __call__(self) -> float:
        return self._seconds

    @property
    def now(self) -> datetime:
        return datetime.fromtimestamp(self._seconds, tz=timezone.utc)

    def set(self, now: float | str | datetime | date) -> datetime:
        self._seconds = _coerce_clock_value(now, timezone.utc)
        return self.now

    def advance(self, amount: float | timedelta) -> datetime:
        if isinstance(amount, timedelta):
            amount = amount.total_seconds()

        self._seconds += float(amount)
        return self.now


@dataclass(frozen=True)
class ValidityPolicy:
    """A numbered entitlement policy.

    A ticket records the policy that was in force when it was issued. A
    policy version is immutable: registering the same version again with
    different limits is an error, which prevents a policy change from
    silently reinterpreting older tickets.

    :param version: The policy version stamped on newly issued tickets.
    :param valid_for: Seconds after issuance during which the entitlement
        is valid. ``None`` means the validity window does not limit it.
    :param sunset_at: The full-offline date. Accepts an aware
        :class:`~datetime.datetime`, a :class:`~datetime.date` (midnight
        in the serializer's business timezone), an ISO-8601 string, or
        seconds since the UNIX epoch. ``None`` means no sunset.

    .. versionadded:: 2.3
    """

    version: int
    valid_for: int | None = None
    sunset_at: datetime | date | str | int | float | None = None

    def __post_init__(self) -> None:
        if isinstance(self.version, bool) or not isinstance(self.version, int):
            raise TypeError("policy version must be an integer")

        if self.version < 0:
            raise ValueError("policy version must not be negative")

        if self.valid_for is not None:
            if isinstance(self.valid_for, bool) or not isinstance(self.valid_for, int):
                raise TypeError("valid_for must be an integer number of seconds")

            if self.valid_for < 0:
                raise ValueError("valid_for must not be negative")


@dataclass(frozen=True)
class PolicyBounds:
    """Current acceptance bounds applied to every ticket, versioned or
    legacy, in addition to the policy pinned at issuance.

    :param min_version: Lowest policy version currently accepted.
    :param max_version: Highest policy version currently accepted.
    :param min_valid_for: Smallest pinned validity window accepted.
    :param max_valid_for: Largest pinned validity window accepted. A
        ticket with an unbounded validity window is rejected when this
        upper bound is set.

    .. versionadded:: 2.3
    """

    min_version: int | None = None
    max_version: int | None = None
    min_valid_for: int | None = None
    max_valid_for: int | None = None

    def __post_init__(self) -> None:
        if self.min_version is not None and self.max_version is not None:
            if self.min_version > self.max_version:
                raise ValueError("min_version must not exceed max_version")

        if self.min_valid_for is not None and self.max_valid_for is not None:
            if self.min_valid_for > self.max_valid_for:
                raise ValueError("min_valid_for must not exceed max_valid_for")


class AuditStatus(str, enum.Enum):
    """The detailed internal state of an entitlement check.

    Audit states distinguish a natural expiration from a full sunset,
    while :class:`~itsdangerous.exc.RejectionCategory` collapses both
    into the single caller-facing ``EXPIRED`` category.

    .. versionadded:: 2.3
    """

    VALID = "valid"
    NATURAL_EXPIRED = "natural_expired"
    SUNSET = "sunset"
    POLICY_REJECTED = "policy_rejected"
    UNSUPPORTED = "unsupported"
    INVALID = "invalid"


@dataclass(frozen=True)
class EntitlementAudit:
    """The full result of evaluating a ticket without raising.

    Callers normally use :class:`~itsdangerous.exc.RejectionCategory`,
    but operators can inspect ``status`` to tell a natural expiration
    from a sunset, or to see why a policy was rejected.

    .. versionadded:: 2.3
    """

    status: AuditStatus
    category: RejectionCategory | None = None
    legacy: bool = False
    upgraded: bool = False
    policy_version: int | None = None
    issued_at: datetime | None = None
    now: datetime | None = None
    age: int | None = None
    pinned_valid_for: int | None = None
    pinned_sunset_at: datetime | None = None
    valid_for: int | None = None
    natural_expires_at: datetime | None = None
    sunset_at: datetime | None = None
    sunset_now: datetime | None = None
    natural_expired: bool = False
    sunset_reached: bool = False
    reason: str = ""

    @property
    def valid(self) -> bool:
        """Whether the entitlement is currently valid."""
        return self.status is AuditStatus.VALID


@dataclass
class _Evaluation:
    payload: t.Any
    audit: EntitlementAudit
    error: Exception | None = None


def _require_int(value: t.Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise BadPayload(f"Malformed entitlement ticket: {name} must be an integer")

    return value


def _require_number(value: t.Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise BadPayload(f"Malformed entitlement ticket: {name} must be a number")

    return float(value)


class EntitlementSerializer(TimedSerializer[_TSerialized]):
    r"""A versioned, time-checked serializer for archive download tickets.

    This builds on :class:`~itsdangerous.timed.TimedSerializer`. The
    signer still protects the data and records the issuance timestamp,
    while this layer adds two independent time rules and pins the policy
    that was in force when the ticket was issued:

    * the **post-issuance validity window** (``valid_for`` seconds);
    * the **full sunset date** (``sunset_at``), after which every ticket
      is offline regardless of its remaining validity window.

    The two rules may use different clocks. ``clock`` drives issuance and
    the natural validity window; ``sunset_clock`` drives the full sunset
    check. Both default to the same callable and all clock reads go
    through them, so local fake clocks can replace every time source.

    A ticket records ``policy_version``, ``valid_for`` and ``sunset_at``
    at issuance. Validation uses those pinned values, tightening them
    with the current policy when the current policy is stricter. It never
    extends an old ticket, so switching to a more generous policy cannot
    make an already expired ticket valid again. Registered policy
    versions are immutable; a version whose registered values drift from
    the values embedded in a ticket is rejected.

    Historical plain tokens produced by
    :class:`~itsdangerous.timed.TimedSerializer` do not
    contain a policy snapshot. :meth:`loads` is the entry point that
    upgrades such tokens: by default it evaluates them against the
    current policy (or ``legacy_policy``). Pass ``upgrade_legacy=False``
    to reject them instead. :attr:`EntitlementAudit.legacy` and
    :attr:`EntitlementAudit.upgraded` record what happened.

    :param secret_key: The secret key, same as
        :class:`~itsdangerous.serializer.Serializer`.
    :param salt: The salt, same as :class:`~itsdangerous.serializer.Serializer`.
        It defaults to
        the base serializer salt so historical tokens can be read.
    :param policy: The current policy used for new tickets and for legacy
        upgrades.
    :param policies: Historical policies kept available by version. A
        version may only be registered once with one set of limits.
    :param bounds: Current lower/upper acceptance bounds. Bounds can be
        tightened without reissuing old tickets.
    :param clock: Clock for issuance and the natural validity window.
    :param sunset_clock: Clock for the full sunset check. Defaults to
        ``clock`` so a single fake clock controls both.
    :param business_timezone: Timezone used to interpret naive datetimes
        and plain dates given as ``sunset_at``.
    :param legacy_policy: Policy used for legacy plain tokens. Defaults
        to ``policy``.

    .. versionadded:: 2.3
    """

    def __init__(
        self,
        secret_key: str | bytes | cabc.Iterable[str] | cabc.Iterable[bytes],
        salt: str | bytes | None = b"itsdangerous",
        serializer: t.Any | None = None,
        serializer_kwargs: dict[str, t.Any] | None = None,
        signer: type[Signer] | None = None,
        signer_kwargs: dict[str, t.Any] | None = None,
        fallback_signers: list[
            dict[str, t.Any] | tuple[type[Signer], dict[str, t.Any]] | type[Signer]
        ]
        | None = None,
        *,
        policy: ValidityPolicy | None = None,
        policies: cabc.Iterable[ValidityPolicy] | None = None,
        bounds: PolicyBounds | None = None,
        clock: Clock | None = None,
        sunset_clock: Clock | None = None,
        business_timezone: tzinfo = timezone.utc,
        legacy_policy: ValidityPolicy | None = None,
    ):
        merged_signer_kwargs = dict(signer_kwargs or {})

        if clock is not None:
            merged_signer_kwargs["clock"] = clock

        self.age_clock: Clock = clock or merged_signer_kwargs.get("clock") or time.time
        self.sunset_clock: Clock = sunset_clock or self.age_clock
        self.business_timezone = business_timezone
        self.policy = policy
        self.legacy_policy = legacy_policy
        self.bounds = bounds or PolicyBounds()
        self.policies: dict[int, ValidityPolicy] = {}

        for historical in policies or ():
            self._register_policy(historical)

        if policy is not None:
            self._register_policy(policy)

        if legacy_policy is not None:
            self._register_policy(legacy_policy)

        super().__init__(
            secret_key,
            salt,
            serializer,
            serializer_kwargs,
            signer,
            merged_signer_kwargs,
            fallback_signers,
        )

    def _sunset_epoch(
        self, value: datetime | date | str | int | float | None
    ) -> float | None:
        if value is None:
            return None

        if isinstance(value, str):
            try:
                value = datetime.fromisoformat(value)
            except ValueError:
                value = date.fromisoformat(value)

        return _coerce_clock_value(value, self.business_timezone)

    def _policy_key(self, policy: ValidityPolicy) -> tuple[int | None, float | None]:
        return policy.valid_for, self._sunset_epoch(policy.sunset_at)

    def _register_policy(self, policy: ValidityPolicy) -> None:
        existing = self.policies.get(policy.version)

        if existing is None:
            self.policies[policy.version] = policy
            return

        if self._policy_key(existing) != self._policy_key(policy):
            raise ValueError(
                f"Policy version {policy.version} is already registered with"
                " different limits"
            )

    def _pinned_policy(
        self, version: int, valid_for: int | None, sunset_at: float | None
    ) -> ValidityPolicy | None:
        registered = self.policies.get(version)

        if registered is None:
            return ValidityPolicy(
                version=version, valid_for=valid_for, sunset_at=sunset_at
            )

        if (registered.valid_for, self._sunset_epoch(registered.sunset_at)) != (
            valid_for,
            sunset_at,
        ):
            # A version is immutable. If its registered limits no longer
            # match the snapshot embedded in the ticket, reject instead of
            # quietly reinterpreting the ticket with the new limits.
            return None

        return registered

    def _check_bounds(self, policy: ValidityPolicy) -> str | None:
        bounds = self.bounds

        if bounds.min_version is not None and policy.version < bounds.min_version:
            return "policy version is below the current lower bound"

        if bounds.max_version is not None and policy.version > bounds.max_version:
            return "policy version is above the current upper bound"

        if bounds.max_valid_for is not None and (
            policy.valid_for is None or policy.valid_for > bounds.max_valid_for
        ):
            return "validity window exceeds the current upper bound"

        if (
            bounds.min_valid_for is not None
            and policy.valid_for is not None
            and policy.valid_for < bounds.min_valid_for
        ):
            return "validity window is below the current lower bound"

        return None

    def _tighten(self, pinned: ValidityPolicy) -> tuple[int | None, float | None]:
        """Combine the pinned window with the current policy.

        The current policy can only shorten the window or move the sunset
        earlier. It can never extend an already issued ticket.
        """
        valid_for = pinned.valid_for
        sunset = self._sunset_epoch(pinned.sunset_at)
        current = self.policy

        if current is not None:
            if current.valid_for is not None:
                if valid_for is None:
                    valid_for = current.valid_for
                else:
                    valid_for = min(valid_for, current.valid_for)

            current_sunset = self._sunset_epoch(current.sunset_at)

            if current_sunset is not None:
                if sunset is None:
                    sunset = current_sunset
                else:
                    sunset = min(sunset, current_sunset)

        return valid_for, sunset

    def dumps(
        self,
        obj: t.Any,
        salt: str | bytes | None = None,
        *,
        policy: ValidityPolicy | None = None,
    ) -> _TSerialized:
        """Issue a versioned entitlement ticket.

        The ticket records the issuing policy's version, validity window,
        and sunset. ``policy`` may override the serializer's current
        policy for this ticket, for example when reissuing under a known
        historical version.
        """
        issuing = policy or self.policy

        if issuing is None:
            raise ValueError("A policy is required to issue an entitlement ticket")

        self._register_policy(issuing)

        envelope = {
            _TICKET_KEY: {
                "format": _FORMAT_VERSION,
                "policy_version": issuing.version,
                "valid_for": issuing.valid_for,
                "sunset_at": self._sunset_epoch(issuing.sunset_at),
            },
            _DATA_KEY: obj,
        }

        return super().dumps(envelope, salt=salt)

    def _evaluate(
        self,
        s: str | bytes,
        salt: str | bytes | None,
        *,
        max_age: int | None,
        upgrade_legacy: bool,
    ) -> _Evaluation:
        s = want_bytes(s)
        last_error: BadSignature | None = None
        unsigned: tuple[bytes, datetime] | None = None

        for signer in self.iter_unsigners(salt):
            try:
                unsigned = signer.unsign(s, max_age=None, return_timestamp=True)
            except BadSignature as err:
                last_error = err
                continue

            break

        if unsigned is None:
            return _Evaluation(
                None,
                EntitlementAudit(
                    status=AuditStatus.INVALID,
                    category=RejectionCategory.INVALID,
                    reason=str(last_error) if last_error else "invalid signature",
                ),
                last_error,
            )

        base64d, issued_at = unsigned
        issued_seconds = int(issued_at.timestamp())

        try:
            loaded = self.load_payload(base64d)
        except BadPayload as err:
            return _Evaluation(
                None,
                EntitlementAudit(
                    status=AuditStatus.INVALID,
                    category=RejectionCategory.INVALID,
                    issued_at=issued_at,
                    reason=str(err),
                ),
                err,
            )

        meta: dict[str, t.Any] | None = None
        payload: t.Any = loaded

        if isinstance(loaded, dict) and _TICKET_KEY in loaded:
            candidate = loaded.get(_TICKET_KEY)

            if not isinstance(candidate, dict):
                error = BadPayload("Malformed entitlement ticket: missing metadata")
                return _Evaluation(
                    None,
                    EntitlementAudit(
                        status=AuditStatus.INVALID,
                        category=RejectionCategory.INVALID,
                        issued_at=issued_at,
                        reason=str(error),
                    ),
                    error,
                )

            if _DATA_KEY not in loaded:
                error = BadPayload("Malformed entitlement ticket: missing data")
                return _Evaluation(
                    None,
                    EntitlementAudit(
                        status=AuditStatus.INVALID,
                        category=RejectionCategory.INVALID,
                        issued_at=issued_at,
                        reason=str(error),
                    ),
                    error,
                )

            payload = loaded.get(_DATA_KEY)
            meta = candidate

        legacy = meta is None
        upgraded = False

        if legacy:
            if not upgrade_legacy:
                return _Evaluation(
                    payload,
                    EntitlementAudit(
                        status=AuditStatus.POLICY_REJECTED,
                        category=RejectionCategory.POLICY,
                        legacy=True,
                        issued_at=issued_at,
                        reason="legacy token was not upgraded",
                    ),
                )

            pinned = self.legacy_policy or self.policy

            if pinned is None:
                return _Evaluation(
                    payload,
                    EntitlementAudit(
                        status=AuditStatus.POLICY_REJECTED,
                        category=RejectionCategory.POLICY,
                        legacy=True,
                        issued_at=issued_at,
                        reason="no policy is available for a legacy token",
                    ),
                )

            upgraded = True
        else:
            assert meta is not None

            try:
                ticket_format = _require_int(meta.get("format"), "format")
                version = _require_int(meta.get("policy_version"), "policy_version")
                valid_for = meta.get("valid_for")

                if valid_for is not None:
                    valid_for = _require_int(valid_for, "valid_for")

                sunset_at = meta.get("sunset_at")

                if sunset_at is not None:
                    sunset_at = _require_number(sunset_at, "sunset_at")
            except BadPayload as err:
                return _Evaluation(
                    payload,
                    EntitlementAudit(
                        status=AuditStatus.INVALID,
                        category=RejectionCategory.INVALID,
                        issued_at=issued_at,
                        reason=str(err),
                    ),
                    err,
                )

            if ticket_format != _FORMAT_VERSION:
                return _Evaluation(
                    payload,
                    EntitlementAudit(
                        status=AuditStatus.UNSUPPORTED,
                        category=RejectionCategory.POLICY,
                        policy_version=version,
                        issued_at=issued_at,
                        reason=f"unsupported ticket format {ticket_format}",
                    ),
                )

            pinned = self._pinned_policy(version, valid_for, sunset_at)

            if pinned is None:
                return _Evaluation(
                    payload,
                    EntitlementAudit(
                        status=AuditStatus.POLICY_REJECTED,
                        category=RejectionCategory.POLICY,
                        policy_version=version,
                        issued_at=issued_at,
                        reason="policy snapshot does not match registered version",
                    ),
                )

        assert pinned is not None
        bound_error = self._check_bounds(pinned)

        if bound_error is not None:
            return _Evaluation(
                payload,
                EntitlementAudit(
                    status=AuditStatus.POLICY_REJECTED,
                    category=RejectionCategory.POLICY,
                    legacy=legacy,
                    upgraded=upgraded,
                    policy_version=pinned.version,
                    issued_at=issued_at,
                    reason=bound_error,
                ),
            )

        valid_for, sunset_at = self._tighten(pinned)
        pinned_sunset_epoch = self._sunset_epoch(pinned.sunset_at)
        now_seconds = float(self.age_clock())
        sunset_seconds = float(self.sunset_clock())
        age = int(now_seconds) - issued_seconds
        effective_limit = valid_for

        if max_age is not None:
            if effective_limit is None:
                effective_limit = max_age
            else:
                effective_limit = min(effective_limit, max_age)

        natural_expired = age < 0
        reason = "issued in the future" if age < 0 else ""

        if effective_limit is not None and age > effective_limit:
            natural_expired = True
            reason = "validity window exhausted"

        sunset_reached = sunset_at is not None and sunset_seconds >= sunset_at

        if sunset_reached:
            status = AuditStatus.SUNSET
            category: RejectionCategory | None = RejectionCategory.EXPIRED
            reason = "full sunset reached"
        elif natural_expired:
            status = AuditStatus.NATURAL_EXPIRED
            category = RejectionCategory.EXPIRED
        else:
            status = AuditStatus.VALID
            category = None
            reason = "ok"

        natural_expires_at = None

        if effective_limit is not None:
            natural_expires_at = issued_at + timedelta(seconds=effective_limit)

        return _Evaluation(
            payload,
            EntitlementAudit(
                status=status,
                category=category,
                legacy=legacy,
                upgraded=upgraded,
                policy_version=pinned.version,
                issued_at=issued_at,
                now=datetime.fromtimestamp(now_seconds, tz=timezone.utc),
                age=age,
                pinned_valid_for=pinned.valid_for,
                pinned_sunset_at=(
                    datetime.fromtimestamp(pinned_sunset_epoch, tz=timezone.utc)
                    if pinned_sunset_epoch is not None
                    else None
                ),
                valid_for=effective_limit,
                natural_expires_at=natural_expires_at,
                sunset_at=(
                    datetime.fromtimestamp(sunset_at, tz=timezone.utc)
                    if sunset_at is not None
                    else None
                ),
                sunset_now=datetime.fromtimestamp(sunset_seconds, tz=timezone.utc),
                natural_expired=natural_expired,
                sunset_reached=sunset_reached,
                reason=reason,
            ),
        )

    def _raise_if_rejected(self, evaluation: _Evaluation) -> None:
        audit = evaluation.audit

        if audit.valid:
            return

        if evaluation.error is not None:
            raise evaluation.error

        if audit.category is RejectionCategory.EXPIRED:
            raise EntitlementExpired(
                payload=evaluation.payload,
                date_signed=audit.issued_at,
            )

        if audit.category is RejectionCategory.POLICY:
            raise EntitlementPolicyRejected(
                payload=evaluation.payload,
                date_signed=audit.issued_at,
            )

        raise EntitlementRejected(
            "Entitlement rejected",
            evaluation.payload,
            category=RejectionCategory.INVALID,
            date_signed=audit.issued_at,
        )

    def loads(  # type: ignore[override]
        self,
        s: str | bytes,
        max_age: int | None = None,
        return_timestamp: bool = False,
        salt: str | bytes | None = None,
        *,
        upgrade_legacy: bool = True,
    ) -> t.Any:
        """Load and fully evaluate a ticket.

        This is the entry point that upgrades historical plain timed
        tokens to versioned evaluation. Versioned tickets are checked
        against their pinned policy and the current bounds. Legacy tokens
        are checked against the current policy (or ``legacy_policy``)
        when ``upgrade_legacy`` is true, and rejected otherwise.
        """
        evaluation = self._evaluate(
            s, salt, max_age=max_age, upgrade_legacy=upgrade_legacy
        )
        self._raise_if_rejected(evaluation)

        if return_timestamp:
            return evaluation.payload, evaluation.audit.issued_at

        return evaluation.payload

    def audit(
        self,
        s: str | bytes,
        max_age: int | None = None,
        salt: str | bytes | None = None,
        *,
        upgrade_legacy: bool = True,
    ) -> EntitlementAudit:
        """Evaluate a ticket and return the full audit record.

        Unlike :meth:`loads`, this never raises for an entitlement
        rejection, so it is safe to use in audit and observability code.
        A natural expiration and a full sunset remain distinct through
        ``status``, ``natural_expired`` and ``sunset_reached``.
        """
        return self._evaluate(
            s, salt, max_age=max_age, upgrade_legacy=upgrade_legacy
        ).audit

    def loads_unsafe(  # type: ignore[override]
        self,
        s: str | bytes,
        max_age: int | None = None,
        salt: str | bytes | None = None,
        *,
        upgrade_legacy: bool = True,
    ) -> tuple[bool, t.Any]:
        """Like :meth:`loads`, but return ``(valid, payload)`` and never
        raise for entitlement rejections. Signature and payload errors
        still return the recovered payload when possible.
        """
        evaluation = self._evaluate(
            s, salt, max_age=max_age, upgrade_legacy=upgrade_legacy
        )
        return evaluation.audit.valid, evaluation.payload


#: Alias emphasizing that this serializer performs versioned timed checks.
VersionedTimedSerializer = EntitlementSerializer
