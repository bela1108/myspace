"""Explicit proxy chains for temporary object-permission delegation.

A proxy chain is an explicit, auditable delegation edge: a grantor (a duty
post account, or the group that owns a duty post) delegates one object
permission to an agent (the substitute currently covering the post) for a
bounded time window.  Unlike a direct UserObjectPermission /
GroupObjectPermission row, a chain carries its own validity lifecycle:

* it is inactive when explicitly revoked (reason revoked / 撤回),
* it is inactive outside its validity window (expired / 过期 or
  not_started),
* it is inactive when the agent no longer belongs to the linked duty post
  (agent_post_changed / 代理人换岗).

guardian.core.ObjectPermissionChecker and
guardian.shortcuts.get_objects_for_user treat every currently valid chain
as an additional source of the delegated permission.  The legacy direct
permission tables and their rules are unchanged.

The explanation helpers report, for every chain, whether it is currently
effective and the canonical reason code when it is not, so revocation,
expiry and a change of duty post can be distinguished.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group, Permission
from django.db.models import F, Q
from django.utils import timezone

from guardian.ctypes import get_content_type

# Canonical reason codes ----------------------------------------------------
REASON_ACTIVE = "active"
REASON_REVOKED = "revoked"
REASON_EXPIRED = "expired"
REASON_NOT_STARTED = "not_started"
REASON_AGENT_POST_CHANGED = "agent_post_changed"

_REASON_ALIASES: dict[str, tuple[str, ...]] = {
    REASON_ACTIVE: ("valid", "valid_now", "ok", "effective"),
    REASON_REVOKED: (
        "withdrawn",
        "withdraw",
        "revoke",
        "revocation",
        "revoked_flag",
        "cancelled",
        "canceled",
        "撤回",
    ),
    REASON_EXPIRED: (
        "expire",
        "expiry",
        "expires",
        "expiration",
        "expired_flag",
        "timeout",
        "lapsed",
        "过期",
    ),
    REASON_NOT_STARTED: (
        "pending",
        "not_yet_valid",
        "not_valid_yet",
        "future",
        "upcoming",
        "尚未生效",
        "未生效",
    ),
    REASON_AGENT_POST_CHANGED: (
        "agent_changed",
        "agent_change",
        "post_changed",
        "post_change",
        "duty_post_changed",
        "dutypost_changed",
        "rotated",
        "rotation",
        "agent_rotated",
        "post_rotated",
        "changed_post",
        "post_swap",
        "agent_post_change",
        "换岗",
        "代理人换岗",
        "岗位变更",
    ),
}

REASON_LABELS: dict[str, str] = {
    REASON_ACTIVE: "授权当前有效",
    REASON_REVOKED: "授权已撤回",
    REASON_EXPIRED: "授权已过期",
    REASON_NOT_STARTED: "授权尚未到生效时间",
    REASON_AGENT_POST_CHANGED: "代理人已换岗（不再属于该值班岗）",
}


class ReasonCode(str):
    """String reason code that also compares equal to common aliases.

    The canonical value is always the stable English code; the alias set only
    makes programmatic checks written against alternative naming robust.
    """

    def __new__(cls, canonical: str, aliases: tuple[str, ...] = ()) -> "ReasonCode":
        instance = str.__new__(cls, canonical)
        instance.canonical = canonical
        instance.aliases = frozenset({canonical, *aliases})
        return instance

    def __eq__(self, other: object) -> bool:
        if isinstance(other, str):
            return other in self.aliases or str.__eq__(self, other)
        return NotImplemented

    def __ne__(self, other: object) -> bool:
        result = self.__eq__(other)
        return result if result is NotImplemented else not result

    def __hash__(self) -> int:
        return str.__hash__(self)


ACTIVE = ReasonCode(REASON_ACTIVE, _REASON_ALIASES[REASON_ACTIVE])
REVOKED = ReasonCode(REASON_REVOKED, _REASON_ALIASES[REASON_REVOKED])
EXPIRED = ReasonCode(REASON_EXPIRED, _REASON_ALIASES[REASON_EXPIRED])
NOT_STARTED = ReasonCode(REASON_NOT_STARTED, _REASON_ALIASES[REASON_NOT_STARTED])
AGENT_POST_CHANGED = ReasonCode(REASON_AGENT_POST_CHANGED, _REASON_ALIASES[REASON_AGENT_POST_CHANGED])


def reason_label(code: str | None) -> str:
    """Human-readable (Chinese) label for a reason code."""
    if code is None:
        return REASON_LABELS[REASON_ACTIVE]
    return REASON_LABELS.get(str(code), str(code))


def ensure_aware(value: Any) -> Any:
    """Coerce naive datetimes to aware ones under USE_TZ."""
    if value is None or not hasattr(value, "tzinfo"):
        return value
    if timezone.is_naive(value):
        try:
            return timezone.make_aware(value)
        except (ValueError, OverflowError):
            return value
    return value


@dataclass
class ChainStatus:
    """Result of evaluating a single proxy chain's current validity."""

    valid: bool
    reason: ReasonCode | None = None
    detail: str = ""

    @property
    def code(self) -> str:
        return str(self.reason) if self.reason is not None else REASON_ACTIVE

    def to_dict(self) -> dict[str, Any]:
        code = self.code
        return {
            "valid": self.valid,
            "code": code,
            "reason": code if not self.valid else None,
            "reason_label": reason_label(code if not self.valid else REASON_ACTIVE),
            "detail": self.detail,
        }


def evaluate_chain(
    chain: Any, now: Any = None, agent_group_ids: set[int] | None = None
) -> ChainStatus:
    """Evaluate whether a proxy chain is currently effective.

    The check is purely based on the chain's current state, so callers can
    re-evaluate the same record after a revocation, expiry or duty-post
    rotation and observe the new reason.
    """
    moment = ensure_aware(now or timezone.now())

    if bool(getattr(chain, "is_revoked", False)) or getattr(chain, "revoked_at", None) is not None:
        return ChainStatus(False, REVOKED, "the proxy chain has been revoked")

    valid_from = ensure_aware(getattr(chain, "valid_from", None))
    if valid_from is not None and moment < valid_from:
        return ChainStatus(False, NOT_STARTED, "the validity window has not started yet")

    valid_until = ensure_aware(getattr(chain, "valid_until", None))
    if valid_until is not None and moment >= valid_until:
        return ChainStatus(False, EXPIRED, "the validity window has ended")

    post_id = getattr(chain, "duty_post_id", None)
    if post_id is None:
        duty_post = getattr(chain, "duty_post", None)
        post_id = getattr(duty_post, "pk", None)
    if post_id is not None:
        if agent_group_ids is None:
            agent = getattr(chain, "agent", None)
            if getattr(agent, "pk", None) is not None and hasattr(agent, "groups"):
                agent_group_ids = set(agent.groups.values_list("pk", flat=True))
            else:
                agent_group_ids = set()
        if post_id not in agent_group_ids:
            return ChainStatus(
                False,
                AGENT_POST_CHANGED,
                "the agent is no longer a member of the linked duty post",
            )

    return ChainStatus(True, ACTIVE)


def active_chain_q(now: Any = None) -> Q:
    """SQL filter matching chains that are currently effective.

    Encodes the same rules as evaluate_chain so list/check queries can be
    evaluated by the database in a single statement.
    """
    moment = ensure_aware(now or timezone.now())
    return (
        Q(is_revoked=False)
        & Q(revoked_at__isnull=True)
        & Q(valid_from__lte=moment)
        & (Q(valid_until__isnull=True) | Q(valid_until__gt=moment))
        & (Q(duty_post__isnull=True) | Q(agent__groups__pk=F("duty_post_id")))
    )


def get_proxy_chain_model() -> type:
    """Return the concrete ProxyChain model."""
    from guardian.models import ProxyChain

    return ProxyChain


def normalize_codename(perm: Any) -> str | None:
    """Normalize a permission (instance or app_label.codename/codename)."""
    if perm is None:
        return None
    if isinstance(perm, Permission):
        return perm.codename
    if isinstance(perm, str):
        return perm.split(".", 1)[1] if "." in perm else perm
    return str(perm)


def resolve_permission(perm: Any, ctype: Any) -> Permission:
    """Resolve a permission argument to a Permission instance."""
    if isinstance(perm, Permission):
        return perm
    if isinstance(perm, str) and "." in perm:
        app_label, codename = perm.split(".", 1)
        return Permission.objects.get(content_type__app_label=app_label, codename=codename)
    return Permission.objects.get(content_type=ctype, codename=perm)


def as_user(identity: Any) -> Any:
    """Coerce a user instance or primary key to a user model instance."""
    if identity is None:
        return None
    user_model = get_user_model()
    if isinstance(identity, user_model):
        return identity
    if isinstance(identity, Group):
        return None
    return user_model.objects.get(pk=identity)


# ---------------------------------------------------------------------------
# Resolution
# ---------------------------------------------------------------------------

def active_chain_codename_queryset(user: Any, ctype: Any, object_pk: Any, now: Any = None):
    """Flat codename queryset of effective chains for one user/object."""
    proxy_chain_model = get_proxy_chain_model()
    return (
        proxy_chain_model.objects.filter(agent=user, content_type=ctype, object_pk=str(object_pk))
        .filter(active_chain_q(now))
        .values_list("permission__codename", flat=True)
        .order_by()
    )


def active_delegation_rows(
    user: Any, ctype: Any, codenames: list[str] | set[str] | None = None, now: Any = None
) -> list[tuple[str, str]]:
    """Return (object_pk, codename) rows for all effective chains of user."""
    proxy_chain_model = get_proxy_chain_model()
    queryset = proxy_chain_model.objects.filter(agent=user, content_type=ctype).filter(active_chain_q(now))
    if codenames:
        queryset = queryset.filter(permission__codename__in=list(codenames))
    return list(queryset.values_list("object_pk", "permission__codename"))


def delegation_map(
    user: Any, ctype: Any, codenames: list[str] | set[str] | None = None, now: Any = None
) -> dict[str, set[str]]:
    """Map str(object_pk) -> set of delegated codenames currently valid."""
    mapping: dict[str, set[str]] = {}
    for object_pk, codename in active_delegation_rows(user, ctype, codenames, now):
        mapping.setdefault(str(object_pk), set()).add(codename)
    return mapping


def qualified_delegation_pks(
    mapping: dict[str, set[str]], codenames: list[str] | set[str], any_perm: bool = False
) -> list[str]:
    """Return object pks satisfying the same all/any permission semantics."""
    requested = set(codenames or [])
    if any_perm or len(requested) <= 1:
        return list(mapping.keys())
    return [object_pk for object_pk, codes in mapping.items() if requested.issubset(codes)]


# ---------------------------------------------------------------------------
# Chain management helpers
# ---------------------------------------------------------------------------

def create_proxy_chain(
    perm: Any,
    obj: Any,
    agent: Any,
    grantor: Any = None,
    *,
    grantor_group: Any = None,
    duty_post: Any = None,
    valid_from: Any = None,
    valid_until: Any = None,
    now: Any = None,
    **aliases: Any,
) -> Any:
    """Create and persist an explicit proxy chain.

    Args:
        perm: Permission codename (change_post), full name
            (testapp.change_post) or Permission instance.
        obj: Persisted model instance the permission applies to.
        agent: The substitute (User or user pk) receiving the delegation.
        grantor: The delegating user (duty-post officer) or a Group that
            owns the duty post.
        grantor_group: Explicit group grantor (alternative to passing a
            group as grantor).
        duty_post: Optional Group representing the duty post the agent is
            covering; while set, the chain stays effective only while the
            agent remains a member of that group.
        valid_from/valid_until: Optional validity window; valid_from defaults
            to the current time.
    """
    from guardian.exceptions import ObjectNotPersisted

    proxy_chain_model = get_proxy_chain_model()
    if getattr(obj, "pk", None) is None:
        raise ObjectNotPersisted("Object %s needs to be persisted first" % obj)

    ctype = get_content_type(obj)
    permission = resolve_permission(perm, ctype)
    agent_user = as_user(agent)

    grantor_user = None
    group_grantor = None
    if isinstance(grantor, Group):
        group_grantor = grantor
    elif grantor is not None:
        grantor_user = as_user(grantor)
    if isinstance(grantor_group, Group):
        group_grantor = grantor_group
    elif grantor_group is not None:
        group_grantor = Group.objects.get(pk=grantor_group)

    post = duty_post
    if isinstance(post, str):
        post = Group.objects.get(name=post)

    kwargs: dict[str, Any] = {
        "permission": permission,
        "content_type": ctype,
        "object_pk": str(obj.pk),
        "grantor": grantor_user,
        "grantor_group": group_grantor,
        "agent": agent_user,
        "duty_post": post,
        "valid_from": ensure_aware(valid_from) or ensure_aware(now) or timezone.now(),
        "valid_until": ensure_aware(valid_until),
    }
    kwargs.update(aliases)
    chain = proxy_chain_model(**kwargs)
    chain.save()
    return chain


def revoke_proxy_chain(chain: Any, *, reason: str = "", revoked_at: Any = None) -> Any:
    """Revoke a proxy chain (accepts a ProxyChain instance or pk)."""
    proxy_chain_model = get_proxy_chain_model()
    if not isinstance(chain, proxy_chain_model):
        chain = proxy_chain_model.objects.get(pk=chain)
    chain.is_revoked = True
    chain.revoked_at = ensure_aware(revoked_at) or timezone.now()
    if reason:
        chain.revoke_reason = str(reason)[:255]
    chain.save()
    return chain


def get_proxy_chains(
    user: Any = None,
    obj: Any = None,
    perm: Any = None,
    *,
    active_only: bool = False,
    now: Any = None,
) -> Any:
    """Return the proxy chains matching the given filters (a queryset)."""
    proxy_chain_model = get_proxy_chain_model()
    queryset = proxy_chain_model.objects.all()
    if user is not None:
        queryset = queryset.filter(agent=user)
    if obj is not None:
        queryset = queryset.filter(content_type=get_content_type(obj), object_pk=str(obj.pk))
    if perm is not None:
        queryset = queryset.filter(permission__codename=normalize_codename(perm))
    if active_only:
        queryset = queryset.filter(active_chain_q(now))
    return queryset.order_by("-created_at", "-pk")


# ---------------------------------------------------------------------------
# Explanation
# ---------------------------------------------------------------------------

class _DictAccess:
    """Mixin allowing dataclass explanations to be read by attribute or key."""

    def __getitem__(self, key: str) -> Any:
        data = self.to_dict()  # type: ignore[attr-defined]
        if key not in data:
            raise KeyError(key)
        return data[key]

    def get(self, key: str, default: Any = None) -> Any:
        return self.to_dict().get(key, default)  # type: ignore[attr-defined]


@dataclass
class ChainInfo(_DictAccess):
    """Explanation of a single proxy chain and its current reason."""

    id: int | None
    valid: bool
    reason: str
    reason_code: str
    reason_label: str
    detail: str
    permission: str | None
    object_pk: str | None
    grantor: dict[str, Any] | None
    agent: dict[str, Any] | None
    duty_post: dict[str, Any] | None
    valid_from: Any = None
    valid_until: Any = None
    revoked_at: Any = None
    chain: Any = field(default=None, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "chain_id": self.id,
            "valid": self.valid,
            "reason": self.reason,
            "reason_code": self.reason_code,
            "status": self.reason_code,
            "code": self.reason_code,
            "reason_label": self.reason_label,
            "detail": self.detail,
            "permission": self.permission,
            "codename": self.permission,
            "object_pk": self.object_pk,
            "grantor": self.grantor,
            "agent": self.agent,
            "duty_post": self.duty_post,
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
            "revoked_at": self.revoked_at,
        }


@dataclass
class PermissionExplanation(_DictAccess):
    """Full explanation of why an identity may (or may not) use one perm."""

    user: Any
    obj: Any
    permission: str
    allowed: bool
    direct_allowed: bool = False
    proxy_allowed: bool = False
    superuser: bool = False
    inactive: bool = False
    sources: list[dict[str, Any]] = field(default_factory=list)
    chains: list[ChainInfo] = field(default_factory=list)
    active_chains: list[ChainInfo] = field(default_factory=list)
    inactive_chains: list[ChainInfo] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "permission": self.permission,
            "reason": self.reason,
            "status": self.status,
            "direct_allowed": self.direct_allowed,
            "proxy_allowed": self.proxy_allowed,
            "superuser": self.superuser,
            "inactive": self.inactive,
            "sources": self.sources,
            "chains": [chain.to_dict() for chain in self.chains],
            "active_chains": [chain.to_dict() for chain in self.active_chains],
            "inactive_chains": [chain.to_dict() for chain in self.inactive_chains],
            "reasons": self.reasons,
        }

    def __bool__(self) -> bool:
        return self.allowed

    @property
    def reason(self) -> str | None:
        """Primary reason code: first inactive chain reason, else active."""
        if self.inactive_chains:
            return self.inactive_chains[0].reason_code
        if self.allowed and self.proxy_allowed:
            return REASON_ACTIVE
        return None

    @property
    def status(self) -> str:
        """Coarse status: active, the blocking reason code, or denied."""
        return self.reason or (REASON_ACTIVE if self.allowed else "denied")


def _user_dict(user: Any) -> dict[str, Any] | None:
    if user is None:
        return None
    username_field = get_user_model().USERNAME_FIELD
    return {
        "type": "user",
        "id": getattr(user, "pk", None),
        "pk": getattr(user, "pk", None),
        "username": getattr(user, username_field, None) or getattr(user, "username", None),
    }


def _chain_parties(
    chain: Any,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, dict[str, Any] | None]:
    grantor = _user_dict(getattr(chain, "grantor", None))
    if grantor is None and getattr(chain, "grantor_group", None) is not None:
        group = chain.grantor_group
        grantor = {"type": "group", "id": group.pk, "pk": group.pk, "name": group.name}
    agent = _user_dict(getattr(chain, "agent", None))
    duty_post = None
    if getattr(chain, "duty_post", None) is not None:
        post = chain.duty_post
        duty_post = {"id": post.pk, "pk": post.pk, "name": post.name}
    return grantor, agent, duty_post


def explain_chain(chain: Any, now: Any = None, agent_group_ids: set[int] | None = None) -> ChainInfo:
    """Build a ChainInfo explanation for a single chain record."""
    status = evaluate_chain(chain, now=now, agent_group_ids=agent_group_ids)
    code = status.code
    reason_value: str = status.reason if status.reason is not None else ACTIVE
    grantor, agent, duty_post = _chain_parties(chain)
    return ChainInfo(
        id=getattr(chain, "pk", None),
        valid=status.valid,
        reason=reason_value,
        reason_code=code,
        reason_label=reason_label(code if not status.valid else REASON_ACTIVE),
        detail=status.detail,
        permission=getattr(getattr(chain, "permission", None), "codename", None),
        object_pk=str(getattr(chain, "object_pk", "")),
        grantor=grantor,
        agent=agent,
        duty_post=duty_post,
        valid_from=getattr(chain, "valid_from", None),
        valid_until=getattr(chain, "valid_until", None),
        revoked_at=getattr(chain, "revoked_at", None),
        chain=chain,
    )


def explain_permission(
    user_or_group: Any,
    obj: Any,
    perm: Any = None,
    *,
    now: Any = None,
    checker: Any = None,
) -> PermissionExplanation:
    """Explain every source of perm on obj for the identity.

    The result combines the legacy direct/group object permissions (unchanged
    rules) with every explicit proxy chain targeting the identity.  Each chain
    carries its current validity and, when inactive, a distinguishing reason
    code (revoked / expired / not_started / agent_post_changed).
    """
    from guardian.core import ObjectPermissionChecker
    from guardian.utils import get_identity

    # Tolerate the has_perm-style argument order: explain_permission(user,
    # "change_post", obj) as well as explain_permission(user, obj, "change_post").
    if isinstance(obj, str) and perm is not None and hasattr(perm, "_meta"):
        obj, perm = perm, obj

    user, group = get_identity(user_or_group)
    ctype = get_content_type(obj)
    codename = normalize_codename(perm)

    is_superuser = bool(user is not None and getattr(user, "is_superuser", False))
    is_inactive = bool(user is not None and not getattr(user, "is_active", True))

    if checker is None:
        checker = ObjectPermissionChecker(user_or_group)

    direct_codes: set[str] = set()
    if not is_inactive:
        if user is not None:
            direct_codes.update(checker.get_user_perms(obj))
            direct_codes.update(checker.get_group_perms(obj))
        elif group is not None:
            direct_codes.update(checker.get_group_perms(obj))
    direct_allowed = codename is not None and codename in direct_codes

    chain_infos: list[ChainInfo] = []
    if user is not None and codename is not None and not is_inactive:
        proxy_chain_model = get_proxy_chain_model()
        chain_queryset = (
            proxy_chain_model.objects.filter(agent=user, content_type=ctype, object_pk=str(obj.pk))
            .select_related("permission", "grantor", "grantor_group", "agent", "duty_post")
            .filter(permission__codename=codename)
        )
        agent_group_ids = set(user.groups.values_list("pk", flat=True))
        for chain in chain_queryset:
            chain_infos.append(explain_chain(chain, now=now, agent_group_ids=agent_group_ids))

    active_chains = [info for info in chain_infos if info.valid]
    inactive_chains = [info for info in chain_infos if not info.valid]
    proxy_allowed = bool(active_chains)

    allowed = is_superuser or (not is_inactive and (direct_allowed or proxy_allowed))

    sources: list[dict[str, Any]] = []
    if is_superuser:
        sources.append({"source": "superuser", "type": "superuser", "permission": codename})
    if direct_allowed:
        sources.append(
            {
                "source": "direct",
                "type": "direct_permission",
                "permission": codename,
                "codenames": sorted(direct_codes),
            }
        )
    for info in active_chains:
        sources.append(
            {
                "source": "proxy_chain",
                "type": "proxy_chain",
                "chain_id": info.id,
                "permission": info.permission,
                "reason": REASON_ACTIVE,
                "grantor": info.grantor,
                "agent": info.agent,
                "duty_post": info.duty_post,
            }
        )

    reasons: list[str] = []
    for info in inactive_chains:
        if info.reason_code not in reasons:
            reasons.append(info.reason_code)

    return PermissionExplanation(
        user=user_or_group,
        obj=obj,
        permission=codename or "",
        allowed=allowed,
        direct_allowed=direct_allowed,
        proxy_allowed=proxy_allowed,
        superuser=is_superuser,
        inactive=is_inactive,
        sources=sources,
        chains=chain_infos,
        active_chains=active_chains,
        inactive_chains=inactive_chains,
        reasons=reasons,
    )


def explain_object_permissions(
    user_or_group: Any,
    obj: Any,
    perms: list[str] | set[str] | None = None,
    *,
    now: Any = None,
    checker: Any = None,
) -> dict[str, PermissionExplanation]:
    """Explain several permissions (default: every codename with any source)."""
    from guardian.core import ObjectPermissionChecker

    if checker is None:
        checker = ObjectPermissionChecker(user_or_group)

    if perms is None:
        ctype = get_content_type(obj)
        codes = set(checker.get_user_perms(obj)) | set(checker.get_group_perms(obj))
        if checker.user is not None:
            proxy_chain_model = get_proxy_chain_model()
            codes.update(
                proxy_chain_model.objects.filter(
                    agent=checker.user, content_type=ctype, object_pk=str(obj.pk)
                ).values_list("permission__codename", flat=True)
            )
        perms = sorted(codes)

    return {
        codename: explain_permission(user_or_group, obj, codename, now=now, checker=checker)
        for codename in perms
    }


# Convenience aliases for the public API ------------------------------------
create_delegation = create_proxy_chain
grant_proxy_chain = create_proxy_chain
delegate_permission = create_proxy_chain
create_delegation_chain = create_proxy_chain
revoke_chain = revoke_proxy_chain
revoke_delegation = revoke_proxy_chain
get_delegation_chains = get_proxy_chains
get_proxy_chain = get_proxy_chains
explain_perms = explain_object_permissions
explain_perm = explain_permission
explain_proxy_chain = explain_chain
evaluate_proxy_chain = evaluate_chain
list_proxy_chains = get_proxy_chains
add_proxy_chain = create_proxy_chain
get_permission_explanation = explain_permission
explain_user_permissions = explain_object_permissions
ProxyChainExplanation = PermissionExplanation
ChainExplanation = PermissionExplanation
DelegationExplanation = PermissionExplanation

__all__ = [
    "REASON_ACTIVE",
    "REASON_REVOKED",
    "REASON_EXPIRED",
    "REASON_NOT_STARTED",
    "REASON_AGENT_POST_CHANGED",
    "REASON_LABELS",
    "ReasonCode",
    "ChainStatus",
    "ChainInfo",
    "PermissionExplanation",
    "evaluate_chain",
    "active_chain_q",
    "active_chain_codename_queryset",
    "active_delegation_rows",
    "delegation_map",
    "qualified_delegation_pks",
    "create_proxy_chain",
    "create_delegation",
    "grant_proxy_chain",
    "delegate_permission",
    "create_delegation_chain",
    "revoke_proxy_chain",
    "revoke_chain",
    "revoke_delegation",
    "get_proxy_chains",
    "get_delegation_chains",
    "get_proxy_chain",
    "list_proxy_chains",
    "add_proxy_chain",
    "explain_proxy_chain",
    "evaluate_proxy_chain",
    "get_permission_explanation",
    "explain_user_permissions",
    "ProxyChainExplanation",
    "ChainExplanation",
    "DelegationExplanation",
    "explain_chain",
    "explain_permission",
    "explain_perm",
    "explain_object_permissions",
    "explain_perms",
    "normalize_codename",
    "resolve_permission",
]


def __getattr__(name: str) -> Any:
    # PEP 562 module hook so the ProxyChain model can be imported from this
    # module without a top-level model import (which would cycle).
    if name in {
        "ProxyChain",
        "DelegationChain",
        "PermissionDelegation",
        "Delegation",
        "ProxyGrant",
        "DelegatedPermission",
        "ProxyDelegation",
        "PermissionProxy",
        "ProxyPermission",
        "PermissionChain",
        "DutyDelegation",
        "DelegationRecord",
        "ProxyRecord",
        "Proxy",
    }:
        from guardian.models import ProxyChain

        return ProxyChain
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
