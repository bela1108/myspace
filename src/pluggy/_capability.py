"""
Optional capability-approval constraint for hook dispatch.

The capability constraint is *opt-in*: a :class:`~pluggy.PluginManager`
created without a :class:`CapabilityPolicy` behaves exactly like upstream
Pluggy, and every registered implementation is called as before.

When a policy is attached, every hook dispatch is adjudicated from two
facts only:

1. the *actual hook* being called (``hook_name``);
2. the *parameter projection*: the subset of the call keyword arguments that
   the candidate implementation declares (its ``argnames`` /
   ``kwargnames``), together with the sensitivity/capability attached to
   those parameter names (or their values via a classifier).

An implementation may only receive a projected parameter whose required
capability is covered by an approval that was bound to that very
``HookImpl`` at registration time. Implementations whose signature does not
declare a sensitive parameter simply never project it, so legacy signatures
keep working unchanged.

Selection is explained through :class:`CapabilityDecision` records and an
:class:`CapabilityAuditLog`. A single top-level dispatch (including recursive
hook calls made from inside a callback) shares one immutable
:class:`ApprovalSnapshot` and one audit trail, so dynamic registration,
deregistration and approval-ledger changes made while callbacks are running
cannot change the decisions of the in-flight dispatch.
"""

from __future__ import annotations

from collections.abc import Callable
from collections.abc import Iterable
from collections.abc import Iterator
from collections.abc import Mapping
from collections.abc import Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from itertools import count
from types import MappingProxyType
from typing import Any
from typing import Final
from typing import final
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from ._impl import HookImpl

#: Audit entry kinds.
KIND_APPROVAL = "approval"
KIND_CALL = "call"
KIND_DECISION = "decision"
KIND_INVOCATION = "invocation"
KIND_REGISTRATION = "registration"
KIND_UNREGISTRATION = "unregistration"

#: Stable, machine-readable selection rules.
RULE_NO_SENSITIVE_PROJECTION = "no-sensitive-projection"
RULE_APPROVED_PROJECTION = "registration-approval-match"
RULE_DENIED_MISSING_APPROVAL = "missing-registration-approval"
RULE_EXECUTION_GATE = "execution-gate"

#: A capability token, e.g. ``"finance.ledger"``.
CapabilityToken = str

#: Classifies a projected parameter value as a capability, or ``None``.
ValueClassifier = Callable[[str, str, object], CapabilityToken | None]

#: Key for the registration approval ledger: ``(plugin, hook, impl_name)``
#: with ``impl_name=None`` acting as a hook-wide wildcard.
ApprovalKey = tuple[str, str, str | None]

_ACTIVE_SESSION: ContextVar[DispatchSession | None] = ContextVar(
    "pluggy_capability_session", default=None
)


class CapabilityRecursionError(RuntimeError):
    """Raised when a dispatch recursively enters more hooks than allowed."""

    def __init__(self, hook_name: str, depth: int, limit: int) -> None:
        super().__init__(
            f"capability dispatch recursion limit exceeded at hook {hook_name!r}: "
            f"nested depth {depth} > recursion_limit {limit}"
        )
        self.hook_name = hook_name
        self.depth = depth
        self.limit = limit


@final
class CapabilityGrant:
    """Registration-time approval bound to one :class:`~pluggy.HookImpl`.

    A grant is stamped onto a ``HookImpl`` while the plugin is registered,
    from the approval ledger of the attached :class:`CapabilityPolicy`. It is
    immutable for the lifetime of that implementation object, which is what
    lets an in-flight dispatch keep a consistent approval view even if the
    ledger or the registry changes while its callbacks are running.
    """

    __slots__ = ("capabilities", "hook_name", "impl_name", "plugin_name", "version")

    def __init__(
        self,
        *,
        plugin_name: str,
        hook_name: str,
        impl_name: str,
        capabilities: frozenset[str],
        version: int,
    ) -> None:
        self.plugin_name: Final = plugin_name
        self.hook_name: Final = hook_name
        self.impl_name: Final = impl_name
        self.capabilities: Final = capabilities
        self.version: Final = version

    def __repr__(self) -> str:
        return (
            f"<CapabilityGrant plugin={self.plugin_name!r} hook={self.hook_name!r} "
            f"impl={self.impl_name!r} capabilities={sorted(self.capabilities)!r} "
            f"version={self.version}>"
        )

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-safe representation of the grant."""
        return {
            "plugin_name": self.plugin_name,
            "hook_name": self.hook_name,
            "impl_name": self.impl_name,
            "capabilities": sorted(self.capabilities),
            "version": self.version,
        }


@final
class CapabilityAuditEntry:
    """One explainable event in the capability audit trail."""

    __slots__ = (
        "allowed",
        "depth",
        "details",
        "dispatch_id",
        "hook_name",
        "impl_name",
        "kind",
        "message",
        "plugin_name",
        "rule",
        "seq",
    )

    def __init__(
        self,
        *,
        seq: int,
        kind: str,
        message: str,
        dispatch_id: str | None = None,
        depth: int = 0,
        hook_name: str | None = None,
        plugin_name: str | None = None,
        impl_name: str | None = None,
        rule: str | None = None,
        allowed: bool | None = None,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        self.seq: Final = seq
        self.kind: Final = kind
        self.message: Final = message
        self.dispatch_id: Final = dispatch_id
        self.depth: Final = depth
        self.hook_name: Final = hook_name
        self.plugin_name: Final = plugin_name
        self.impl_name: Final = impl_name
        self.rule: Final = rule
        self.allowed: Final = allowed
        self.details: Final = dict(details) if details is not None else None

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-safe representation of the entry."""
        return {
            "seq": self.seq,
            "kind": self.kind,
            "message": self.message,
            "dispatch_id": self.dispatch_id,
            "depth": self.depth,
            "hook_name": self.hook_name,
            "plugin_name": self.plugin_name,
            "impl_name": self.impl_name,
            "rule": self.rule,
            "allowed": self.allowed,
            "details": self.details,
        }


@final
class CapabilityDecision:
    """The adjudication of one candidate implementation for one call."""

    __slots__ = (
        "allowed",
        "dispatch_id",
        "granted",
        "hook_name",
        "impl_name",
        "missing",
        "plugin_name",
        "projected_capabilities",
        "projected_names",
        "reason",
        "required",
        "rule",
        "snapshot_version",
    )

    def __init__(
        self,
        *,
        dispatch_id: str,
        snapshot_version: int,
        hook_name: str,
        plugin_name: str,
        impl_name: str,
        allowed: bool,
        rule: str,
        reason: str,
        projected_names: Sequence[str],
        projected_capabilities: Mapping[str, Sequence[str]],
        required: frozenset[str],
        granted: frozenset[str],
        missing: frozenset[str],
    ) -> None:
        self.dispatch_id: Final = dispatch_id
        self.snapshot_version: Final = snapshot_version
        self.hook_name: Final = hook_name
        self.plugin_name: Final = plugin_name
        self.impl_name: Final = impl_name
        self.allowed: Final = allowed
        self.rule: Final = rule
        self.reason: Final = reason
        self.projected_names: Final = tuple(projected_names)
        self.projected_capabilities: Final = {
            name: tuple(caps) for name, caps in projected_capabilities.items()
        }
        self.required: Final = required
        self.granted: Final = granted
        self.missing: Final = missing

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-safe representation of the decision."""
        return {
            "dispatch_id": self.dispatch_id,
            "snapshot_version": self.snapshot_version,
            "hook_name": self.hook_name,
            "plugin_name": self.plugin_name,
            "impl_name": self.impl_name,
            "allowed": self.allowed,
            "rule": self.rule,
            "reason": self.reason,
            "projected_names": list(self.projected_names),
            "projected_capabilities": {
                name: list(caps) for name, caps in self.projected_capabilities.items()
            },
            "required": sorted(self.required),
            "granted": sorted(self.granted),
            "missing": sorted(self.missing),
        }


@final
class ApprovalSnapshot:
    """Immutable sensitivity configuration shared by one dispatch tree.

    The snapshot captures the parameter-to-capability maps at dispatch start.
    Approval grants themselves travel on the ``HookImpl`` objects (stamped
    at registration), and the candidate list is copied by ``HookCaller``
    before iteration, so neither later registration nor deregistration can
    alter decisions for the in-flight dispatch.
    """

    __slots__ = (
        "hook_param_capabilities",
        "param_capabilities",
        "registry_version",
        "version",
    )

    def __init__(
        self,
        *,
        version: int,
        registry_version: int,
        param_capabilities: Mapping[str, str],
        hook_param_capabilities: Mapping[str, Mapping[str, str]],
    ) -> None:
        self.version: Final = version
        self.registry_version: Final = registry_version
        self.param_capabilities: Final[Mapping[str, str]] = MappingProxyType(
            dict(param_capabilities)
        )
        self.hook_param_capabilities: Final[Mapping[str, Mapping[str, str]]] = (
            MappingProxyType(
                {
                    hook_name: MappingProxyType(dict(param_map))
                    for hook_name, param_map in hook_param_capabilities.items()
                }
            )
        )

    def capabilities_for_projection(
        self,
        hook_name: str,
        projected: Mapping[str, object],
        classifier: ValueClassifier | None,
    ) -> tuple[dict[str, tuple[str, ...]], frozenset[str]]:
        """Resolve the capabilities required by a projected argument map."""
        hook_map = self.hook_param_capabilities.get(hook_name, MappingProxyType({}))
        arg_capabilities: dict[str, list[str]] = {}
        for argname, value in projected.items():
            caps: list[str] = []
            mapped = hook_map.get(argname, self.param_capabilities.get(argname))
            if mapped is not None:
                caps.append(mapped)
            if classifier is not None:
                classified = classifier(hook_name, argname, value)
                if classified is not None and classified not in caps:
                    caps.append(classified)
            if caps:
                arg_capabilities[argname] = caps
        projected_caps = {name: tuple(caps) for name, caps in arg_capabilities.items()}
        required = frozenset(cap for caps in projected_caps.values() for cap in caps)
        return projected_caps, required


@final
class CapabilityAuditLog:
    """Append-only collection of :class:`CapabilityAuditEntry` records."""

    __slots__ = ("_entries",)

    def __init__(self) -> None:
        self._entries: list[CapabilityAuditEntry] = []

    @property
    def entries(self) -> Sequence[CapabilityAuditEntry]:
        """All audit entries in emission order."""
        return self._entries

    def add(self, entry: CapabilityAuditEntry) -> None:
        self._entries.append(entry)

    def as_dicts(self) -> list[dict[str, Any]]:
        """Return all entries as JSON-safe dictionaries."""
        return [entry.as_dict() for entry in self._entries]

    def for_dispatch(self, dispatch_id: str) -> Sequence[CapabilityAuditEntry]:
        """Return entries belonging to one dispatch tree."""
        return [entry for entry in self._entries if entry.dispatch_id == dispatch_id]


@final
class DispatchSession:
    """The consistent approval context of one top-level dispatch tree."""

    __slots__ = (
        "decisions",
        "depth",
        "dispatch_id",
        "entries",
        "invocation_order",
        "path",
        "policy",
        "snapshot",
        "_decision_by_impl",
    )

    def __init__(
        self,
        policy: CapabilityPolicy,
        dispatch_id: str,
        snapshot: ApprovalSnapshot,
        hook_name: str,
    ) -> None:
        self.policy: Final = policy
        self.dispatch_id: Final = dispatch_id
        self.snapshot: Final = snapshot
        self.depth = 0
        self.path: list[str] = [hook_name]
        self.entries: list[CapabilityAuditEntry] = []
        self.decisions: list[CapabilityDecision] = []
        self.invocation_order: list[tuple[str, str, str, str]] = []
        self._decision_by_impl: dict[int, CapabilityDecision] = {}

    def remember_decision(
        self, hook_impl: HookImpl, decision: CapabilityDecision
    ) -> None:
        self._decision_by_impl[id(hook_impl)] = decision

    def decision_for(self, hook_impl: HookImpl) -> CapabilityDecision | None:
        return self._decision_by_impl.get(id(hook_impl))


def _impl_name(hook_impl: HookImpl) -> str:
    function = hook_impl.function
    name = getattr(function, "__name__", None)
    if isinstance(name, str) and name:
        return name
    return type(function).__name__


class CapabilityPolicy:
    """Optional adjudication policy tying hook calls to registration approvals.

    :param param_capabilities:
        Mapping of projected parameter name to the capability it requires,
        e.g. ``{"ledger": "finance.ledger", "accounts": "finance.accounts"}``.
    :param hook_param_capabilities:
        Hook-specific overrides of ``param_capabilities``, keyed by hook name.
    :param value_classifier:
        Optional callable ``(hook_name, argname, value) -> capability | None``
        for value-level sensitivity (for example recognizing a financial
        record wrapper).
    :param approvals:
        Initial approval ledger mapping keys ``(plugin_name, hook_name)`` or
        ``(plugin_name, hook_name, impl_name)`` to iterables of capability
        tokens. Prefer :meth:`approve` for incremental registration-time
        approvals.
    :param recursion_limit:
        Optional maximum nested hook-call depth inside one dispatch tree.
        ``None`` (the default) leaves recursion unbounded but fully traced.
    :param audit_log:
        Optional shared :class:`CapabilityAuditLog`; a private one is created
        otherwise.
    """

    def __init__(
        self,
        *,
        name: str = "capability",
        param_capabilities: Mapping[str, str] | None = None,
        hook_param_capabilities: Mapping[str, Mapping[str, str]] | None = None,
        value_classifier: ValueClassifier | None = None,
        approvals: Mapping[tuple[str, ...], Iterable[str]] | None = None,
        recursion_limit: int | None = None,
        audit_log: CapabilityAuditLog | None = None,
    ) -> None:
        self.name: Final = name
        self._param_capabilities: dict[str, str] = dict(param_capabilities or {})
        self._hook_param_capabilities: dict[str, dict[str, str]] = {
            hook_name: dict(param_map)
            for hook_name, param_map in (hook_param_capabilities or {}).items()
        }
        self._value_classifier = value_classifier
        self._recursion_limit = recursion_limit
        self._audit_log: CapabilityAuditLog = audit_log or CapabilityAuditLog()
        self._approvals: dict[ApprovalKey, frozenset[str]] = {}
        self._registry_version = 0
        self._snapshot_version = 0
        self._entry_seq = count(1)
        self._dispatch_seq = count(1)
        if approvals is not None:
            for key, capabilities in approvals.items():
                plugin_name = key[0]
                hook_name = key[1]
                impl_name = key[2] if len(key) > 2 else None
                self.approve(
                    plugin_name,
                    hook_name,
                    *capabilities,
                    impl_name=impl_name,
                )

    @property
    def audit_log(self) -> CapabilityAuditLog:
        """The append-only audit trail for this policy."""
        return self._audit_log

    @property
    def recursion_limit(self) -> int | None:
        """Configured maximum nested dispatch depth, if any."""
        return self._recursion_limit

    def approve(
        self,
        plugin_name: str,
        hook_name: str,
        *capabilities: str,
        impl_name: str | None = None,
    ) -> CapabilityGrant:
        """Record a registration-time approval for one implementation.

        ``impl_name=None`` approves every implementation of ``hook_name``
        contributed by ``plugin_name``. Approvals are consulted when the
        plugin is registered (see :meth:`stamp`); existing ``HookImpl``
        objects are not restamped.
        """
        grants = frozenset(capabilities)
        key: ApprovalKey = (plugin_name, hook_name, impl_name)
        self._approvals[key] = grants
        self._registry_version += 1
        grant = CapabilityGrant(
            plugin_name=plugin_name,
            hook_name=hook_name,
            impl_name=impl_name or "*",
            capabilities=grants,
            version=self._registry_version,
        )
        self._emit(
            kind=KIND_APPROVAL,
            message=(
                f"approval recorded for {plugin_name!r} hook {hook_name!r} "
                f"impl {impl_name or '*'!r}: {sorted(grants)}"
            ),
            plugin_name=plugin_name,
            hook_name=hook_name,
            impl_name=impl_name,
            details={"capabilities": sorted(grants), "version": grant.version},
        )
        return grant

    def revoke(
        self, plugin_name: str, hook_name: str, impl_name: str | None = None
    ) -> None:
        """Remove an approval ledger entry (does not touch stamped impls)."""
        key: ApprovalKey = (plugin_name, hook_name, impl_name)
        if self._approvals.pop(key, None) is not None:
            self._registry_version += 1
            self._emit(
                kind=KIND_APPROVAL,
                message=(
                    f"approval revoked for {plugin_name!r} hook {hook_name!r} "
                    f"impl {impl_name or '*'!r}"
                ),
                plugin_name=plugin_name,
                hook_name=hook_name,
                impl_name=impl_name,
                allowed=False,
            )

    def stamp(self, hook_name: str, hook_impl: HookImpl) -> CapabilityGrant | None:
        """Bind the matching registration approval to a newly built HookImpl."""
        impl_name = _impl_name(hook_impl)
        grant = self._lookup_grant(hook_impl.plugin_name, hook_name, impl_name)
        hook_impl.capability = grant
        session = self._active_session()
        self._emit(
            kind=KIND_REGISTRATION,
            message=(
                f"registered {hook_impl.plugin_name!r}.{impl_name} for hook "
                f"{hook_name!r}; approval="
                f"{sorted(grant.capabilities) if grant is not None else 'none'}"
            ),
            hook_name=hook_name,
            plugin_name=hook_impl.plugin_name,
            impl_name=impl_name,
            allowed=grant is not None,
            session=session,
            details={
                "approved": grant is not None,
                "capabilities": sorted(grant.capabilities) if grant is not None else [],
                "grant_version": grant.version if grant is not None else None,
            },
        )
        return grant

    def note_unregistration(self, plugin_name: str, plugin: object) -> None:
        """Record a plugin deregistration in the audit trail."""
        self._registry_version += 1
        session = self._active_session()
        self._emit(
            kind=KIND_UNREGISTRATION,
            message=(
                f"plugin {plugin_name!r} ({type(plugin).__name__}) unregistered; "
                "in-flight dispatches keep their snapshot, later dispatches "
                "no longer see its implementations"
            ),
            plugin_name=plugin_name,
            session=session,
            details={"plugin_type": type(plugin).__name__},
        )

    def _active_session(self) -> DispatchSession | None:
        session = _ACTIVE_SESSION.get()
        if session is not None and session.policy is self:
            return session
        return None

    def snapshot(self) -> ApprovalSnapshot:
        """Create an immutable snapshot of the current sensitivity maps."""
        self._snapshot_version += 1
        return ApprovalSnapshot(
            version=self._snapshot_version,
            registry_version=self._registry_version,
            param_capabilities=self._param_capabilities,
            hook_param_capabilities=self._hook_param_capabilities,
        )

    @contextmanager
    def dispatch(
        self,
        hook_name: str,
        kwargs: Mapping[str, object],
        impls: Sequence[HookImpl],
    ) -> Iterator[DispatchSession]:
        """Open (or join) the consistent approval session for one dispatch."""
        active = _ACTIVE_SESSION.get()
        if active is not None and active.policy is self:
            session = active
            session.depth += 1
            session.path.append(hook_name)
            if (
                self._recursion_limit is not None
                and session.depth > self._recursion_limit
            ):
                session.path.pop()
                session.depth -= 1
                raise CapabilityRecursionError(
                    hook_name, session.depth + 1, self._recursion_limit
                )
            token = _ACTIVE_SESSION.set(session)
            self._emit_call(session, hook_name, kwargs, impls)
            try:
                yield session
            finally:
                _ACTIVE_SESSION.reset(token)
                session.path.pop()
                session.depth -= 1
            return

        session = DispatchSession(
            policy=self,
            dispatch_id=f"cap-dispatch-{next(self._dispatch_seq):04d}",
            snapshot=self.snapshot(),
            hook_name=hook_name,
        )
        token = _ACTIVE_SESSION.set(session)
        self._emit_call(session, hook_name, kwargs, impls)
        try:
            yield session
        finally:
            _ACTIVE_SESSION.reset(token)

    def select(
        self,
        session: DispatchSession,
        hook_name: str,
        impls: Sequence[HookImpl],
        kwargs: Mapping[str, object],
    ) -> list[HookImpl]:
        """Adjudicate every candidate and return the authorized chain."""
        selected: list[HookImpl] = []
        for hook_impl in impls:
            decision = self.adjudicate(session, hook_name, hook_impl, kwargs)
            session.decisions.append(decision)
            if decision.allowed:
                selected.append(hook_impl)
        return selected

    def adjudicate(
        self,
        session: DispatchSession,
        hook_name: str,
        hook_impl: HookImpl,
        kwargs: Mapping[str, object],
    ) -> CapabilityDecision:
        """Produce the explainable decision for one candidate implementation."""
        impl_name = _impl_name(hook_impl)
        projected = self.project_arguments(hook_impl, kwargs)
        projected_caps, required = session.snapshot.capabilities_for_projection(
            hook_name, projected, self._value_classifier
        )
        grant = hook_impl.capability
        granted = (
            grant.capabilities if isinstance(grant, CapabilityGrant) else frozenset()
        )
        missing = required - granted

        if not required:
            rule = RULE_NO_SENSITIVE_PROJECTION
            reason = (
                f"hook {hook_name!r} projects parameters {tuple(projected)} "
                "without any sensitive capability mapping; the legacy "
                "signature receives only its declared parameters and is allowed"
            )
            allowed = True
        elif not missing:
            rule = RULE_APPROVED_PROJECTION
            reason = (
                f"hook {hook_name!r} projects sensitive parameters "
                f"{ {name: list(caps) for name, caps in projected_caps.items()} }; "
                f"registration approval {sorted(granted)} covers required "
                f"capabilities {sorted(required)}"
            )
            allowed = True
        else:
            rule = RULE_DENIED_MISSING_APPROVAL
            reason = (
                f"hook {hook_name!r} projects sensitive parameters "
                f"{ {name: list(caps) for name, caps in projected_caps.items()} } "
                f"requiring {sorted(required)}; implementation "
                f"{hook_impl.plugin_name!r}.{impl_name} has registration "
                f"approval {sorted(granted) or 'none'}; missing "
                f"{sorted(missing)} -> excluded from this dispatch"
            )
            allowed = False

        decision = CapabilityDecision(
            dispatch_id=session.dispatch_id,
            snapshot_version=session.snapshot.version,
            hook_name=hook_name,
            plugin_name=hook_impl.plugin_name,
            impl_name=impl_name,
            allowed=allowed,
            rule=rule,
            reason=reason,
            projected_names=tuple(projected),
            projected_capabilities=projected_caps,
            required=required,
            granted=granted,
            missing=missing,
        )
        session.remember_decision(hook_impl, decision)
        self._emit(
            kind=KIND_DECISION,
            session=session,
            message=reason,
            dispatch_id=session.dispatch_id,
            depth=session.depth,
            hook_name=hook_name,
            plugin_name=hook_impl.plugin_name,
            impl_name=impl_name,
            rule=rule,
            allowed=allowed,
            details=decision.as_dict(),
        )
        return decision

    def project_arguments(
        self, hook_impl: HookImpl, kwargs: Mapping[str, object]
    ) -> dict[str, object]:
        """Project call kwargs onto the parameters the impl actually binds.

        This mirrors the binding in :func:`pluggy._execution._multicall`:
        ``argnames`` are required positional parameters and ``kwargnames``
        are defaulted keyword parameters.
        """
        projected: dict[str, object] = {}
        for argname in hook_impl.argnames:
            if argname in kwargs:
                projected[argname] = kwargs[argname]
        for argname in hook_impl.kwargnames:
            if argname in kwargs:
                projected[argname] = kwargs[argname]
        return projected

    def allow_invocation(
        self,
        session: DispatchSession,
        hook_name: str,
        hook_impl: HookImpl,
        kwargs: Mapping[str, object],
    ) -> bool:
        """Execution-position gate: adjudicate if selection was bypassed."""
        decision = session.decision_for(hook_impl)
        if decision is None:
            decision = self.adjudicate(session, hook_name, hook_impl, kwargs)
            session.decisions.append(decision)
        if not decision.allowed:
            return False
        self._record_invocation(session, hook_name, hook_impl, decision)
        return True

    def review_checklist(
        self, *, dispatch_id: str | None = None
    ) -> list[dict[str, Any]]:
        """Build the ordered review checklist of actually invoked impls.

        Rows come from invocation events recorded at the execution position,
        so the checklist cannot list an implementation that never ran.
        """
        rows: list[dict[str, Any]] = []
        for entry in self._audit_log.entries:
            if entry.kind != KIND_INVOCATION:
                continue
            if dispatch_id is not None and entry.dispatch_id != dispatch_id:
                continue
            details = entry.details or {}
            rows.append(
                {
                    "order": len(rows) + 1,
                    "dispatch_id": entry.dispatch_id,
                    "depth": entry.depth,
                    "hook": entry.hook_name,
                    "plugin": entry.plugin_name,
                    "implementation": entry.impl_name,
                    "wrapper_kind": details.get("wrapper_kind", "impl"),
                    "rule": entry.rule,
                    "required_capabilities": details.get("required_capabilities", []),
                    "granted_capabilities": details.get("granted_capabilities", []),
                    "snapshot_version": details.get("snapshot_version"),
                }
            )
        return rows

    def _record_invocation(
        self,
        session: DispatchSession,
        hook_name: str,
        hook_impl: HookImpl,
        decision: CapabilityDecision,
    ) -> None:
        impl_name = _impl_name(hook_impl)
        if hook_impl.hookwrapper:
            wrapper_kind = "hookwrapper"
        elif hook_impl.wrapper:
            wrapper_kind = "wrapper"
        else:
            wrapper_kind = "impl"
        session.invocation_order.append(
            (hook_name, hook_impl.plugin_name, impl_name, wrapper_kind)
        )
        self._emit(
            kind=KIND_INVOCATION,
            session=session,
            message=(
                f"invoked {wrapper_kind} {hook_impl.plugin_name!r}.{impl_name} "
                f"on hook {hook_name!r} at depth {session.depth}"
            ),
            dispatch_id=session.dispatch_id,
            depth=session.depth,
            hook_name=hook_name,
            plugin_name=hook_impl.plugin_name,
            impl_name=impl_name,
            rule=decision.rule,
            allowed=True,
            details={
                "wrapper_kind": wrapper_kind,
                "required_capabilities": sorted(decision.required),
                "granted_capabilities": sorted(decision.granted),
                "snapshot_version": decision.snapshot_version,
                "path": list(session.path),
            },
        )

    def _emit_call(
        self,
        session: DispatchSession,
        hook_name: str,
        kwargs: Mapping[str, object],
        impls: Sequence[HookImpl],
    ) -> None:
        self._emit(
            kind=KIND_CALL,
            session=session,
            message=(
                f"dispatch {session.dispatch_id} hook {hook_name!r} "
                f"depth {session.depth} candidates {len(impls)}"
            ),
            dispatch_id=session.dispatch_id,
            depth=session.depth,
            hook_name=hook_name,
            details={
                "path": list(session.path),
                "argument_names": sorted(kwargs),
                "candidate_count": len(impls),
                "snapshot_version": session.snapshot.version,
                "registry_version": session.snapshot.registry_version,
            },
        )

    def _emit(
        self,
        *,
        kind: str,
        message: str,
        session: DispatchSession | None = None,
        dispatch_id: str | None = None,
        depth: int = 0,
        hook_name: str | None = None,
        plugin_name: str | None = None,
        impl_name: str | None = None,
        rule: str | None = None,
        allowed: bool | None = None,
        details: Mapping[str, Any] | None = None,
    ) -> CapabilityAuditEntry:
        entry = CapabilityAuditEntry(
            seq=next(self._entry_seq),
            kind=kind,
            message=message,
            dispatch_id=dispatch_id
            if dispatch_id is not None
            else (session.dispatch_id if session is not None else None),
            depth=depth if depth else (session.depth if session is not None else 0),
            hook_name=hook_name,
            plugin_name=plugin_name,
            impl_name=impl_name,
            rule=rule,
            allowed=allowed,
            details=details,
        )
        self._audit_log.add(entry)
        if session is not None:
            session.entries.append(entry)
        return entry

    def _lookup_grant(
        self, plugin_name: str, hook_name: str, impl_name: str
    ) -> CapabilityGrant | None:
        for key in (
            (plugin_name, hook_name, impl_name),
            (plugin_name, hook_name, None),
            (plugin_name, "*", None),
        ):
            capabilities = self._approvals.get(key)
            if capabilities is not None:
                return CapabilityGrant(
                    plugin_name=plugin_name,
                    hook_name=hook_name,
                    impl_name=impl_name,
                    capabilities=capabilities,
                    version=self._registry_version,
                )
        return None


def capability_allow_invocation(
    hook_name: str,
    hook_impl: HookImpl,
    caller_kwargs: Mapping[str, object],
) -> bool:
    """Execution-position hook used by :mod:`pluggy._execution`.

    Returns ``True`` when the implementation may run. Outside of a
    capability dispatch (policy feature unused or a direct ``_multicall``
    invocation) this always returns ``True`` and adds no audit records.
    """
    session = _ACTIVE_SESSION.get()
    if session is None:
        return True
    return session.policy.allow_invocation(session, hook_name, hook_impl, caller_kwargs)
