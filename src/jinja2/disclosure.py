"""Temporary, request-scoped disclosure controls for the sandbox.

A disclosure scope is an opt-in policy for resources reached through
includes, inheritance blocks, and macros.  The active scope is kept in a
:mod:`contextvars` variable rather than on the environment so concurrent
async renders cannot share or leak an authorization.
"""

from __future__ import annotations

import contextvars
import fnmatch
import inspect
import typing as t
import uuid
from contextlib import AbstractAsyncContextManager
from contextlib import AbstractContextManager

from .exceptions import SecurityError

if t.TYPE_CHECKING:
    from .runtime import Context

Resource = str
ConditionResult = bool | None
Condition = t.Callable[["Context | None", Resource], t.Any]
Policy = t.Callable[["Context | None", Resource], bool | None]

_current_disclosure_scope: contextvars.ContextVar[DisclosureScope | None] = (
    contextvars.ContextVar("jinja2_disclosure_scope", default=None)
)


class DisclosureDenied(SecurityError):
    """Raised when a sandboxed construct is outside the active disclosure."""

    def __init__(
        self,
        resource: Resource,
        *,
        scope_name: str | None = None,
        reason: str | None = None,
    ) -> None:
        self.resource = resource
        self.scope_name = scope_name
        self.reason = reason

        message = f"disclosure of {resource!r} is not approved"
        if scope_name is not None:
            message = f"{message} by disclosure scope {scope_name!r}"
        if reason is not None:
            message = f"{message}: {reason}"
        super().__init__(message)


def current_disclosure_scope() -> DisclosureScope | None:
    """Return the disclosure scope active in the current context."""
    return _current_disclosure_scope.get()


class DisclosureGrant:
    """A resource selector and the condition that grants it."""

    def __init__(self, resource: Resource, condition: GrantValue = True) -> None:
        self.resource = resource
        self.condition = condition

    def matches(self, resource: Resource) -> bool:
        return fnmatch.fnmatchcase(resource, self.resource)

    def __repr__(self) -> str:
        return f"<DisclosureGrant {self.resource!r} condition={self.condition!r}>"


GrantValue = bool | Condition | DisclosureGrant
GrantItem = str | DisclosureGrant | tuple[Resource, GrantValue]
GrantsInput = t.Mapping[Resource, GrantValue] | t.Iterable[GrantItem] | Condition | None


class DisclosureScope(
    AbstractContextManager["DisclosureScope"],
    AbstractAsyncContextManager["DisclosureScope"],
):
    """A temporary authorization boundary for one render or report.

    The scope can be used as a synchronous or asynchronous context manager.
    It is safe to create one scope per concurrent render and share one
    :class:`~jinja2.sandbox.SandboxedEnvironment`.
    """

    def __init__(
        self,
        grants: GrantsInput = None,
        *,
        policy: Policy | None = None,
        name: str | None = None,
        on_release: t.Callable[[DisclosureScope], None] | None = None,
    ) -> None:
        self.name = name or f"disclosure-{uuid.uuid4().hex[:12]}"
        self._on_release = on_release
        self._release_callbacks: list[t.Callable[[DisclosureScope], None]] = []
        self._token: contextvars.Token[DisclosureScope | None] | None = None
        self._parent: DisclosureScope | None = None
        self.released = False
        self.release_count = 0
        self.check_count = 0
        self.allow_count = 0
        self.deny_count = 0

        if policy is None and callable(grants) and not isinstance(grants, str):
            policy = t.cast(Policy, grants)
            grants = None

        self._policy = policy
        self._rules = self._normalize_grants(grants)

    @staticmethod
    def _normalize_grants(
        grants: GrantsInput,
    ) -> tuple[tuple[Resource, GrantValue], ...]:
        if grants is None:
            return ()

        if isinstance(grants, str):
            return ((grants, True),)

        if isinstance(grants, DisclosureGrant):
            return ((grants.resource, grants.condition),)

        if isinstance(grants, t.Mapping):
            return tuple((str(resource), value) for resource, value in grants.items())

        if isinstance(grants, t.Iterable):
            rules: list[tuple[Resource, GrantValue]] = []
            for item in grants:
                if isinstance(item, str):
                    rules.append((item, True))
                elif isinstance(item, DisclosureGrant):
                    rules.append((item.resource, item.condition))
                elif isinstance(item, tuple) and len(item) == 2:
                    resource, condition = item
                    rules.append((str(resource), condition))
                else:
                    raise TypeError(
                        "Disclosure grants must be resource strings, "
                        "DisclosureGrant objects, or (resource, condition) tuples"
                    )
            return tuple(rules)

        raise TypeError("Invalid disclosure grants")

    def add_release_callback(
        self, callback: t.Callable[[DisclosureScope], None]
    ) -> t.Callable[[DisclosureScope], None]:
        """Register a callback invoked once when the scope is released."""
        self._release_callbacks.append(callback)
        return callback

    @property
    def active(self) -> bool:
        return self._token is not None

    def __enter__(self) -> DisclosureScope:
        if self._token is not None:
            raise RuntimeError(f"Disclosure scope {self.name!r} is already active")
        if self.released:
            raise RuntimeError(f"Disclosure scope {self.name!r} has been released")
        self._parent = current_disclosure_scope()
        self._token = _current_disclosure_scope.set(self)
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: t.Any,
    ) -> bool:
        self.release()
        return False

    async def __aenter__(self) -> DisclosureScope:
        return self.__enter__()

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: t.Any,
    ) -> bool:
        self.release()
        return False

    def release(self) -> None:
        """Remove this scope from the current context and run release hooks."""
        if self._token is not None:
            try:
                _current_disclosure_scope.reset(self._token)
            except ValueError:
                if current_disclosure_scope() is self:
                    _current_disclosure_scope.set(self._parent)
            self._token = None

        if self.released:
            return

        self.released = True
        self.release_count += 1

        callbacks = [*self._release_callbacks]
        if self._on_release is not None:
            callbacks.append(self._on_release)

        for callback in callbacks:
            callback(self)

    @staticmethod
    def _condition_allows(
        condition: GrantValue,
        resource: Resource,
        context: Context | None,
    ) -> bool:
        if isinstance(condition, DisclosureGrant):
            condition = condition.condition

        if condition is True:
            return True
        if condition is False or condition is None:
            return False

        if callable(condition):
            dynamic_condition = t.cast(t.Callable[..., t.Any], condition)
            try:
                signature = inspect.signature(condition)
            except (TypeError, ValueError):
                return bool(dynamic_condition(context, resource))

            positional = [
                parameter
                for parameter in signature.parameters.values()
                if parameter.kind
                in (
                    inspect.Parameter.POSITIONAL_ONLY,
                    inspect.Parameter.POSITIONAL_OR_KEYWORD,
                )
            ]
            if any(
                parameter.kind is inspect.Parameter.VAR_POSITIONAL
                for parameter in signature.parameters.values()
            ):
                return bool(dynamic_condition(context, resource))
            if len(positional) >= 2:
                return bool(dynamic_condition(context, resource))
            if len(positional) == 1:
                parameter = positional[0]
                if parameter.name in {"resource", "resource_id", "name", "target"}:
                    return bool(dynamic_condition(resource))
                return bool(dynamic_condition(context))
            return bool(dynamic_condition())

        return bool(condition)

    def _decide(self, resource: Resource, context: Context | None) -> ConditionResult:
        if self._policy is not None:
            result = self._policy(context, resource)
            if result is not None:
                return bool(result)

        for selector, condition in self._rules:
            if self._selector_matches(selector, resource):
                return self._condition_allows(condition, resource, context)

        if self._parent is not None and self._parent.active:
            return self._parent.permits(resource, context)

        # Resources without an explicit rule are unmanaged and retain
        # Jinja's normal behavior.  Rules are the opt-in enforcement points.
        return None

    @staticmethod
    def _selector_matches(selector: Resource, resource: Resource) -> bool:
        if fnmatch.fnmatchcase(resource, selector):
            return True

        kind, separator, name = resource.partition(":")
        if separator and (
            fnmatch.fnmatchcase(name, selector) or fnmatch.fnmatchcase(kind, selector)
        ):
            return True

        return False

    def permits(self, resource: Resource, context: Context | None = None) -> bool:
        """Return whether ``resource`` may be disclosed in this scope."""
        self.check_count += 1
        if self.released:
            self.deny_count += 1
            return False
        decision = self._decide(resource, context)
        allowed = True if decision is None else decision
        if allowed:
            self.allow_count += 1
        else:
            self.deny_count += 1
        return allowed

    def authorize(self, resource: Resource, context: Context | None = None) -> None:
        """Raise :class:`DisclosureDenied` when ``resource`` is not permitted."""
        if not self.permits(resource, context):
            raise DisclosureDenied(resource, scope_name=self.name)

    def __repr__(self) -> str:
        state = "active" if self.active else "released" if self.released else "new"
        return f"<DisclosureScope {self.name!r} {state}>"


def disclosure_scope(
    grants: GrantsInput = None,
    *,
    policy: Policy | None = None,
    name: str | None = None,
    on_release: t.Callable[[DisclosureScope], None] | None = None,
) -> DisclosureScope:
    """Create a temporary disclosure scope."""
    return DisclosureScope(grants, policy=policy, name=name, on_release=on_release)
