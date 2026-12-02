# Copyright Amethyst Reese
# Licensed under the MIT license

"""Scoped SQLite authorizers for shared aiosqlite connections."""

import asyncio
from contextvars import ContextVar, Token
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Callable, Optional, Tuple, Union

if TYPE_CHECKING:
    from .core import Connection


AuthorizerCallback = Callable[[int, str, str, str, str], int]


def _callback_name(callback: Optional[AuthorizerCallback]) -> Optional[str]:
    if callback is None:
        return None
    return getattr(callback, "__name__", None)


@dataclass(frozen=True)
class AuthorizerIdentity:
    """The callback and optional label used for an authorizer operation."""

    callback: Optional[AuthorizerCallback]
    name: Optional[str] = None

    def __post_init__(self) -> None:
        if self.callback is not None and not callable(self.callback):
            raise TypeError("authorizer callback must be callable or None")
        if self.callback is not None and self.name is None:
            object.__setattr__(self, "name", _callback_name(self.callback))

    @property
    def permission(self) -> Optional[AuthorizerCallback]:
        """Alias for the callback, useful to permission-oriented callers."""
        return self.callback

    @property
    def label(self) -> Optional[str]:
        """Human-readable identity, falling back to the callback name."""
        return self.name or _callback_name(self.callback)

    def _key(self) -> Tuple[str, int, Optional[int]]:
        # Callback identity, rather than equality, determines whether two
        # contexts represent the same permission source.
        if self.callback is None:
            return ("none", 0, None)

        callback = self.callback
        function = getattr(callback, "__func__", None)
        owner = getattr(callback, "__self__", None)
        if function is not None and owner is not None:
            return ("bound", id(function), id(owner))
        return ("callback", id(callback), None)


_CURRENT_AUTHORIZER: ContextVar[Optional[AuthorizerIdentity]] = ContextVar(
    "aiosqlite_current_authorizer", default=None
)


def get_current_authorizer() -> Optional[AuthorizerIdentity]:
    """Return the identity of the authorizer currently running.

    Authorizer callbacks execute on the connection worker thread, so they can
    call this function to include the originating scope name in audit logs.
    """
    return _CURRENT_AUTHORIZER.get()


current_authorizer = get_current_authorizer
authorizer_identity = get_current_authorizer


class AuthorizerConflictError(RuntimeError):
    """Raised when overlapping scopes use different permissions."""

    def __init__(
        self, active: AuthorizerIdentity, requested: AuthorizerIdentity
    ) -> None:
        self.active = active
        self.requested = requested
        active_name = active.label or "<unnamed>"
        requested_name = requested.label or "<unnamed>"
        super().__init__(
            "authorizer scope conflict: "
            f"{active_name!r} is already active; cannot enter {requested_name!r}"
        )


AuthorizerScopeConflictError = AuthorizerConflictError
AuthorizerConflict = AuthorizerConflictError


class AuthorizerScope:
    """An async context manager which scopes authorizers to its current task.

    Scopes do not leave an authorizer installed while the caller is awaiting.
    Each queued SQL operation installs the selected callback, runs the
    operation, and restores the connection's base authorizer atomically on the
    connection worker thread.
    """

    __slots__ = (
        "_connection",
        "identity",
        "_owner_task",
        "_token",
        "_entered",
        "_reference_key",
    )

    def __init__(self, connection: "Connection", identity: AuthorizerIdentity) -> None:
        self._connection = connection
        self.identity = identity
        self._owner_task: Optional[asyncio.Task[Any]] = None
        self._token: Optional[Token] = None
        self._entered = False
        self._reference_key: Optional[Tuple[str, int, Optional[int]]] = None

    @property
    def callback(self) -> Optional[AuthorizerCallback]:
        return self.identity.callback

    @property
    def name(self) -> Optional[str]:
        return self.identity.label

    def __repr__(self) -> str:
        name = self.identity.label or "<unnamed>"
        return f"<AuthorizerScope {name!r} active={self._entered}>"

    async def __aenter__(self) -> "AuthorizerScope":
        if self._entered:
            raise RuntimeError("authorizer scope has already been entered")

        self._connection._enter_authorizer_scope(self)
        self._entered = True
        self._owner_task = asyncio.current_task()
        self._token = self._connection._authorizer_scope_var.set(self)
        self._reference_key = self.identity._key()
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        if not self._entered:
            return

        self._entered = False
        token = self._token
        self._token = None
        self._owner_task = None
        try:
            if token is not None:
                self._connection._authorizer_scope_var.reset(token)
        finally:
            if self._reference_key is not None:
                self._connection._exit_authorizer_scope(self._reference_key)
                self._reference_key = None


ScopedAuthorizer = AuthorizerScope


def normalize_identity(
    authorizer: Union[AuthorizerCallback, AuthorizerIdentity, None],
    name: Optional[str] = None,
) -> AuthorizerIdentity:
    """Normalize the accepted public authorizer inputs."""
    if isinstance(authorizer, AuthorizerIdentity):
        if name is not None and name != authorizer.name:
            raise ValueError("name cannot override an AuthorizerIdentity")
        return authorizer
    if authorizer is not None and not callable(authorizer):
        raise TypeError("authorizer must be callable, AuthorizerIdentity, or None")
    return AuthorizerIdentity(authorizer, name)


def authorize(
    connection: "Connection",
    authorizer: Union[AuthorizerCallback, AuthorizerIdentity, None],
    *,
    name: Optional[str] = None,
) -> AuthorizerScope:
    """Create a scoped authorizer for a shared connection."""
    return AuthorizerScope(connection, normalize_identity(authorizer, name))


scoped_authorizer = authorize
authorizer_scope = authorize
