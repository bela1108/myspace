from __future__ import annotations

from collections.abc import Sequence
from enum import StrEnum

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

#: ASGI ``scope`` key under which the strictest classification inherited from
#: the surrounding router, mounts and route is stored.
SCOPE_CACHE_CONTROL = "starlette.cache_control"


class CacheControl(StrEnum):
    """Cache classification for a response.

    Use :attr:`level` to compare strictness, since the underlying string values
    are not ordered by restrictiveness (for example ``"public" > "private"``
    lexicographically). Each member's value is the ``Cache-Control`` directive
    it maps to.
    """

    PUBLIC = "public"
    PRIVATE = "private"
    NO_STORE = "no-store"

    @property
    def level(self) -> int:
        """Strictness rank; a higher rank must never be cached more broadly."""
        return _CACHE_CONTROL_LEVELS[self]

    @property
    def header_value(self) -> str:
        return self.value

    def allows_conditional_response(self) -> bool:
        """Return whether a cached/conditional ``304`` response is permitted."""
        return self is not CacheControl.NO_STORE


_CACHE_CONTROL_LEVELS = {
    CacheControl.PUBLIC: 0,
    CacheControl.PRIVATE: 1,
    CacheControl.NO_STORE: 2,
}


def stricter(left: CacheControl, right: CacheControl) -> CacheControl:
    """Return the more restrictive of two cache classifications."""
    return left if left.level >= right.level else right


def classify_cache_control_header(value: str) -> CacheControl:
    """Derive the classification expressed by a ``Cache-Control`` header value.

    Any ``no-store`` directive wins, followed by ``private``; everything else
    (including ``public``) is treated as publicly cacheable.
    """
    directives = {
        directive.strip().split("=", 1)[0].strip().lower() for directive in value.split(",") if directive.strip()
    }
    if "no-store" in directives:
        return CacheControl.NO_STORE
    if "private" in directives:
        return CacheControl.PRIVATE
    return CacheControl.PUBLIC


def enforce_cache_control(raw_headers: list[tuple[bytes, bytes]], scope: Scope) -> CacheControl:
    """Apply the effective classification to outgoing response headers.

    The effective classification is the stricter of what the route hierarchy
    requires (stored in the scope) and what the response itself declares via
    its ``Cache-Control`` header. A header weaker than the route requirement
    raises an error rather than leaking a private response into shared caches.
    """
    headers = MutableHeaders(raw=raw_headers)
    required = scope.get(SCOPE_CACHE_CONTROL)
    existing = headers.get("cache-control")

    if existing is None:
        effective = required if required is not None else CacheControl.PUBLIC
    else:
        effective = classify_cache_control_header(existing)
        if required is not None and effective.level < required.level:
            raise ValueError(
                f"Cache-Control header {existing!r} is weaker than the "
                f"required cache classification {required.header_value!r}."
            )

    if existing is None:
        headers["cache-control"] = effective.header_value
    return effective


class CacheControlMiddleware:
    """Enforce a cache classification for every response of an ASGI app."""

    def __init__(self, app: ASGIApp, cache_control: CacheControl) -> None:
        self.app = app
        self.cache_control = cache_control

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        apply_scope_cache_control(scope, self.cache_control)

        async def sender(message: Message) -> None:
            if message["type"] == "http.response.start":
                enforce_cache_control(message["headers"], scope)
            await send(message)

        await self.app(scope, receive, sender)


def cache_control_salt(cache_control: CacheControl) -> bytes | None:
    """Return the ETag discriminator for a non-public classification."""
    if cache_control is CacheControl.PUBLIC:
        return None
    return b"private" if cache_control is CacheControl.PRIVATE else b"no-store"


def scope_cache_control(scope: Scope) -> CacheControl | None:
    """Return the classification currently required by the route hierarchy."""
    value = scope.get(SCOPE_CACHE_CONTROL)
    return value if isinstance(value, CacheControl) else None


def apply_scope_cache_control(scope: Scope, cache_control: CacheControl) -> None:
    """Tighten the classification required for the current request."""
    inherited = scope_cache_control(scope)
    scope[SCOPE_CACHE_CONTROL] = cache_control if inherited is None else stricter(cache_control, inherited)


__all__: Sequence[str] = (
    "SCOPE_CACHE_CONTROL",
    "CacheControl",
    "CacheControlMiddleware",
    "cache_control_salt",
    "classify_cache_control_header",
    "enforce_cache_control",
    "scope_cache_control",
    "apply_scope_cache_control",
    "stricter",
)
