"""
requests.proxy_auth
~~~~~~~~~~~~~~~~~~~

Caller-owned proxy authorization generations.

Requests historically resolved proxies in several different places: the
session request helper merged environment settings, the session send helper
resolved session defaults, and the adapter selected a proxy again for the
destination URL.  That made it difficult to say which proxy a single send
actually used, especially when an outbound proxy account changed while a
request was queued.

This module provides one resolver and a small, caller-owned description of
the proxy credentials that were authorized for a send.  It deliberately does
not talk to a proxy: it only decides which entry applies, validates it, and
records the decision.
"""

from __future__ import annotations

import threading
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any
from urllib.parse import ParseResult, urlparse, urlunparse

from .utils import get_environ_proxies, prepend_scheme_if_needed, should_bypass_proxies

_KEEP = object()


class ProxySelectionState(str, Enum):
    """The outcome of resolving a proxy for one destination."""

    #: No proxy entry applies to this destination.  This is a normal direct
    #: connection, not an error.
    DIRECT = "direct"
    #: A proxy entry applies and is usable.
    SELECTED = "selected"
    #: A proxy entry applies but cannot be used (malformed or withdrawn).
    FAILED = "failed"


def _proxy_parts(proxy: str) -> ParseResult | None:
    try:
        return urlparse(prepend_scheme_if_needed(proxy, "http"))
    except (TypeError, ValueError):
        return None


def redact_proxy_url(proxy: str) -> str:
    """Return a proxy URL safe to put in a log or audit record."""

    parsed = _proxy_parts(proxy)
    if parsed is None or parsed.hostname is None:
        return "<invalid proxy>"

    port = f":{parsed.port}" if parsed.port else ""
    user = f"{parsed.username}@" if parsed.username else ""
    netloc = f"{user}{parsed.hostname}{port}"
    return urlunparse(
        (
            parsed.scheme,
            netloc,
            parsed.path,
            parsed.params,
            parsed.query,
            parsed.fragment,
        )
    )


def proxy_identity(proxy: str) -> str | None:
    """Return the account identity of a proxy URL without its secret."""

    parsed = _proxy_parts(proxy)
    if parsed is None or parsed.hostname is None:
        return None

    port = f":{parsed.port}" if parsed.port else ""
    user = f"{parsed.username}@" if parsed.username else ""
    return f"{user}{parsed.hostname}{port}"


def _select_proxy_entry(
    url: str, proxies: Mapping[str, str | None]
) -> tuple[str | None, str | None]:
    """Return the matching (key, value) using Requests' precedence rules."""

    urlparts = urlparse(url)
    if urlparts.hostname is None:
        for key in (urlparts.scheme, "all"):
            if key in proxies:
                return key, proxies[key]
        return None, None

    proxy_keys = (
        urlparts.scheme + "://" + urlparts.hostname,
        urlparts.scheme,
        "all://" + urlparts.hostname,
        "all",
    )
    for key in proxy_keys:
        if key in proxies:
            return key, proxies[key]
    return None, None


def _merge_layers(
    request_proxies: Mapping[str, str | None] | None,
    authorization_proxies: Mapping[str, str | None] | None,
    session_proxies: Mapping[str, str | None] | None,
    environment_proxies: Mapping[str, str | None] | None,
) -> tuple[dict[str, str | None], dict[str, str]]:
    """Merge proxy mappings from highest to lowest precedence.

    The precedence is explicit request, caller-owned authorization, session
    default, then environment.  ``None`` is a real value here: it means the
    caller explicitly disabled a proxy entry for that key.  Keeping it lets us
    distinguish an explicit direct route from a missing environment entry.
    """

    merged: dict[str, str | None] = {}
    sources: dict[str, str] = {}
    layers = (
        ("request", request_proxies),
        ("authorization", authorization_proxies),
        ("session", session_proxies),
        ("environment", environment_proxies),
    )
    for source, mapping in layers:
        if mapping is None:
            continue
        for key, value in mapping.items():
            if key in merged:
                continue
            merged[key] = value
            sources[key] = source
    return merged, sources


def merge_proxy_mappings(
    url: str,
    *,
    request_proxies: Mapping[str, str | None] | None = None,
    session_proxies: Mapping[str, str | None] | None = None,
    authorization: ProxyAuthorization | ProxyAuthorizationLease | None = None,
    trust_env: bool = True,
) -> dict[str, str | None]:
    """Merge all proxy sources for ``url`` into a single mapping.

    Explicit request entries win over caller-owned authorization, which wins
    over session defaults.  Environment entries are only consulted when
    ``trust_env`` is true and fill gaps left by the higher-precedence layers.
    """

    snapshot, _ = _snapshot_for_authorization(authorization)
    authorization_proxies = snapshot.proxies if snapshot is not None else None

    provisional, _ = _merge_layers(
        request_proxies,
        authorization_proxies,
        session_proxies,
        None,
    )
    no_proxy = provisional.get("no_proxy")
    environment_proxies: Mapping[str, str | None] | None = None
    if trust_env:
        environment_proxies = get_environ_proxies(url, no_proxy=no_proxy)

    merged, _ = _merge_layers(
        request_proxies,
        authorization_proxies,
        session_proxies,
        environment_proxies,
    )
    return merged


@dataclass(frozen=True, repr=False)
class ProxyAuthorizationSnapshot:
    """A point-in-time view of caller-owned proxy authorization."""

    proxies: Mapping[str, str | None] = field(default_factory=dict)
    generation: int = 0
    identity: str | None = None
    headers: Mapping[str, str] = field(default_factory=dict)
    active: bool = True

    def __repr__(self) -> str:
        return (
            f"ProxyAuthorizationSnapshot(generation={self.generation}, "
            f"identity={self.identity!r}, active={self.active}, "
            f"proxies={len(self.proxies)})"
        )


class ProxyAuthorization:
    """Caller-owned proxy authorization that can be rotated or withdrawn.

    A caller keeps an instance while requests are queued.  Maintenance can
    rotate the outbound account without touching queued requests; the next
    send observes the new generation.  A lease taken with :meth:`lease` is
    suitable for an approval workflow: it pins one generation and becomes
    invalid when the account is withdrawn or rotated.
    """

    def __init__(
        self,
        proxies: Mapping[str, str | None] | None = None,
        *,
        generation: int = 0,
        identity: str | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._proxies: dict[str, str | None] = dict(proxies or {})
        self._generation = generation
        self._identity = identity
        self._headers: dict[str, str] = dict(headers or {})
        self._active = True

    @property
    def proxies(self) -> dict[str, str | None]:
        with self._lock:
            return dict(self._proxies)

    @property
    def generation(self) -> int:
        with self._lock:
            return self._generation

    @property
    def identity(self) -> str | None:
        with self._lock:
            return self._identity

    @property
    def headers(self) -> dict[str, str]:
        with self._lock:
            return dict(self._headers)

    @property
    def active(self) -> bool:
        with self._lock:
            return self._active

    def snapshot(self) -> ProxyAuthorizationSnapshot:
        with self._lock:
            return ProxyAuthorizationSnapshot(
                proxies=dict(self._proxies),
                generation=self._generation,
                identity=self._identity,
                headers=dict(self._headers),
                active=self._active,
            )

    def lease(self) -> ProxyAuthorizationLease:
        """Take an approval lease for the current generation."""

        return ProxyAuthorizationLease(self, self.snapshot())

    def rotate(
        self,
        proxies: Mapping[str, str | None] | None = None,
        *,
        generation: int | None = None,
        identity: Any = _KEEP,
        headers: Any = _KEEP,
    ) -> int:
        """Replace the outbound account and advance the generation.

        Existing leases are invalidated and the replacement account is active.
        Passing ``generation`` explicitly lets a caller use an externally
        maintained generation number.
        """

        with self._lock:
            if proxies is not None:
                self._proxies = dict(proxies)
            if identity is not _KEEP:
                self._identity = identity
            if headers is not _KEEP:
                self._headers = dict(headers or {})
            self._generation = (
                generation if generation is not None else self._generation + 1
            )
            self._active = True
            return self._generation

    def withdraw(self) -> None:
        """Revoke the current credentials for all outstanding leases."""

        with self._lock:
            self._active = False

    def restore(self, *, generation: int | None = None) -> int:
        """Re-enable authorization for a new generation.

        Restoring advances the generation so that leases issued before the
        withdrawal stay invalid.  Pass ``generation`` to use an externally
        maintained value instead.
        """

        with self._lock:
            self._active = True
            self._generation = (
                generation if generation is not None else self._generation + 1
            )
            return self._generation

    def _snapshot_is_valid(self, snapshot: ProxyAuthorizationSnapshot) -> bool:
        with self._lock:
            return self._active and self._generation == snapshot.generation

    def _snapshot_invalid_reason(
        self, snapshot: ProxyAuthorizationSnapshot
    ) -> str | None:
        with self._lock:
            if not self._active:
                return "authorization withdrawn"
            if self._generation != snapshot.generation:
                return (
                    "authorization generation "
                    f"{snapshot.generation} superseded by {self._generation}"
                )
            return None

    def __getstate__(self) -> dict[str, Any]:
        return {
            "proxies": self.proxies,
            "generation": self.generation,
            "identity": self.identity,
            "headers": self.headers,
            "active": self.active,
        }

    def __setstate__(self, state: Mapping[str, Any]) -> None:
        self._lock = threading.RLock()
        self._proxies = dict(state.get("proxies") or {})
        self._generation = int(state.get("generation", 0))
        self._identity = state.get("identity")
        self._headers = dict(state.get("headers") or {})
        self._active = bool(state.get("active", True))

    def __repr__(self) -> str:
        return (
            f"<ProxyAuthorization generation={self.generation} "
            f"identity={self.identity!r} active={self.active}>"
        )


class ProxyAuthorizationLease:
    """An approval pinned to one proxy authorization generation."""

    __slots__ = ("_authorization", "snapshot")

    def __init__(
        self, authorization: ProxyAuthorization, snapshot: ProxyAuthorizationSnapshot
    ) -> None:
        self._authorization = authorization
        self.snapshot = snapshot

    @property
    def authorization(self) -> ProxyAuthorization:
        return self._authorization

    @property
    def generation(self) -> int:
        return self.snapshot.generation

    @property
    def identity(self) -> str | None:
        return self.snapshot.identity

    @property
    def proxies(self) -> Mapping[str, str | None]:
        return self.snapshot.proxies

    @property
    def headers(self) -> Mapping[str, str]:
        return self.snapshot.headers

    @property
    def is_valid(self) -> bool:
        return self._authorization._snapshot_is_valid(self.snapshot)

    @property
    def valid(self) -> bool:
        """Alias for :attr:`is_valid`."""

        return self.is_valid

    @property
    def invalid_reason(self) -> str | None:
        return self._authorization._snapshot_invalid_reason(self.snapshot)

    def __repr__(self) -> str:
        return (
            f"<ProxyAuthorizationLease generation={self.generation} "
            f"valid={self.is_valid}>"
        )


@dataclass(frozen=True, repr=False)
class ProxySelection:
    """The proxy actually chosen for one destination, with its provenance."""

    url: str
    state: ProxySelectionState
    proxy: str | None = None
    reason: str = ""
    source: str | None = None
    identity: str | None = None
    generation: int | None = None
    cache_key: tuple[Any, ...] | None = None
    headers: Mapping[str, str] | None = None
    proxies: Mapping[str, str | None] = field(default_factory=dict)
    authorization: ProxyAuthorizationSnapshot | None = None

    @property
    def is_direct(self) -> bool:
        return self.state is ProxySelectionState.DIRECT

    @property
    def is_selected(self) -> bool:
        return self.state is ProxySelectionState.SELECTED

    @property
    def is_failed(self) -> bool:
        return self.state is ProxySelectionState.FAILED

    @property
    def proxy_identity(self) -> str | None:
        """Alias for the selected proxy account identity."""

        return self.identity

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "state": self.state.value,
            "proxy": redact_proxy_url(self.proxy) if self.proxy else None,
            "identity": self.identity,
            "generation": self.generation,
            "source": self.source,
            "reason": self.reason,
        }

    def __str__(self) -> str:
        details = ", ".join(f"{k}={v!r}" for k, v in self.to_dict().items())
        return f"ProxySelection({details})"

    def __repr__(self) -> str:
        return str(self)


def _snapshot_for_authorization(
    authorization: ProxyAuthorization | ProxyAuthorizationLease | None,
) -> tuple[ProxyAuthorizationSnapshot | None, str | None]:
    if authorization is None:
        return None, None
    if isinstance(authorization, ProxyAuthorizationLease):
        reason = authorization.invalid_reason
        return authorization.snapshot, reason
    if isinstance(authorization, ProxyAuthorization):
        snapshot = authorization.snapshot()
        return snapshot, (None if snapshot.active else "authorization withdrawn")
    raise TypeError(
        "proxy_authorization must be a ProxyAuthorization or "
        "ProxyAuthorizationLease instance"
    )


def resolve_proxy_selection(
    url: str,
    *,
    request_proxies: Mapping[str, str | None] | None = None,
    session_proxies: Mapping[str, str | None] | None = None,
    authorization: ProxyAuthorization | ProxyAuthorizationLease | None = None,
    trust_env: bool = True,
) -> ProxySelection:
    """Resolve the proxy for ``url`` and record why that one was chosen."""

    snapshot, invalid_reason = _snapshot_for_authorization(authorization)
    authorization_proxies = snapshot.proxies if snapshot is not None else None

    provisional, _ = _merge_layers(
        request_proxies,
        authorization_proxies,
        session_proxies,
        None,
    )
    no_proxy = provisional.get("no_proxy")

    bypassed = False
    if trust_env or no_proxy is not None:
        bypassed = should_bypass_proxies(url, no_proxy=no_proxy)

    environment_proxies: Mapping[str, str | None] | None = None
    if trust_env and not bypassed:
        environment_proxies = get_environ_proxies(url, no_proxy=no_proxy)

    merged, sources = _merge_layers(
        request_proxies,
        authorization_proxies,
        session_proxies,
        environment_proxies,
    )

    generation = snapshot.generation if snapshot is not None else None
    explicit_identity = snapshot.identity if snapshot is not None else None
    headers = dict(snapshot.headers) if snapshot is not None else None

    if invalid_reason is not None:
        failed_key, failed_value = _select_proxy_entry(url, merged)
        failed_proxy = (
            prepend_scheme_if_needed(failed_value, "http")
            if isinstance(failed_value, str) and failed_value
            else None
        )
        return ProxySelection(
            url=url,
            state=ProxySelectionState.FAILED,
            reason=invalid_reason,
            proxy=failed_proxy,
            source=sources.get(failed_key) if failed_key is not None else None,
            identity=explicit_identity
            or (proxy_identity(failed_proxy) if failed_proxy else None),
            generation=generation,
            headers=headers,
            proxies=merged,
            authorization=snapshot,
        )

    key, value = _select_proxy_entry(url, merged)
    if key is None:
        return ProxySelection(
            url=url,
            state=ProxySelectionState.DIRECT,
            reason=(
                "no_proxy bypassed the configured proxy"
                if bypassed
                else "no proxy entry applies"
            ),
            identity=explicit_identity,
            generation=generation,
            proxies=merged,
            authorization=snapshot,
        )

    source = sources.get(key)
    if value is None:
        return ProxySelection(
            url=url,
            state=ProxySelectionState.DIRECT,
            reason=f"proxy entry {key!r} was explicitly disabled",
            source=source,
            identity=explicit_identity,
            generation=generation,
            proxies=merged,
            authorization=snapshot,
        )
    if not value:
        return ProxySelection(
            url=url,
            state=ProxySelectionState.DIRECT,
            reason=f"proxy entry {key!r} is empty",
            source=source,
            identity=explicit_identity,
            generation=generation,
            proxies=merged,
            authorization=snapshot,
        )

    proxy = prepend_scheme_if_needed(value, "http")
    parsed = _proxy_parts(proxy)
    if parsed is None or parsed.hostname is None:
        return ProxySelection(
            url=url,
            state=ProxySelectionState.FAILED,
            reason="proxy URL is malformed or has no host",
            proxy=proxy,
            source=source,
            identity=explicit_identity,
            generation=generation,
            headers=headers,
            proxies=merged,
            authorization=snapshot,
        )

    identity = explicit_identity or proxy_identity(proxy)
    cache_key: tuple[Any, ...] | None
    if generation is None:
        # Keep the historical proxy-URL cache key when no authorization
        # generation is involved.
        cache_key = None
    else:
        cache_key = (proxy, identity, generation)

    return ProxySelection(
        url=url,
        state=ProxySelectionState.SELECTED,
        reason="proxy entry selected",
        proxy=proxy,
        source=source,
        identity=identity,
        generation=generation,
        cache_key=cache_key,
        headers=headers,
        proxies=merged,
        authorization=snapshot,
    )
