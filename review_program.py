"""Purpose-scoped review views over a single Werkzeug request.

A review program reads the same WSGI request twice: first as an
anonymous party, then -- once an approval plugin succeeds -- as an
authenticated principal. Data derived from the request (header
snapshots, parsed JSON, business context) is cached per *purpose* so
the anonymous and authenticated views never contaminate each other:

* The anonymous cache is never served to the debug page as if it were
  an authenticated request.
* The authenticated principal never leaks into the anonymous exit, not
  even after the request is sent back for rework.

Query values are derived once and shared: the initially cached query
parameters stay compatible across purpose switches. Shallow copies get
independent per-purpose stores while sharing the underlying request.
"""

from __future__ import annotations

import collections.abc as cabc
import enum
import typing as t
from dataclasses import dataclass
from dataclasses import field

from werkzeug.datastructures import CombinedMultiDict
from werkzeug.exceptions import Forbidden
from werkzeug.exceptions import HTTPException
from werkzeug.wrappers import Request

__all__ = [
    "SENSITIVE_HEADERS",
    "Principal",
    "Purpose",
    "ReviewRequest",
]


class Purpose(enum.Enum):
    """The review purpose a derived datum was produced for."""

    ANONYMOUS = "anonymous"
    AUTHENTICATED = "authenticated"


#: Headers that must never be disclosed through the anonymous exit.
SENSITIVE_HEADERS = frozenset({"authorization", "cookie", "proxy-authorization"})

#: Sentinel for "not derived yet", distinct from a parsed JSON null.
_UNSET: t.Any = object()


@dataclass(frozen=True)
class Principal:
    """An authenticated entity approved by a plugin."""

    subject: str
    display_name: str
    attributes: dict[str, t.Any] = field(default_factory=dict)

    @property
    def disclosable_fields(self) -> dict[str, t.Any]:
        """Fields the authenticated exit may disclose."""
        return {
            "subject": self.subject,
            "display_name": self.display_name,
            **self.attributes,
        }


@dataclass
class _DerivedStore:
    """Request-derived data cached for one purpose."""

    headers: dict[str, str] | None = None
    json: t.Any = _UNSET
    json_error: str | None = None
    context: dict[str, t.Any] = field(default_factory=dict)

    def shallow_copy(self) -> _DerivedStore:
        """Copy the containers so a copy's mutations stay local."""
        return _DerivedStore(
            headers=None if self.headers is None else dict(self.headers),
            json=self.json,
            json_error=self.json_error,
            context=dict(self.context),
        )


class ReviewRequest:
    """Read one WSGI request through purpose-scoped review views."""

    def __init__(self, request: Request) -> None:
        if not isinstance(request, Request):
            raise TypeError("ReviewRequest wraps a werkzeug.wrappers.Request")

        self.request = request
        self.purpose = Purpose.ANONYMOUS
        self._stores = {purpose: _DerivedStore() for purpose in Purpose}
        self._values: CombinedMultiDict[str, str] | None = None
        self._principal: Principal | None = None
        self.aborts: list[HTTPException] = []

    def __copy__(self) -> ReviewRequest:
        """Shallow copy: share the WSGI request, not the derived stores.

        The copy sees the same underlying request, cached values, and
        principal, but gets independent per-purpose stores so a debug
        page working on a copy cannot mutate the original's caches.
        """
        new = type(self).__new__(type(self))
        new.request = self.request
        new.purpose = self.purpose
        new._stores = {
            purpose: store.shallow_copy() for purpose, store in self._stores.items()
        }
        new._values = self._values
        new._principal = self._principal
        new.aborts = list(self.aborts)
        return new

    @property
    def principal(self) -> Principal | None:
        """The approved principal, or None while anonymous."""
        return self._principal

    @property
    def _store(self) -> _DerivedStore:
        return self._stores[self.purpose]

    def _snapshot_headers(self, purpose: Purpose) -> dict[str, str]:
        items = self.request.headers.items()

        if purpose is Purpose.ANONYMOUS:
            return {
                key: value
                for key, value in items
                if key.lower() not in SENSITIVE_HEADERS
            }

        return dict(items)

    def _ensure_headers(self, purpose: Purpose) -> dict[str, str]:
        store = self._stores[purpose]

        if store.headers is None:
            store.headers = self._snapshot_headers(purpose)

        return store.headers

    @property
    def headers(self) -> dict[str, str]:
        """Header snapshot disclosable under the current purpose."""
        return self._ensure_headers(self.purpose)

    @property
    def values(self) -> CombinedMultiDict[str, str]:
        """Query and form values, derived once and shared by both purposes."""
        if self._values is None:
            self._values = self.request.values

        return self._values

    def get_json(self) -> t.Any | None:
        """Parse the body as JSON for the current purpose.

        A parse failure is recorded on the current purpose's store and
        reported as None; it neither raises nor poisons the other
        purpose's cache.
        """
        store = self._store

        if store.json is _UNSET:
            try:
                store.json = self.request.get_json()
            except HTTPException as e:
                store.json = None
                store.json_error = f"{e.code}: {e.name}"

        return store.json

    @property
    def json_error(self) -> str | None:
        """The current purpose's JSON parse failure, if any."""
        return self._store.json_error

    @property
    def context(self) -> dict[str, t.Any]:
        """Business context attached to the current purpose."""
        return self._store.context

    def set_context(self, key: str, value: t.Any) -> None:
        self._store.context[key] = value

    def approve(self, plugin: cabc.Callable[[Request], Principal]) -> bool:
        """Run an approval plugin and switch to the authenticated view.

        If the plugin aborts by raising a Werkzeug HTTPException, the
        abort is recorded, the request stays anonymous, and False is
        returned. Re-approving switches the principal and resets the
        authenticated store so a previous principal's derived data
        cannot leak into the new view.
        """
        try:
            principal = plugin(self.request)
        except HTTPException as e:
            self.aborts.append(e)
            return False

        if not isinstance(principal, Principal):
            raise TypeError("approval plugins must return a Principal")

        self._principal = principal
        self.purpose = Purpose.AUTHENTICATED
        self._stores[Purpose.AUTHENTICATED] = _DerivedStore()
        return True

    def rework(self) -> None:
        """Send the request back to the anonymous purpose.

        The principal is dropped so the authenticated entity can never
        leak into the anonymous exit. The anonymous cache is kept.
        """
        self.purpose = Purpose.ANONYMOUS
        self._principal = None

    def _view(self, purpose: Purpose) -> dict[str, t.Any]:
        store = self._stores[purpose]
        return {
            "purpose": purpose.value,
            "headers": dict(self._ensure_headers(purpose)),
            "values": self.values.to_dict(flat=False),
            "json": None if store.json is _UNSET else store.json,
            "json_error": store.json_error,
            "context": dict(store.context),
        }

    def anonymous_exit(self) -> dict[str, t.Any]:
        """Fields disclosable through the anonymous exit.

        Never contains the principal, including after a rework.
        """
        return self._view(Purpose.ANONYMOUS)

    def debug_exit(self) -> dict[str, t.Any]:
        """Fields disclosable through the authenticated debug page.

        An anonymous request is never treated as an authenticated
        application here: without an approved principal this aborts
        with 403 instead of serving the anonymous cache.
        """
        if self.purpose is not Purpose.AUTHENTICATED or self._principal is None:
            raise Forbidden("debug page requires an approved principal")

        view = self._view(Purpose.AUTHENTICATED)
        view["principal"] = self._principal.disclosable_fields
        return view
