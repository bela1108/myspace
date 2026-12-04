"""
requests.identity
~~~~~~~~~~~~~~~~~

Explicit credential-identity binding for prepared requests.

A service may rotate the credentials a :class:`~requests.Session` presents,
for example when load-balancing across several supplier accounts.  An
application can prepare a batch of requests ahead of time and only send them
later, by which point the active credential may already have changed.

When identity binding is enabled, preparing a request records which session
identity the request was built for.  At send time the session verifies that:

* the same identity is still active on the session,
* the credentials captured at prepare time have not expired, and
* the bound prepared request has not already been sent.

The verification runs before the request is handed to a connection adapter,
so a request that violates the binding lifecycle is never transmitted.
Sessions without an identity keep their historical, unrestricted behaviour.
"""

from __future__ import annotations

from dataclasses import dataclass


class Identity:
    """A credential identity that a session can present to a service.

    An identity represents one logical supplier credential, such as a vendor
    API key or a service account.

    :param name: Identifier of the credential.  It is compared at send time
        to confirm the active session identity matches the one that was
        captured when the request was prepared.
    :param expires_at: Optional absolute expiry timestamp, in seconds using
        the same clock as the session (see :func:`time.time`).  ``None``
        means the credential does not expire.
    """

    name: str
    expires_at: float | None

    def __init__(self, name: str, expires_at: float | None = None) -> None:
        self.name = name
        self.expires_at = expires_at

    def is_expired(self, now: float) -> bool:
        """Return whether this identity has expired at timestamp ``now``."""
        return self.expires_at is not None and now >= self.expires_at

    def __repr__(self) -> str:
        return f"Identity(name={self.name!r}, expires_at={self.expires_at!r})"

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Identity):
            return NotImplemented
        return self.name == other.name and self.expires_at == other.expires_at

    def __hash__(self) -> int:
        return hash((self.name, self.expires_at))


@dataclass
class IdentityBinding:
    """Record of the identity captured when a request was prepared.

    The binding is attached to a :class:`~requests.PreparedRequest` and
    consulted by :meth:`requests.Session.send` before transmission.  It is
    intentionally a snapshot: rotating the session identity afterwards makes
    the binding stale rather than silently following the new identity.
    """

    identity_name: str
    expires_at: float | None
    prepared_at: float
    sent: bool = False

    def is_expired(self, now: float) -> bool:
        """Return whether the bound credentials have expired at ``now``."""
        return self.expires_at is not None and now >= self.expires_at

    def rebind_for_redirect(self) -> IdentityBinding:
        """Create a fresh binding for a redirected copy of the request.

        Each redirect hop is a distinct transmission and therefore gets its
        own single-use ``sent`` marker, while keeping the original identity
        and expiry snapshot so the lifecycle is still enforced.
        """
        return IdentityBinding(
            identity_name=self.identity_name,
            expires_at=self.expires_at,
            prepared_at=self.prepared_at,
            sent=False,
        )
