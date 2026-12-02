from __future__ import annotations

import typing as t
from urllib.parse import urlsplit
from urllib.parse import urlunsplit

from .exceptions import SecurityError


class TrustedHost:
    """A single host declared as part of a :class:TrustedSites mapping,
    identified by a business-declared identity name.

    Each declared host can play up to three roles, which the routing,
    request, and redirect entry points consult independently:

    -   **Service entry** (`serve`): the host may accept requests. These
        hosts are used to validate :attr:`.Request.host`.
    -   **Link destination** (`link`): the host is approved as the target
        of generated absolute links, such as
        :meth:`.MapAdapter.build` with `force_external=True` and the
        `Location` header produced by :func:`.redirect`.
    -   **Legacy switch** (`switch_to`): the host is a legacy name that
        still serves requests during a transition, but absolute links
        generated for it are switched to the declared canonical host.

    :param identity: Business-declared name for the site this host belongs
        to, such as `"help"` or `"account"`. Multiple hosts can share
        one identity.
    :param host: The `host[:port]` being declared. IDNA names are encoded.
    :param serve: Whether the host is a valid service entry point.
    :param link: Whether absolute links may be generated to the host.
    :param switch_to: Canonical `host[:port]` that generated absolute
        links should use instead of this legacy host.

    .. versionadded:: 3.2
    """

    __slots__ = ("identity", "host", "serve", "link", "switch_to")

    def __init__(
        self,
        identity: str,
        host: str,
        *,
        serve: bool = True,
        link: bool = False,
        switch_to: str | None = None,
    ) -> None:
        self.identity = identity
        self.host = _encode_host(host)
        self.serve = serve
        self.link = link
        self.switch_to = _encode_host(switch_to) if switch_to is not None else None

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(identity={self.identity!r},"
            f" host={self.host!r}, serve={self.serve!r}, link={self.link!r},"
            f" switch_to={self.switch_to!r})"
        )


def _encode_host(host: str) -> str:
    """IDNA-encode the name part of a `host[:port]` value."""
    name, sep, port = host.partition(":")
    return f"{name.encode('idna').decode('ascii')}{sep}{port}"


def _split_port(host: str) -> str:
    """Return the host name without a port, keeping IPv6 brackets intact."""
    if host.startswith("["):
        return host[: host.find("]") + 1]

    return host.partition(":")[0]


class TrustedSites:
    """An optional mapping of business-declared site identities to the
    hosts they own, used to decide which hosts may serve requests, which
    hosts may be the destination of generated absolute links, and which
    legacy hosts switch to a canonical host.

    The mapping is consulted by three entry points:

    -   :class:`.Request` validates the incoming `Host` against the
        declared service entries when its :attr:`.Request.trusted_sites`
        attribute is set.
    -   :class:`.MapAdapter` only generates absolute links to approved
        link destinations, switching legacy hosts to their canonical
        host, and never writes an undeclared host into the `Location`
        of an error or redirect response.
    -   :func:`.redirect` validates absolute target locations against the
        approved link destinations when given the mapping.

    Relative URLs are always supported and pass through unchanged.

    .. versionadded:: 3.2
    """

    def __init__(self, entries: t.Iterable[TrustedHost] = ()) -> None:
        self._hosts: dict[str, TrustedHost] = {}

        for entry in entries:
            self._hosts[entry.host] = entry

    def add(
        self,
        identity: str,
        host: str,
        *,
        serve: bool = True,
        link: bool = False,
        switch_to: str | None = None,
    ) -> TrustedHost:
        """Declare a host under a business identity. See :class:TrustedHost
        for the meaning of the parameters.

        :return: The created entry.
        """
        entry = TrustedHost(identity, host, serve=serve, link=link, switch_to=switch_to)
        self._hosts[entry.host] = entry
        return entry

    def __contains__(self, host: str) -> bool:
        return self.for_host(host) is not None

    def __iter__(self) -> t.Iterator[TrustedHost]:
        return iter(self._hosts.values())

    def __len__(self) -> int:
        return len(self._hosts)

    def for_host(self, host: str | None) -> TrustedHost | None:
        """Look up the declared entry for a `host[:port]` value. The port
        is ignored if no exact `host:port` entry matches.

        :param host: The host to look up.
        :return: The declared entry, or `None` if the host is undeclared.
        """
        if not host:
            return None

        host = host.lower()
        entry = self._hosts.get(host)

        if entry is not None:
            return entry

        return self._hosts.get(_split_port(host))

    @property
    def serve_hosts(self) -> list[str]:
        """The declared hosts that are valid service entry points, for use
        as a :attr:`.Request.trusted_hosts` list.
        """
        return [entry.host for entry in self._hosts.values() if entry.serve]

    def link_host_for(self, host: str | None) -> str | None:
        """Resolve the host that generated absolute links should use for
        the given `host[:port]`.

        A declared link destination resolves to itself. A legacy host with
        a declared `switch_to` resolves to its canonical host, following
        further switches. Anything else, including undeclared hosts and
        service entries that are not approved link destinations, resolves
        to `None`.

        :param host: The host a link would point to.
        :return: The host to use in the link, or `None` if no absolute
            link may be generated.
        """
        seen: set[str] = set()
        current = host

        while current is not None:
            entry = self.for_host(current)

            if entry is None:
                return None

            if entry.link:
                return entry.host

            if entry.switch_to is None or entry.host in seen:
                return None

            seen.add(entry.host)
            current = entry.switch_to

        return None

    def check_redirect(self, location: str) -> str:
        """Validate the target of a redirect against the declared link
        destinations, rewriting legacy hosts to their canonical host.

        Relative locations, which the client resolves against the host it
        is accessing, are returned unchanged.

        :param location: The redirect target location.
        :return: The location to use, possibly with a switched host.
        :raise .SecurityError: If the location names a host that is not an
            approved link destination.
        """
        parts = urlsplit(location)

        if not parts.netloc:
            return location

        resolved = self.link_host_for(parts.netloc)

        if resolved is None:
            raise SecurityError(
                f"Refusing to redirect to {parts.netloc!r}, which is not an"
                " approved link destination."
            )

        if resolved != parts.netloc:
            location = urlunsplit(
                (parts.scheme, resolved, parts.path, parts.query, parts.fragment)
            )

        return location

    def explain(self, location: str, current_host: str | None = None) -> str:
        """Explain the source of a `Location` target in human-readable
        terms, naming the business identity and role that authorized it.

        :param location: The `Location` value to explain.
        :param current_host: The host of the request that produced the
            response, used to explain relative locations.
        """
        parts = urlsplit(location)

        if not parts.netloc:
            if current_host is None:
                return (
                    "relative URL, resolved by the client against the host"
                    " it is accessing"
                )

            entry = self.for_host(current_host)

            if entry is None:
                return (
                    f"relative URL, resolved by the client against the"
                    f" undeclared host {current_host!r}"
                )

            return (
                f"relative URL, resolved by the client against the current"
                f" host {entry.host!r} (identity {entry.identity!r},"
                " service entry)"
            )

        entry = self.for_host(parts.netloc)

        if entry is None:
            return (
                f"rejected: host {parts.netloc!r} is not declared in the trusted sites"
            )

        roles: list[str] = []

        if entry.serve:
            roles.append("service entry")

        if entry.link:
            roles.append("approved link destination")

        if entry.switch_to is not None:
            roles.append(f"legacy host switching to {entry.switch_to!r}")

        return (
            f"identity {entry.identity!r} via host {entry.host!r} ({', '.join(roles)})"
        )

    def __repr__(self) -> str:
        return f"{type(self).__name__}({list(self._hosts.values())!r})"
