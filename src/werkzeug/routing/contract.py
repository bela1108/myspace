from __future__ import annotations

import typing as t
from dataclasses import dataclass
from dataclasses import fields
from types import MappingProxyType

if t.TYPE_CHECKING:
    from .map import Map
    from .rules import Rule


_AUTOMATIC_OPTIONS = "automatic_options"
_FRAMEWORK = "framework"
_EXPLICIT = "explicit"


def _sorted_methods(methods: frozenset[str] | None) -> list[str] | None:
    if methods is None:
        return None

    return sorted(methods)


def _normalize_domain(value: str | None) -> str | None:
    if value is None:
        return None

    return value.lower()


def _defaults_items(
    defaults: t.Mapping[str, t.Any] | None,
) -> tuple[tuple[str, t.Any], ...]:
    if not defaults:
        return ()

    return tuple(sorted((str(key), value) for key, value in defaults.items()))


def _redirect_target(rule: Rule) -> str | None:
    target = rule.redirect_to

    if target is None or isinstance(target, str):
        return target

    return getattr(target, "__qualname__", repr(target))


@dataclass(frozen=True)
class RedirectContract:
    """A redirect that routing can produce for a rule.

    ``kind`` is one of ``strict_slashes``, ``default``, ``alias``, or
    ``redirect_to``. ``explicit`` is false when routing derives the redirect
    from rule configuration such as defaults or an alias.

    .. versionadded:: 3.2
    """

    kind: str
    source: str | None = None
    target: str | None = None
    target_host: str | None = None
    target_subdomain: str | None = None
    target_endpoint: t.Any = None
    explicit: bool = False
    condition: tuple[tuple[str, t.Any], ...] = ()

    @property
    def origin(self) -> str:
        """``explicit`` or ``derived``."""
        return _EXPLICIT if self.explicit else "derived"

    def as_dict(self) -> dict[str, t.Any]:
        return {
            "kind": self.kind,
            "source": self.source,
            "target": self.target,
            "target_host": self.target_host,
            "target_subdomain": self.target_subdomain,
            "target_endpoint": self.target_endpoint,
            "explicit": self.explicit,
            "condition": dict(self.condition),
        }

    def __str__(self) -> str:
        target = self.target

        if target is None and self.target_endpoint is not None:
            target = f"endpoint {self.target_endpoint!r}"

        source = f"{self.source} -> " if self.source else ""
        return f"{source}{target or '?'} ({self.kind})"


@dataclass(frozen=True)
class RouteContract:
    """A comparable description of one registered rule.

    ``methods`` is the effective method surface shown to the outside world,
    including methods added by the framework. ``explicit_methods`` is what the
    rule was registered with. ``method_origins`` records where each effective
    method came from. A rule with ``methods=None`` accepts any method, so no
    concrete method surface is listed.

    .. versionadded:: 3.2
    """

    host: str | None
    subdomain: str | None
    rule: str
    endpoint: t.Any
    methods: frozenset[str] | None
    explicit_methods: frozenset[str] | None
    derived_methods: frozenset[str]
    method_origins: t.Mapping[str, str]
    alias: bool = False
    alias_of: str | None = None
    websocket: bool = False
    build_only: bool = False
    strict_slashes: bool = False
    merge_slashes: bool = False
    defaults: tuple[tuple[str, t.Any], ...] = ()
    redirect: RedirectContract | None = None
    redirects: tuple[RedirectContract, ...] = ()
    registration: str = _EXPLICIT

    @property
    def path(self) -> str:
        """Alias for :attr:`rule`."""
        return self.rule

    @property
    def origins(self) -> dict[str, str]:
        """A mapping of each effective method to its origin."""
        return dict(self.method_origins)

    @property
    def default_methods(self) -> frozenset[str] | None:
        """Alias for :attr:`explicit_methods`."""
        return self.explicit_methods

    @property
    def declared_methods(self) -> frozenset[str] | None:
        """Alias for :attr:`explicit_methods`."""
        return self.explicit_methods

    @property
    def framework_methods(self) -> frozenset[str]:
        """Alias for :attr:`derived_methods`."""
        return self.derived_methods

    @property
    def framework_added_methods(self) -> frozenset[str]:
        """Alias for :attr:`derived_methods`."""
        return self.derived_methods

    @property
    def method_surface(self) -> frozenset[str] | None:
        """Alias for :attr:`methods`."""
        return self.methods

    @property
    def origin(self) -> str:
        """The registration origin, currently always ``explicit`` for routes."""
        return self.registration

    @property
    def identity(self) -> tuple[t.Any, ...]:
        """The stable identity used to match routes in a diff."""
        return (
            self.host,
            self.subdomain,
            self.rule,
            repr(self.endpoint),
            self.alias,
            self.websocket,
            self.build_only,
        )

    def as_dict(self) -> dict[str, t.Any]:
        return {
            "host": self.host,
            "subdomain": self.subdomain,
            "path": self.rule,
            "rule": self.rule,
            "endpoint": self.endpoint,
            "alias": self.alias,
            "alias_of": self.alias_of,
            "methods": _sorted_methods(self.methods),
            "explicit_methods": _sorted_methods(self.explicit_methods),
            "derived_methods": sorted(self.derived_methods),
            "method_origins": dict(self.method_origins),
            "registration": self.registration,
            "websocket": self.websocket,
            "build_only": self.build_only,
            "strict_slashes": self.strict_slashes,
            "merge_slashes": self.merge_slashes,
            "defaults": dict(self.defaults),
            "redirect": None if self.redirect is None else self.redirect.as_dict(),
            "redirects": [redirect.as_dict() for redirect in self.redirects],
        }

    def __getitem__(self, key: str) -> t.Any:
        return self.as_dict()[key]

    def __str__(self) -> str:
        domain = self.host if self.host is not None else self.subdomain
        prefix = f"{domain} " if domain else ""
        method_text = (
            "any method" if self.methods is None else ", ".join(sorted(self.methods))
        )
        return f"{prefix}{self.rule} -> {self.endpoint!r} [{method_text}]"


def _method_contract(
    rule: Rule, automatic_options: bool
) -> tuple[
    frozenset[str] | None,
    frozenset[str] | None,
    frozenset[str],
    t.Mapping[str, str],
]:
    explicit = rule.explicit_methods

    if rule.methods is None:
        return None, None, frozenset(), MappingProxyType({})

    methods = set(rule.methods)
    origins = {method: _EXPLICIT for method in explicit or methods}

    for method in methods - set(origins):
        if method == "HEAD" and "GET" in origins:
            origins[method] = "GET"
        else:
            origins[method] = _FRAMEWORK

    if (
        automatic_options
        and not rule.websocket
        and not rule.build_only
        and "OPTIONS" not in explicit
    ):
        methods.add("OPTIONS")
        origins["OPTIONS"] = _AUTOMATIC_OPTIONS

    derived = frozenset(
        method for method, origin in origins.items() if origin != _EXPLICIT
    )
    return (
        frozenset(methods),
        explicit,
        derived,
        MappingProxyType(dict(sorted(origins.items()))),
    )


def _rule_domain(rule: Rule, map: Map) -> tuple[str | None, str | None]:
    if map.subdomain_matching:
        return None, _normalize_domain(rule.subdomain or "")

    if map.host_matching:
        return _normalize_domain(rule.host), None

    return None, None


def _rule_contract(
    rule: Rule,
    map: Map,
    automatic_options: bool,
    rules_by_endpoint: dict[t.Any, list[Rule]],
) -> RouteContract:
    host, subdomain = _rule_domain(rule, map)

    methods, explicit, derived, origins = _method_contract(rule, automatic_options)
    redirects: list[RedirectContract] = []

    if rule.strict_slashes and rule.rule != "/" and rule.rule.endswith("/"):
        redirects.append(
            RedirectContract(
                kind="strict_slashes",
                source=rule.rule[:-1],
                target=rule.rule,
                target_host=host,
                target_subdomain=subdomain,
                target_endpoint=rule.endpoint,
                explicit=False,
            )
        )

    canonical: Rule | None = None

    if rule.alias:
        for candidate in rules_by_endpoint.get(rule.endpoint, ()):
            if (
                candidate is not rule
                and not candidate.alias
                and candidate.arguments == rule.arguments
                and candidate.subdomain == rule.subdomain
                and candidate.host == rule.host
            ):
                canonical = candidate
                break

        target_host, target_subdomain = (
            (host, subdomain) if canonical is None else _rule_domain(canonical, map)
        )

        redirects.append(
            RedirectContract(
                kind="alias",
                source=rule.rule,
                target=None if canonical is None else canonical.rule,
                target_host=target_host,
                target_subdomain=target_subdomain,
                target_endpoint=rule.endpoint,
                explicit=False,
            )
        )

    if rule.redirect_to is not None:
        redirects.append(
            RedirectContract(
                kind="redirect_to",
                source=rule.rule,
                target=_redirect_target(rule),
                target_host=host,
                target_subdomain=subdomain,
                target_endpoint=rule.endpoint,
                explicit=True,
            )
        )

    if map.redirect_defaults:
        for candidate in rules_by_endpoint.get(rule.endpoint, ()):
            if candidate is rule:
                break

            if (
                not candidate.build_only
                and candidate.defaults
                and candidate.arguments == rule.arguments
                and candidate._trace != rule._trace
            ):
                target_host, target_subdomain = _rule_domain(candidate, map)
                redirects.append(
                    RedirectContract(
                        kind="default",
                        source=rule.rule,
                        target=candidate.rule,
                        target_host=target_host,
                        target_subdomain=target_subdomain,
                        target_endpoint=rule.endpoint,
                        explicit=False,
                        condition=_defaults_items(candidate.defaults),
                    )
                )

    redirects.sort(
        key=lambda item: (
            item.kind,
            item.source or "",
            item.target or "",
            repr(item.condition),
        )
    )
    return RouteContract(
        host=host,
        subdomain=subdomain,
        rule=rule.rule,
        endpoint=rule.endpoint,
        methods=methods,
        explicit_methods=explicit,
        derived_methods=derived,
        method_origins=origins,
        alias=rule.alias,
        alias_of=None if canonical is None else canonical.rule,
        websocket=rule.websocket,
        build_only=rule.build_only,
        strict_slashes=bool(rule.strict_slashes),
        merge_slashes=bool(rule.merge_slashes),
        defaults=_defaults_items(rule.defaults),
        redirect=redirects[0] if redirects else None,
        redirects=tuple(redirects),
    )


def _route_sort_key(route: RouteContract) -> tuple[t.Any, ...]:
    return (
        route.host or "",
        route.subdomain or "",
        route.rule,
        repr(route.endpoint),
        route.alias,
        route.websocket,
        route.build_only,
        _sorted_methods(route.methods) or [],
    )


@dataclass(frozen=True)
class RoutingContract:
    """A deterministic, comparable view of a :class:`Map`.

    Rules are sorted by their semantic identity, so changing registration order
    does not change the contract when it does not change routing behavior. Each
    route keeps its host and subdomain, alias link, and method provenance.
    Redirects that routing derives from defaults, aliases, or strict slashes are
    included on the route that triggers them.

    .. versionadded:: 3.2
    """

    routes: tuple[RouteContract, ...]
    host_matching: bool = False
    subdomain_matching: bool = True
    default_subdomain: str = ""
    automatic_options: bool = True
    redirect_defaults: bool = True
    strict_slashes: bool = True
    merge_slashes: bool = True

    def __post_init__(self) -> None:
        from .map import Map

        if isinstance(self.routes, Map):
            built = type(self).from_map(
                self.routes, automatic_options=self.automatic_options
            )
            object.__setattr__(self, "routes", built.routes)
            object.__setattr__(self, "host_matching", built.host_matching)
            object.__setattr__(self, "subdomain_matching", built.subdomain_matching)
            object.__setattr__(self, "default_subdomain", built.default_subdomain)
            object.__setattr__(self, "redirect_defaults", built.redirect_defaults)
            object.__setattr__(self, "strict_slashes", built.strict_slashes)
            object.__setattr__(self, "merge_slashes", built.merge_slashes)
        elif not isinstance(self.routes, tuple):
            object.__setattr__(self, "routes", tuple(self.routes))

    @classmethod
    def from_map(cls, map: Map, *, automatic_options: bool = True) -> RoutingContract:
        map.update()
        rules = list(map.iter_rules())
        rules_by_endpoint: dict[t.Any, list[Rule]] = {}

        for rule in rules:
            rules_by_endpoint.setdefault(rule.endpoint, []).append(rule)

        for endpoint_rules in rules_by_endpoint.values():
            endpoint_rules.sort(
                key=lambda rule: (
                    rule.build_compare_key(),
                    rule.rule,
                    repr(rule.endpoint),
                    rule.subdomain or "",
                    rule.host or "",
                )
            )

        routes = tuple(
            sorted(
                (
                    _rule_contract(rule, map, automatic_options, rules_by_endpoint)
                    for rule in rules
                ),
                key=_route_sort_key,
            )
        )
        return cls(
            routes=routes,
            host_matching=map.host_matching,
            subdomain_matching=map.subdomain_matching,
            default_subdomain=map.default_subdomain,
            automatic_options=automatic_options,
            redirect_defaults=map.redirect_defaults,
            strict_slashes=map.strict_slashes,
            merge_slashes=map.merge_slashes,
        )

    @property
    def entries(self) -> tuple[RouteContract, ...]:
        """Alias for :attr:`routes`."""
        return self.routes

    @property
    def rules(self) -> tuple[RouteContract, ...]:
        """Alias for :attr:`routes`."""
        return self.routes

    @property
    def hosts(self) -> tuple[str, ...]:
        """The distinct effective hosts or subdomains in the contract."""
        hosts = {
            route.host if route.host is not None else route.subdomain or ""
            for route in self.routes
        }
        return tuple(sorted(hosts))

    def by_host(self) -> dict[str, tuple[RouteContract, ...]]:
        """Group routes by their effective host or subdomain."""
        groups: dict[str, list[RouteContract]] = {}

        for route in self.routes:
            key = route.host if route.host is not None else route.subdomain or ""
            groups.setdefault(key, []).append(route)

        return {key: tuple(routes) for key, routes in groups.items()}

    def __iter__(self) -> t.Iterator[RouteContract]:
        return iter(self.routes)

    def __len__(self) -> int:
        return len(self.routes)

    def __bool__(self) -> bool:
        return bool(self.routes)

    def __getitem__(self, key: int | slice | str) -> t.Any:
        if isinstance(key, (int, slice)):
            return self.routes[key]

        data = self.as_dict()

        if key in data:
            return data[key]

        groups = self.by_host()

        if key in groups:
            return groups[key]

        raise KeyError(key)

    def __contains__(self, item: object) -> bool:
        if isinstance(item, RouteContract):
            return item in self.routes

        if isinstance(item, str):
            return item in self.hosts

        return False

    def as_dict(self) -> dict[str, t.Any]:
        return {
            "host_matching": self.host_matching,
            "subdomain_matching": self.subdomain_matching,
            "default_subdomain": self.default_subdomain,
            "automatic_options": self.automatic_options,
            "redirect_defaults": self.redirect_defaults,
            "strict_slashes": self.strict_slashes,
            "merge_slashes": self.merge_slashes,
            "routes": [route.as_dict() for route in self.routes],
        }

    def to_dict(self) -> dict[str, t.Any]:
        return self.as_dict()

    def routes_as_dict(self) -> list[dict[str, t.Any]]:
        return [route.as_dict() for route in self.routes]

    def to_list(self) -> list[dict[str, t.Any]]:
        return self.routes_as_dict()

    def describe(self) -> list[str]:
        return [str(route) for route in self.routes]

    render = describe

    def diff(
        self,
        other: RoutingContract | Map,
        *,
        automatic_options: bool | None = None,
    ) -> ContractDiff:
        options = (
            self.automatic_options if automatic_options is None else automatic_options
        )
        other_contract = _coerce_contract(other, options)
        return _diff_contracts(self, other_contract)

    compare = diff

    def __str__(self) -> str:
        return "\n".join(self.describe())


@dataclass(frozen=True)
class RouteChange:
    """A change to one route in a :class:`ContractDiff`.

    ``added_methods`` and ``removed_methods`` are the concrete method surface
    changes. ``field_changes`` contains other changed fields as
    ``(name, before, after)`` tuples. Host and subdomain are part of the route
    identity, so a change is attributed only to the host on which it happened.

    .. versionadded:: 3.2
    """

    kind: str
    host: str | None
    subdomain: str | None
    rule: str
    endpoint: t.Any
    before: RouteContract | None = None
    after: RouteContract | None = None
    added_methods: frozenset[str] = frozenset()
    removed_methods: frozenset[str] = frozenset()
    added_explicit_methods: frozenset[str] = frozenset()
    removed_explicit_methods: frozenset[str] = frozenset()
    added_derived_methods: frozenset[str] = frozenset()
    removed_derived_methods: frozenset[str] = frozenset()
    field_changes: tuple[tuple[str, t.Any, t.Any], ...] = ()

    @property
    def change_type(self) -> str:
        """Alias for :attr:`kind`."""
        return self.kind

    @property
    def changes(self) -> dict[str, dict[str, t.Any]]:
        return {
            name: {"before": before, "after": after}
            for name, before, after in self.field_changes
        }

    @property
    def method_changed(self) -> bool:
        return bool(self.added_methods or self.removed_methods)

    def as_dict(self) -> dict[str, t.Any]:
        return {
            "kind": self.kind,
            "host": self.host,
            "subdomain": self.subdomain,
            "rule": self.rule,
            "endpoint": self.endpoint,
            "added_methods": sorted(self.added_methods),
            "removed_methods": sorted(self.removed_methods),
            "added_explicit_methods": sorted(self.added_explicit_methods),
            "removed_explicit_methods": sorted(self.removed_explicit_methods),
            "added_derived_methods": sorted(self.added_derived_methods),
            "removed_derived_methods": sorted(self.removed_derived_methods),
            "changes": self.changes,
        }

    def __getitem__(self, key: str) -> t.Any:
        return self.as_dict()[key]

    def __str__(self) -> str:
        domain = self.host if self.host is not None else self.subdomain
        prefix = f"{domain} " if domain else ""
        method_parts = []

        if self.added_methods:
            method_parts.append(f"+{'/'.join(sorted(self.added_methods))}")

        if self.removed_methods:
            method_parts.append(f"-{'/'.join(sorted(self.removed_methods))}")

        if method_parts:
            details = "methods " + ", ".join(method_parts)
        elif self.field_changes:
            details = ", ".join(
                f"{name}: {before!r} -> {after!r}"
                for name, before, after in self.field_changes
            )
        else:
            details = "route changed"

        return f"{self.kind} {prefix}{self.rule} -> {self.endpoint!r}: {details}"


@dataclass(frozen=True)
class ContractDiff:
    """The result of comparing two routing contracts.

    Iterating yields :class:`RouteChange` objects. ``added_methods`` and
    ``removed_methods`` are the union of method changes across all routes.

    .. versionadded:: 3.2
    """

    changes: tuple[RouteChange, ...]

    @property
    def added(self) -> tuple[RouteChange, ...]:
        return tuple(change for change in self.changes if change.kind == "added")

    @property
    def removed(self) -> tuple[RouteChange, ...]:
        return tuple(change for change in self.changes if change.kind == "removed")

    @property
    def modified(self) -> tuple[RouteChange, ...]:
        return tuple(change for change in self.changes if change.kind == "modified")

    @property
    def method_changes(self) -> tuple[RouteChange, ...]:
        return tuple(change for change in self.changes if change.method_changed)

    @property
    def has_changes(self) -> bool:
        return bool(self.changes)

    @property
    def added_methods(self) -> frozenset[str]:
        return frozenset().union(*(change.added_methods for change in self.changes))

    @property
    def removed_methods(self) -> frozenset[str]:
        return frozenset().union(*(change.removed_methods for change in self.changes))

    def __iter__(self) -> t.Iterator[RouteChange]:
        return iter(self.changes)

    def __len__(self) -> int:
        return len(self.changes)

    def __bool__(self) -> bool:
        return bool(self.changes)

    def __getitem__(self, key: int | slice) -> t.Any:
        return self.changes[key]

    def __contains__(self, item: object) -> bool:
        if isinstance(item, str):
            return item in self.added_methods or item in self.removed_methods

        return item in self.changes

    def as_dict(self) -> dict[str, t.Any]:
        return {
            "changes": [change.as_dict() for change in self.changes],
            "added_methods": sorted(self.added_methods),
            "removed_methods": sorted(self.removed_methods),
        }

    def describe(self) -> list[str]:
        return [str(change) for change in self.changes]

    render = describe

    def __str__(self) -> str:
        return "\n".join(self.describe())


def _coerce_contract(
    value: RoutingContract | Map, automatic_options: bool
) -> RoutingContract:
    if isinstance(value, RoutingContract):
        return value

    return RoutingContract.from_map(value, automatic_options=automatic_options)


_IGNORED_CHANGE_FIELDS = {
    "host",
    "subdomain",
    "rule",
    "endpoint",
    "methods",
    "explicit_methods",
    "derived_methods",
    "method_origins",
}


def _method_delta(
    before: frozenset[str] | None, after: frozenset[str] | None
) -> tuple[frozenset[str], frozenset[str]]:
    if before is None or after is None:
        return frozenset(), frozenset()

    return after - before, before - after


def _route_change(before: RouteContract, after: RouteContract) -> RouteChange | None:
    added, removed = _method_delta(before.methods, after.methods)
    added_explicit, removed_explicit = _method_delta(
        before.explicit_methods, after.explicit_methods
    )
    added_derived, removed_derived = _method_delta(
        before.derived_methods, after.derived_methods
    )
    field_changes = []

    for field in fields(RouteContract):
        if field.name in _IGNORED_CHANGE_FIELDS:
            continue

        before_value = getattr(before, field.name)
        after_value = getattr(after, field.name)

        if before_value != after_value:
            field_changes.append((field.name, before_value, after_value))

    if before.methods != after.methods:
        field_changes.append(("methods", before.methods, after.methods))

    if before.explicit_methods != after.explicit_methods:
        field_changes.append(
            ("explicit_methods", before.explicit_methods, after.explicit_methods)
        )

    if before.derived_methods != after.derived_methods:
        field_changes.append(
            ("derived_methods", before.derived_methods, after.derived_methods)
        )

    if not (added or removed or field_changes):
        return None

    field_changes.sort(key=lambda item: item[0])
    return RouteChange(
        kind="modified",
        host=after.host,
        subdomain=after.subdomain,
        rule=after.rule,
        endpoint=after.endpoint,
        before=before,
        after=after,
        added_methods=added,
        removed_methods=removed,
        added_explicit_methods=added_explicit,
        removed_explicit_methods=removed_explicit,
        added_derived_methods=added_derived,
        removed_derived_methods=removed_derived,
        field_changes=tuple(field_changes),
    )


def _added_change(route: RouteContract) -> RouteChange:
    return RouteChange(
        kind="added",
        host=route.host,
        subdomain=route.subdomain,
        rule=route.rule,
        endpoint=route.endpoint,
        after=route,
        added_methods=route.methods or frozenset(),
        added_explicit_methods=route.explicit_methods or frozenset(),
        added_derived_methods=route.derived_methods,
    )


def _removed_change(route: RouteContract) -> RouteChange:
    return RouteChange(
        kind="removed",
        host=route.host,
        subdomain=route.subdomain,
        rule=route.rule,
        endpoint=route.endpoint,
        before=route,
        removed_methods=route.methods or frozenset(),
        removed_explicit_methods=route.explicit_methods or frozenset(),
        removed_derived_methods=route.derived_methods,
    )


def _diff_contracts(before: RoutingContract, after: RoutingContract) -> ContractDiff:
    before_routes = {route.identity: route for route in before.routes}
    after_routes = {route.identity: route for route in after.routes}
    changes = []

    for identity, route in before_routes.items():
        other = after_routes.get(identity)

        if other is None:
            changes.append(_removed_change(route))
            continue

        change = _route_change(route, other)

        if change is not None:
            changes.append(change)

    for identity, route in after_routes.items():
        if identity not in before_routes:
            changes.append(_added_change(route))

    changes.sort(
        key=lambda change: (
            change.host or "",
            change.subdomain or "",
            change.rule,
            repr(change.endpoint),
            change.kind,
        )
    )
    return ContractDiff(changes=tuple(changes))


def routing_contract(map: Map, *, automatic_options: bool = True) -> RoutingContract:
    """Create a :class:`RoutingContract` from a map.

    .. versionadded:: 3.2
    """
    return RoutingContract.from_map(map, automatic_options=automatic_options)


def compare_routing_maps(
    before: Map, after: Map, *, automatic_options: bool = True
) -> ContractDiff:
    """Compare two maps by their routing contracts.

    .. versionadded:: 3.2
    """
    return RoutingContract.from_map(before, automatic_options=automatic_options).diff(
        RoutingContract.from_map(after, automatic_options=automatic_options)
    )


MapContract = RoutingContract
RoutingContractMap = RoutingContract
RouteEntry = RouteContract
ContractRoute = RouteContract
map_contract = routing_contract
