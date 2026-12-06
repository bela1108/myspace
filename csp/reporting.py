from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from django.conf import settings

from csp.constants import HEADER_REPORT_TO

if TYPE_CHECKING:
    from django.http import HttpRequest, HttpResponseBase

    from csp.middleware import PolicyParts

# Report audience / disclosure classes.
#
# ``public`` pages may keep the approved, ordinary report recipient.
# ``internal`` pages are restricted and may only report to the security team.
# ``external`` is the outsourced duty desk which is only cleared for minimal
# information and therefore only receives the purpose-scoped report group.
AUDIENCE_PUBLIC = "public"
AUDIENCE_INTERNAL = "internal"
AUDIENCE_EXTERNAL = "external"

_AUDIENCE_ALIASES: dict[str, str] = {
    # Public / approved ordinary recipients.
    "public": AUDIENCE_PUBLIC,
    "ordinary": AUDIENCE_PUBLIC,
    "approved": AUDIENCE_PUBLIC,
    "default": AUDIENCE_PUBLIC,
    "open": AUDIENCE_PUBLIC,
    "general": AUDIENCE_PUBLIC,
    "common": AUDIENCE_PUBLIC,
    "公开": AUDIENCE_PUBLIC,
    "公众": AUDIENCE_PUBLIC,
    "普通": AUDIENCE_PUBLIC,
    # Internal security team / restricted pages.
    "internal": AUDIENCE_INTERNAL,
    "security": AUDIENCE_INTERNAL,
    "secure": AUDIENCE_INTERNAL,
    "restricted": AUDIENCE_INTERNAL,
    "private": AUDIENCE_INTERNAL,
    "staff": AUDIENCE_INTERNAL,
    "safety": AUDIENCE_INTERNAL,
    "team": AUDIENCE_INTERNAL,
    "security-team": AUDIENCE_INTERNAL,
    "security_team": AUDIENCE_INTERNAL,
    "安全": AUDIENCE_INTERNAL,
    "安全班": AUDIENCE_INTERNAL,
    "安保": AUDIENCE_INTERNAL,
    "内部": AUDIENCE_INTERNAL,
    "受限": AUDIENCE_INTERNAL,
    # External outsourced duty desk / minimal-information recipients.
    "external": AUDIENCE_EXTERNAL,
    "vendor": AUDIENCE_EXTERNAL,
    "vendors": AUDIENCE_EXTERNAL,
    "outsourced": AUDIENCE_EXTERNAL,
    "outsource": AUDIENCE_EXTERNAL,
    "contractor": AUDIENCE_EXTERNAL,
    "third-party": AUDIENCE_EXTERNAL,
    "third_party": AUDIENCE_EXTERNAL,
    "thirdparty": AUDIENCE_EXTERNAL,
    "limited": AUDIENCE_EXTERNAL,
    "minimal": AUDIENCE_EXTERNAL,
    "desk": AUDIENCE_EXTERNAL,
    "duty-desk": AUDIENCE_EXTERNAL,
    "duty_desk": AUDIENCE_EXTERNAL,
    "外协": AUDIENCE_EXTERNAL,
    "外协值班台": AUDIENCE_EXTERNAL,
    "外包": AUDIENCE_EXTERNAL,
    "值班台": AUDIENCE_EXTERNAL,
}

# Policy-level keys (inside ``CONTENT_SECURITY_POLICY`` /
# ``CONTENT_SECURITY_POLICY_REPORT_ONLY``) that configure named report groups.
REPORT_GROUPS_KEYS = (
    "REPORT_GROUPS",
    "REPORT_ENDPOINT_GROUPS",
    "REPORT_DESTINATION_GROUPS",
    "REPORT_DESTINATIONS",
)

# Prefix -> audience routing for the response's actual audience.
REPORT_AUDIENCE_PREFIX_KEYS = (
    "REPORT_AUDIENCE_PREFIXES",
    "REPORT_PURPOSE_PREFIXES",
    "AUDIENCE_PREFIXES",
    "REPORT_AUDIENCES",
)

# Prefix -> explicit report group name routing.
REPORT_GROUP_PREFIX_KEYS = (
    "REPORT_GROUP_PREFIXES",
    "REPORT_GROUP_ROUTES",
    "REPORT_DESTINATION_PREFIXES",
)

# Optional global settings fallback for report group definitions.
GLOBAL_REPORT_GROUPS_SETTINGS = (
    "CSP_REPORT_GROUPS",
    "CSP_REPORT_ENDPOINT_GROUPS",
    "CSP_REPORT_DESTINATIONS",
)

_MISSING = object()


class ReportGroupConfigError(ValueError):
    """Raised when a report group configuration entry cannot be interpreted."""


def normalize_audience(value: Any) -> str | None:
    """Normalize an audience/purpose label to ``public``, ``internal`` or ``external``.

    Returns ``None`` for empty/unknown labels so callers can decide how to handle them.
    """
    if value is None:
        return None
    text = str(value).strip().lower().replace(" ", "-")
    if not text:
        return None
    return _AUDIENCE_ALIASES.get(text)


def infer_audience(value: Any) -> str | None:
    """Normalize an audience label, falling back to keyword containment.

    This accepts group names such as ``csp-security`` or ``csp-vendor-desk``
    that embed the purpose vocabulary without matching an alias exactly.
    """
    normalized = normalize_audience(value)
    if normalized is not None:
        return normalized
    if value is None:
        return None
    text = str(value).lower()
    for alias, canonical in sorted(_AUDIENCE_ALIASES.items(), key=lambda item: len(item[0]), reverse=True):
        if alias in text:
            return canonical
    return None


@dataclass(frozen=True)
class ReportEndpoint:
    """A single Reporting API endpoint URL inside a named endpoint group."""

    url: str


@dataclass(frozen=True)
class ReportGroup:
    """A named CSP report destination with its report purpose / audience constraint.

    ``name`` is the endpoint group name referenced by the CSP ``report-to`` directive and
    emitted in the ``Report-To`` response header. ``report_uris`` are the legacy
    ``report-uri`` destinations for the same purpose.
    """

    name: str
    purpose: str = AUDIENCE_PUBLIC
    report_uris: tuple[str, ...] = ()
    endpoints: tuple[ReportEndpoint, ...] = ()
    report_to: str | None = None
    max_age: int | None = None
    approved: bool = True
    origin: str = ""
    prefixes: tuple[str, ...] = ()

    @property
    def group_name(self) -> str:
        """The name used by the ``report-to`` directive / ``Report-To`` header."""
        return self.report_to or self.name

    @property
    def destination_urls(self) -> tuple[str, ...]:
        return (*self.report_uris, *(endpoint.url for endpoint in self.endpoints))

    def report_to_header_value(self) -> str:
        """Serialize this group as a single ``Report-To`` header group object."""
        group: dict[str, Any] = {"group": self.group_name}
        if self.max_age is not None:
            group["max_age"] = self.max_age
        if self.endpoints:
            group["endpoints"] = [{"url": endpoint.url} for endpoint in self.endpoints]
        return json.dumps(group, separators=(",", ":"))


@dataclass(frozen=True)
class ReportGroupIssue:
    """A validation problem with the optional report purpose configuration."""

    code: str
    message: str
    group: str | None = None


@dataclass
class ReportPolicyConfig:
    """The resolved report-purpose configuration for one CSP policy (enforce or report-only)."""

    report_only: bool
    policy: dict[str, Any] = field(default_factory=dict)
    groups: list[ReportGroup] = field(default_factory=list)
    audience_prefixes: tuple[tuple[str, str], ...] = ()
    group_prefixes: tuple[tuple[str, str], ...] = ()
    default_audience: str = AUDIENCE_PUBLIC
    configured: bool = False


@dataclass
class ReportConstraint:
    """The resolved report-purpose constraint for one response and one CSP policy pass."""

    active: bool
    report_only: bool
    audience: str | None = None
    group_hint: str | None = None
    group: ReportGroup | None = None
    issues: tuple[ReportGroupIssue, ...] = ()
    reporting_suppressed: bool = False

    @property
    def enforce(self) -> bool:
        """Whether the final CSP/Report-To headers must be rewritten to the selected group."""
        return self.group is not None and bool(self.group.destination_urls)


def _coerce_string_tuple(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, (list, tuple, set)):
        return tuple(str(item) for item in value if item is not None and str(item).strip())
    return (str(value),)


def _coerce_endpoints(value: Any) -> tuple[ReportEndpoint, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (ReportEndpoint(value),)
    if isinstance(value, Mapping):
        url = value.get("url") or value.get("uri") or value.get("endpoint")
        return (ReportEndpoint(str(url)),) if url else ()

    endpoints: list[ReportEndpoint] = []
    if isinstance(value, (list, tuple, set)):
        for item in value:
            if isinstance(item, str):
                endpoints.append(ReportEndpoint(item))
            elif isinstance(item, Mapping):
                url = item.get("url") or item.get("uri") or item.get("endpoint")
                if url:
                    endpoints.append(ReportEndpoint(str(url)))
    return tuple(endpoints)


def _build_group(entry: Mapping[str, Any], *, origin: str = "") -> ReportGroup:
    name = entry.get("name") or entry.get("group") or entry.get("group_name")
    if name is None or str(name).strip() == "":
        raise ReportGroupConfigError(f"Report group configuration in {origin or 'settings'} is missing a 'name': {dict(entry)!r}")
    name = str(name)

    purpose_raw = entry.get("purpose") or entry.get("audience") or entry.get("audience_level") or entry.get("level")
    purpose = infer_audience(purpose_raw) or (str(purpose_raw) if purpose_raw else AUDIENCE_PUBLIC)

    report_uris = _coerce_string_tuple(entry.get("report-uri", entry.get("report_uri", entry.get("uri"))))
    endpoints = _coerce_endpoints(entry.get("endpoints"))
    if not endpoints and entry.get("url"):
        endpoints = (ReportEndpoint(str(entry["url"])),)
    if not report_uris:
        # A group may describe a single collector URL that serves both reporting mechanisms.
        report_uris = tuple(endpoint.url for endpoint in endpoints)

    max_age_raw = entry.get("max_age", entry.get("max-age"))
    max_age = int(max_age_raw) if max_age_raw is not None else None

    prefixes = _coerce_string_tuple(entry.get("prefixes", entry.get("paths", entry.get("url_prefixes", entry.get("url-prefixes")))))

    return ReportGroup(
        name=name,
        purpose=purpose,
        report_uris=report_uris,
        endpoints=endpoints,
        report_to=(str(entry["report-to"]) if entry.get("report-to") else str(entry["report_to"]) if entry.get("report_to") else None),
        max_age=max_age,
        approved=bool(entry.get("approved", True)),
        origin=origin,
        prefixes=prefixes,
    )


def coerce_report_groups(raw: Any, *, origin: str = "settings") -> list[ReportGroup]:
    """Coerce ``REPORT_GROUPS`` configuration into a list of :class:`ReportGroup`.

    Accepts a list of group mappings, a mapping of ``name -> group config``, or a
    single group mapping. Duplicate names are preserved so validation can report them.
    """
    if raw is None:
        return []
    if isinstance(raw, ReportGroup):
        return [raw]
    if isinstance(raw, Mapping):
        # A single group mapping may itself carry a ``name``; otherwise treat the
        # mapping keys as group names (``{"security": {...}, "vendor": {...}}``).
        if "name" in raw or "group" in raw:
            return [_build_group(raw, origin=origin)]
        groups: list[ReportGroup] = []
        for group_name, config in raw.items():
            if isinstance(config, Mapping):
                entry = dict(config)
                entry.setdefault("name", group_name)
                entry.setdefault("purpose", group_name)
                groups.append(_build_group(entry, origin=f"{origin}.{group_name}"))
            elif config is not None:
                groups.append(_build_group({"name": group_name, "report-uri": config}, origin=f"{origin}.{group_name}"))
        return groups
    if isinstance(raw, (list, tuple)):
        groups = []
        for index, entry in enumerate(raw):
            if isinstance(entry, ReportGroup):
                groups.append(entry)
            elif isinstance(entry, Mapping):
                groups.append(_build_group(entry, origin=f"{origin}[{index}]"))
            else:
                raise ReportGroupConfigError(f"Report group entry #{index} in {origin} must be a mapping, got {type(entry).__name__}.")
        return groups
    raise ReportGroupConfigError(f"Unsupported REPORT_GROUPS value in {origin}: {type(raw).__name__}")


def _coerce_prefix_routes(raw: Any) -> tuple[tuple[str, str], ...]:
    routes: list[tuple[str, str]] = []
    if isinstance(raw, Mapping):
        routes.extend((str(prefix), str(target)) for prefix, target in raw.items())
    elif isinstance(raw, (list, tuple)):
        for entry in raw:
            if isinstance(entry, Mapping):
                prefix = entry.get("prefix") or entry.get("path") or entry.get("url")
                target = entry.get("audience") or entry.get("purpose") or entry.get("group") or entry.get("name")
                if prefix and target:
                    routes.append((str(prefix), str(target)))
            elif isinstance(entry, (list, tuple)) and len(entry) == 2:
                routes.append((str(entry[0]), str(entry[1])))
    # Longest prefix first so more specific routes win.
    return tuple(sorted(routes, key=lambda route: len(route[0]), reverse=True))


def _first_present(mapping: Mapping[str, Any], keys: Sequence[str]) -> Any:
    for key in keys:
        if key in mapping and mapping[key] is not None:
            return mapping[key]
    return _MISSING


def _policy_settings(report_only: bool) -> dict[str, Any]:
    setting_name = "CONTENT_SECURITY_POLICY_REPORT_ONLY" if report_only else "CONTENT_SECURITY_POLICY"
    policy = getattr(settings, setting_name, None)
    return policy if isinstance(policy, Mapping) else {}


def load_report_policy_config(*, report_only: bool = False) -> ReportPolicyConfig:
    """Load and normalize the optional report-purpose configuration for a policy."""
    policy = _policy_settings(report_only)
    directives = policy.get("DIRECTIVES") if isinstance(policy.get("DIRECTIVES"), Mapping) else {}

    raw_groups = _first_present(policy, REPORT_GROUPS_KEYS)
    if raw_groups is _MISSING:
        raw_groups = _first_present(directives, REPORT_GROUPS_KEYS)
    if raw_groups is _MISSING:
        for setting_name in GLOBAL_REPORT_GROUPS_SETTINGS:
            if hasattr(settings, setting_name) and getattr(settings, setting_name) is not None:
                raw_groups = getattr(settings, setting_name)
                break

    raw_audience_prefixes = _first_present(policy, REPORT_AUDIENCE_PREFIX_KEYS)
    if raw_audience_prefixes is _MISSING:
        raw_audience_prefixes = _first_present(directives, REPORT_AUDIENCE_PREFIX_KEYS)
    raw_group_prefixes = _first_present(policy, REPORT_GROUP_PREFIX_KEYS)
    if raw_group_prefixes is _MISSING:
        raw_group_prefixes = _first_present(directives, REPORT_GROUP_PREFIX_KEYS)

    if raw_audience_prefixes is _MISSING and hasattr(settings, "CSP_REPORT_AUDIENCE_PREFIXES"):
        raw_audience_prefixes = getattr(settings, "CSP_REPORT_AUDIENCE_PREFIXES")
    if raw_group_prefixes is _MISSING and hasattr(settings, "CSP_REPORT_GROUP_PREFIXES"):
        raw_group_prefixes = getattr(settings, "CSP_REPORT_GROUP_PREFIXES")

    groups = coerce_report_groups(raw_groups if raw_groups is not _MISSING else None)
    audience_prefixes = _coerce_prefix_routes(raw_audience_prefixes if raw_audience_prefixes is not _MISSING else None)
    group_prefixes = _coerce_prefix_routes(raw_group_prefixes if raw_group_prefixes is not _MISSING else None)

    # Prefixes declared directly on a group route matching paths to that group.
    group_prefixes = tuple(
        sorted(
            (
                *group_prefixes,
                *((prefix, group.group_name) for group in groups for prefix in group.prefixes),
            ),
            key=lambda route: len(route[0]),
            reverse=True,
        )
    )
    default_audience = normalize_audience(policy.get("REPORT_DEFAULT_AUDIENCE")) or AUDIENCE_PUBLIC

    configured = bool(
        groups
        or audience_prefixes
        or group_prefixes
        or any(key in policy for key in (*REPORT_GROUPS_KEYS, *REPORT_AUDIENCE_PREFIX_KEYS, *REPORT_GROUP_PREFIX_KEYS))
    )
    return ReportPolicyConfig(
        report_only=report_only,
        policy=dict(policy),
        groups=groups,
        audience_prefixes=audience_prefixes,
        group_prefixes=group_prefixes,
        default_audience=default_audience,
        configured=configured,
    )


def _valid_destination(url: str) -> bool:
    if not url or any(character.isspace() for character in url):
        return False
    if url.startswith("/"):
        return True
    return url.startswith(("http://", "https://"))


def validate_report_groups(groups: Sequence[ReportGroup]) -> list[ReportGroupIssue]:
    """Validate report groups and identify duplicate / misdirected named endpoint groups.

    Duplicate ``name`` (the ``Report-To`` group / ``report-to`` reference) is always an
    error because browsers can only resolve a group name to a single endpoint group.
    """
    issues: list[ReportGroupIssue] = []
    by_name: dict[str, list[ReportGroup]] = {}

    for group in groups:
        if not group.name:
            issues.append(ReportGroupIssue("invalid-group", "A report group is missing a 'name' and cannot be used with report-to."))
            continue

        if normalize_audience(group.purpose) is None:
            issues.append(
                ReportGroupIssue(
                    "unknown-purpose",
                    f"Report group {group.name!r} has unknown report purpose {group.purpose!r}; "
                    f"use one of 'public', 'internal' (security team) or 'external' (outsourced duty desk).",
                    group=group.name,
                )
            )

        if not group.destination_urls:
            issues.append(
                ReportGroupIssue(
                    "missing-destination",
                    f"Report group {group.name!r} declares no 'report-uri' and no 'endpoints'; "
                    "CSP reports for this purpose would have nowhere to be sent.",
                    group=group.name,
                )
            )
        else:
            for url in group.destination_urls:
                if not _valid_destination(url):
                    issues.append(
                        ReportGroupIssue(
                            "invalid-destination",
                            f"Report group {group.name!r} has an invalid report destination {url!r}.",
                            group=group.name,
                        )
                    )

        by_name.setdefault(group.group_name, []).append(group)

    for group_name, duplicates in by_name.items():
        if len(duplicates) < 2:
            continue

        purposes = sorted({group.purpose for group in duplicates})
        destinations = sorted({url for group in duplicates for url in group.destination_urls})
        issues.append(
            ReportGroupIssue(
                "duplicate-group-name",
                f"Duplicate CSP report endpoint group name {group_name!r} is defined {len(duplicates)} times "
                f"(purposes={purposes}, destinations={destinations}). The 'report-to {group_name}' directive "
                "and the Report-To header cannot unambiguously resolve the group; rename the duplicate groups "
                "or merge their endpoints.",
                group=group_name,
            )
        )

        distinct_destinations = {tuple(group.destination_urls) for group in duplicates}
        if len(distinct_destinations) > 1 or len(purposes) > 1:
            misdirected = [
                group
                for group in duplicates
                if group.purpose != duplicates[0].purpose or tuple(group.destination_urls) != tuple(duplicates[0].destination_urls)
            ]
            targets = [
                f"{group.origin or 'report group'}->{group.purpose}: {list(group.destination_urls)}" for group in misdirected or duplicates[1:]
            ]
            issues.append(
                ReportGroupIssue(
                    "misdirected-group",
                    f"Named report group {group_name!r} is misdirected: duplicate definitions disagree on "
                    f"purpose or destination ({'; '.join(targets)}). A page constrained to the security team "
                    f"could otherwise send reports to the wrong recipient.",
                    group=group_name,
                )
            )

    return issues


def find_duplicate_group_names(groups: Sequence[ReportGroup]) -> dict[str, list[ReportGroup]]:
    """Return the group names that are defined more than once, mapped to their definitions."""
    duplicates: dict[str, list[ReportGroup]] = {}
    for group in groups:
        duplicates.setdefault(group.group_name, []).append(group)
    return {name: entries for name, entries in duplicates.items() if len(entries) > 1}


def resolve_audience(
    request: HttpRequest,
    response: HttpResponseBase,
    config: ReportPolicyConfig,
) -> tuple[str | None, str | None]:
    """Resolve the response's actual audience as ``(audience, group_name_hint)``.

    Explicit per-response/per-request markers win, then URL prefix routing, then the
    configured default audience. The final ``response`` is inspected so that exception
    pages and proxy-wrapped responses are classified from the response actually emitted.
    """
    suffix = "_ro" if config.report_only else ""
    group_attrs = (
        f"_csp_report_group{suffix}",
        "_csp_report_group",
        f"_csp_report_destination{suffix}",
        "_csp_report_destination",
    )
    audience_attrs = (
        f"_csp_report_audience{suffix}",
        "_csp_report_audience",
        f"_csp_report_purpose{suffix}",
        "_csp_report_purpose",
    )

    for holder in (response, request):
        group_hint = None
        for attr in group_attrs:
            group_hint = getattr(holder, attr, None)
            if group_hint:
                break
        if group_hint:
            return None, str(group_hint)

    for holder in (response, request):
        audience = None
        for attr in audience_attrs:
            audience = getattr(holder, attr, None)
            if audience:
                break
        if audience:
            return infer_audience(audience) or str(audience), None

    path = getattr(request, "path_info", None) or getattr(request, "path", "") or ""
    for prefix, group_name in config.group_prefixes:
        if path.startswith(prefix):
            return None, group_name

    for prefix, audience in config.audience_prefixes:
        if path.startswith(prefix):
            return infer_audience(audience) or audience, None

    return config.default_audience, None


def select_report_group(
    groups: Sequence[ReportGroup],
    audience: str | None = None,
    group_name: str | None = None,
) -> ReportGroup | None:
    """Select the report group matching the audience / explicit group name.

    When several definitions share a name (a duplicate-name configuration error), the
    definition whose purpose matches the resolved audience is preferred so a restricted
    response never falls through to a misdirected duplicate.
    """
    if group_name is not None:
        matches = [group for group in groups if group.name == group_name or group.group_name == group_name]
        if audience is not None:
            wanted = normalize_audience(audience) or audience
            consistent = [group for group in matches if normalize_audience(group.purpose) == wanted]
            if consistent:
                matches = consistent
        return _prefer_approved(matches)

    if audience is not None:
        wanted = normalize_audience(audience) or audience
        matches = [group for group in groups if normalize_audience(group.purpose) == wanted]
        return _prefer_approved(matches)

    return None


def _prefer_approved(groups: Sequence[ReportGroup]) -> ReportGroup | None:
    if not groups:
        return None
    candidates = [group for group in groups if group.approved] or list(groups)
    # For a duplicate-name configuration error, fail toward the trusted internal
    # security destination rather than an external minimal-information desk.
    purpose_rank = {
        AUDIENCE_INTERNAL: 0,
        AUDIENCE_EXTERNAL: 1,
        AUDIENCE_PUBLIC: 2,
    }
    return min(
        candidates,
        key=lambda group: purpose_rank.get(normalize_audience(group.purpose) or group.purpose, 9),
    )


def build_report_constraint(
    request: HttpRequest,
    response: HttpResponseBase,
    *,
    report_only: bool = False,
) -> ReportConstraint:
    """Load configuration, resolve the response audience and select the enforced group."""
    config = load_report_policy_config(report_only=report_only)
    if not config.configured and not config.groups:
        return ReportConstraint(active=False, report_only=report_only)

    audience, group_hint = resolve_audience(request, response, config)
    group = select_report_group(config.groups, audience=audience, group_name=group_hint)
    issues = tuple(validate_report_groups(config.groups))
    return ReportConstraint(
        active=True,
        report_only=report_only,
        audience=audience,
        group_hint=group_hint,
        group=group,
        issues=issues,
    )


def apply_constraint_to_policy_parts(
    policy_parts: PolicyParts,
    constraint: ReportConstraint,
) -> PolicyParts:
    """Force the selected group's ``report-uri`` / ``report-to`` into policy parts.

    The values are written through ``replace`` so they win over the base directives and
    any view-level report configuration. An explicit ``None`` report directive (used by
    rate limiting or ``@csp_replace`` to suppress reports) is honored.
    """
    if not constraint.enforce or constraint.group is None:
        return policy_parts

    replace = dict(policy_parts.replace or {})
    if replace.get("report-uri", _MISSING) is None or replace.get("report-to", _MISSING) is None:
        # An explicit ``None`` removes the report directives (rate limiting or
        # ``@csp_replace``); the constraint must not resurrect them.
        constraint.reporting_suppressed = True
        return policy_parts

    group = constraint.group
    replace["report-uri"] = list(group.report_uris)
    replace["report-to"] = group.group_name
    policy_parts.replace = replace
    return policy_parts


def parse_csp_policy(header: str) -> list[tuple[str, list[str]]]:
    """Parse a CSP header value into ``(directive_name, tokens)`` pairs."""
    directives: list[tuple[str, list[str]]] = []
    for chunk in header.split(";"):
        chunk = chunk.strip()
        if not chunk:
            continue
        tokens = chunk.split()
        directives.append((tokens[0], tokens[1:]))
    return directives


def render_csp_policy(directives: Sequence[tuple[str, Sequence[str]]]) -> str:
    return "; ".join(f"{name} {' '.join(tokens)}".strip() for name, tokens in directives if name)


def constrain_csp_report_directives(header: str, group: ReportGroup) -> str:
    """Replace every ``report-uri`` / ``report-to`` directive in ``header`` with ``group``.

    Used when the final response header was produced by an exception page or a proxy/
    wrapper (or an upstream middleware) and therefore may carry a stale or misdirected
    report destination. All other directives are preserved.
    """
    directives = parse_csp_policy(header)
    constrained: list[tuple[str, list[str]]] = []
    saw_report_uri = False
    saw_report_to = False
    for name, tokens in directives:
        if name == "report-uri":
            constrained.append(("report-uri", list(group.report_uris)))
            saw_report_uri = True
        elif name == "report-to":
            constrained.append(("report-to", [group.group_name]))
            saw_report_to = True
        else:
            constrained.append((name, list(tokens)))

    if not saw_report_uri and group.report_uris:
        constrained.append(("report-uri", list(group.report_uris)))
    if not saw_report_to:
        constrained.append(("report-to", [group.group_name]))

    return render_csp_policy(constrained)


def enforce_response_report_constraint(
    response: HttpResponseBase,
    csp_header_name: str,
    constraint: ReportConstraint,
) -> None:
    """Make the final response's real CSP/Report-To headers match the selected group."""
    if not constraint.enforce or constraint.group is None:
        return

    group = constraint.group
    current = response.get(csp_header_name)
    if current:
        response[csp_header_name] = constrain_csp_report_directives(current, group)

    if group.endpoints:
        merge_report_to_header(response, group)


def parse_report_to_header(value: str) -> list[dict[str, Any]]:
    """Parse a ``Report-To`` header value into endpoint group objects.

    The field is a comma-separated list of JSON group objects; a JSON decoder is
    used so commas inside endpoint URLs/objects do not split the field.
    """
    groups: list[dict[str, Any]] = []
    decoder = json.JSONDecoder()
    index = 0
    length = len(value)
    while index < length:
        while index < length and (value[index] == "," or value[index].isspace()):
            index += 1
        if index >= length:
            break
        try:
            obj, end = decoder.raw_decode(value, index)
        except json.JSONDecodeError:
            break
        if isinstance(obj, dict):
            groups.append(obj)
        index = end
    return groups


def merge_report_to_header(response: HttpResponseBase, group: ReportGroup) -> None:
    """Add/replace ``group`` in the response's ``Report-To`` header.

    Existing groups (including ones emitted by the other CSP policy pass or by a
    proxy/wrapper) are preserved. A group with the same name is replaced by the
    purpose-constrained definition so a misdirected duplicate cannot survive.
    """
    existing = parse_report_to_header(response.get(HEADER_REPORT_TO, "") or "")
    existing = [entry for entry in existing if entry.get("group") != group.group_name]
    existing.append(json.loads(group.report_to_header_value()))
    response[HEADER_REPORT_TO] = ", ".join(json.dumps(entry, separators=(",", ":")) for entry in existing)


# Public aliases for callers that prefer the ``report_purpose`` vocabulary.
ReportPurpose = ReportGroup
load_report_groups = coerce_report_groups
get_report_groups = load_report_policy_config
check_report_groups_config = validate_report_groups
resolve_report_purpose = resolve_audience
get_report_group = select_report_group
apply_report_purpose_constraint = build_report_constraint
reconcile_report_headers = enforce_response_report_constraint
