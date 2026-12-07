"""Opt-in, provenance-preserving output usage rules.

The original survey data belongs to the security team while some derived
statistics may be shared with operations.  Renaming a field through
data_key is a presentation concern only: it must never widen access.
This module keeps the rule engine small and explicit.  It is intentionally
opt-in; Schema.dump keeps its historical behaviour unless a usage profile
is supplied.

The important concepts are:

profile
    The audience an export is produced for (internal or operations).
field usage
    The profiles a declared field is allowed to appear in.
source
    The internal attribute provenance of a value.  An alias keeps the source of
    the attribute it reads, so renaming or wrapping does not launder permission.
aggregate rule
    An explicitly registered derived statistic.  Registration is the only way
    a value derived from restricted sources becomes publishable.
pending
    An output entry whose source cannot be explained.  It is retained for the
    internal audited export and withheld from narrower profiles for review.
"""

from __future__ import annotations

import dataclasses
import typing

INTERNAL = "internal"
OPERATIONS = "operations"
PUBLIC = "public"

#: Convenience aliases for callers that prefer an explicit prefix.
USAGE_INTERNAL = INTERNAL
USAGE_OPERATIONS = OPERATIONS
USAGE_PUBLIC = PUBLIC
PROFILE_INTERNAL = INTERNAL
PROFILE_OPERATIONS = OPERATIONS

PENDING = "pending"
RESTRICTED = "restricted"
ALLOWED = "allowed"
AGGREGATE = "aggregate"
REDACTED = "redacted"

_ALL_PROFILES = frozenset({INTERNAL, OPERATIONS, PUBLIC})

_PROFILE_ALIASES = {
    "internal": INTERNAL,
    "security": INTERNAL,
    "private": INTERNAL,
    "operations": OPERATIONS,
    "operational": OPERATIONS,
    "operation": OPERATIONS,
    "ops": OPERATIONS,
    "public": PUBLIC,
    "external": PUBLIC,
}

_USAGE_ALIASES = {
    "internal": INTERNAL,
    "security": INTERNAL,
    "private": INTERNAL,
    "internal_only": INTERNAL,
    "internal-only": INTERNAL,
    "restricted": INTERNAL,
    "operations": OPERATIONS,
    "operational": OPERATIONS,
    "operation": OPERATIONS,
    "ops": OPERATIONS,
    "public": PUBLIC,
    "external": PUBLIC,
}


def normalize_profile(value: str | None) -> str | None:
    """Return the canonical spelling of a usage profile.

    Unknown values are preserved so that callers may define their own
    profiles.  Profile matching is never inferred from a display name.
    """

    if value is None:
        return None
    text = str(value).strip().lower().replace("_", "-")
    if not text:
        return None
    return _PROFILE_ALIASES.get(text, text)


def normalize_usage(
    value: str | typing.Iterable[str] | None,
) -> frozenset[str] | None:
    """Normalise a field's allowed-usage declaration.

    None means unclassified (pending review), not public.  public expands to
    every built-in profile.  Unknown labels are retained for custom profiles.
    """

    if value is None:
        return None
    if isinstance(value, str):
        raw: typing.Iterable[str] = (value,)
    else:
        raw = value
    labels: set[str] = set()
    saw_public = False
    for item in raw:
        text = str(item).strip().lower().replace("_", "-")
        if not text:
            continue
        if text in {"all", "any", "public", "external"}:
            saw_public = True
            labels.add(PUBLIC)
            continue
        labels.add(_USAGE_ALIASES.get(text, text))
    if saw_public:
        return _ALL_PROFILES
    return frozenset(labels)


@dataclasses.dataclass(frozen=True)
class AggregateRule:
    """A registered aggregation that may change publication eligibility.

    Registration is explicit and narrow: the rule names the sources it is
    allowed to derive from and the profiles it may be published to.  A field
    claiming a different source set is treated as pending review rather than
    silently promoted.
    """

    name: str
    sources: tuple[str, ...] = ()
    usages: frozenset[str] = _ALL_PROFILES
    func: typing.Callable[..., typing.Any] | None = None

    def covers(self, sources: typing.Iterable[str]) -> bool:
        declared = {source for source in sources if source}
        if not declared:
            return True
        return declared <= set(self.sources)

    def permits(self, profile: str) -> bool:
        return profile == INTERNAL or profile in self.usages

    def as_dict(self) -> dict[str, typing.Any]:
        return {
            "name": self.name,
            "sources": list(self.sources),
            "usages": sorted(self.usages),
        }


_AGGREGATE_RULES: dict[str, AggregateRule] = {}


def register_aggregate(
    name: str | AggregateRule,
    *,
    sources: typing.Iterable[str] | None = None,
    usages: str | typing.Iterable[str] | None = None,
    func: typing.Callable[..., typing.Any] | None = None,
) -> typing.Callable[[typing.Any], typing.Any] | AggregateRule:
    """Register an aggregation rule.

    The rule is registered immediately.  The returned callable makes the
    function usable as a decorator as well.

    Registering the same name again replaces the previous rule.  There is no
    implicit aggregation: a computed field that does not name a registered
    rule is left pending.
    """

    if isinstance(name, AggregateRule):
        _AGGREGATE_RULES[name.name] = name
        return name

    rule_name = str(name)
    declared_sources = tuple(str(item) for item in (sources or ()))
    rule_usages = normalize_usage(usages)
    if rule_usages is None:
        rule_usages = frozenset({OPERATIONS})
    rule = AggregateRule(
        name=rule_name,
        sources=declared_sources,
        usages=rule_usages,
        func=func,
    )
    _AGGREGATE_RULES[rule_name] = rule

    def decorator(rule_func: typing.Any) -> typing.Any:
        _AGGREGATE_RULES[rule_name] = dataclasses.replace(rule, func=rule_func)
        return rule_func

    return decorator


def unregister_aggregate(name: str) -> None:
    _AGGREGATE_RULES.pop(str(name), None)


def clear_aggregates() -> None:
    """Remove all registered aggregation rules (mainly useful in tests)."""

    _AGGREGATE_RULES.clear()


def get_aggregate(name: str) -> AggregateRule | None:
    return _AGGREGATE_RULES.get(str(name))


def registered_aggregates() -> dict[str, AggregateRule]:
    return dict(_AGGREGATE_RULES)


class FieldReport(dict):
    """Per-field provenance information.

    A report entry supports both entry["status"] and entry.status so that it is
    convenient to inspect from application code.
    """

    def __getattr__(self, item: str) -> typing.Any:
        try:
            return self[item]
        except KeyError as error:
            raise AttributeError(item) from error


class UsageReport(dict):
    """Mapping of output key to FieldReport."""

    #: Set when many=True; each item is a UsageReport.
    collection: list[UsageReport] | None = None

    def __getattr__(self, item: str) -> typing.Any:
        if item == "collection":
            return self.__dict__.get("collection")
        try:
            return self[item]
        except KeyError as error:
            raise AttributeError(item) from error

    def selected(self) -> dict[str, FieldReport]:
        return {key: entry for key, entry in self.items() if entry.get("included")}

    def pending(self) -> dict[str, FieldReport]:
        return {
            key: entry
            for key, entry in self.items()
            if entry.get("status") == PENDING
        }

    def restricted(self) -> dict[str, FieldReport]:
        return {
            key: entry
            for key, entry in self.items()
            if entry.get("status") == RESTRICTED
        }

    def aggregates(self) -> dict[str, FieldReport]:
        return {
            key: entry
            for key, entry in self.items()
            if entry.get("status") == AGGREGATE
        }


@dataclasses.dataclass(frozen=True)
class SecretSet:
    """Scalar values that must not appear in a narrower export."""

    values: frozenset[typing.Any]
    strings: frozenset[str]

    def __bool__(self) -> bool:
        return bool(self.values or self.strings)

    def leaks_scalar(self, value: typing.Any) -> bool:
        if isinstance(value, (dict, list, tuple, set, frozenset)):
            return False
        if isinstance(value, bytes):
            try:
                value = value.decode()
            except UnicodeDecodeError:
                return False
        if isinstance(value, str):
            if value in self.strings:
                return True
            return any(
                len(secret) >= 3 and secret in value for secret in self.strings
            )
        try:
            if value in self.values:
                return True
        except TypeError:
            return False
        return str(value) in self.strings


def collect_secret_values(value: typing.Any) -> SecretSet:
    """Collect scalar secret values from a restricted source object.

    Containers are traversed.  Dict keys are included because a name used as a
    key is still plaintext.
    """

    values: set[typing.Any] = set()
    strings: set[str] = set()

    def visit(item: typing.Any) -> None:
        if item is None:
            return
        if isinstance(item, dict):
            for key, nested in item.items():
                visit(key)
                visit(nested)
            return
        if isinstance(item, (list, tuple, set, frozenset)):
            for nested in item:
                visit(nested)
            return
        if isinstance(item, bytes):
            try:
                item = item.decode()
            except UnicodeDecodeError:
                return
        try:
            values.add(item)
        except TypeError:
            pass
        if isinstance(item, str):
            if item and item != "[REDACTED]":
                strings.add(item)
        else:
            text = str(item)
            if text and text != "[REDACTED]":
                strings.add(text)

    visit(value)
    return SecretSet(frozenset(values), frozenset(strings))


def sanitize_text(text: str, secrets: SecretSet) -> str:
    """Remove restricted values from free-form text (e.g. error messages)."""

    if not secrets:
        return text
    cleaned = str(text)
    # Longest first prevents a short substring match from leaving fragments of
    # a longer secret behind.
    for secret in sorted(secrets.strings, key=len, reverse=True):
        if len(secret) >= 2:
            cleaned = cleaned.replace(secret, "[REDACTED]")
        elif cleaned == secret:
            cleaned = "[REDACTED]"
    return cleaned


def scrub(value: typing.Any, secrets: SecretSet) -> tuple[typing.Any, bool]:
    """Return (clean_value, whole_value_is_leaked).

    Scalars matching a secret are reported as leaked so a caller can drop the
    containing entry.  Containers are rebuilt with offending children removed.
    Dict keys that are themselves plaintext secrets are also removed.
    """

    if not secrets:
        return value, False
    if isinstance(value, dict):
        cleaned: dict[typing.Any, typing.Any] = {}
        for key, nested in value.items():
            if isinstance(key, str) and secrets.leaks_scalar(key):
                continue
            clean_nested, leaked = scrub(nested, secrets)
            if leaked:
                continue
            cleaned[key] = clean_nested
        return cleaned, False
    if isinstance(value, list):
        cleaned_list = []
        for nested in value:
            clean_nested, leaked = scrub(nested, secrets)
            if leaked:
                continue
            cleaned_list.append(clean_nested)
        return cleaned_list, False
    if isinstance(value, tuple):
        cleaned_items = []
        for nested in value:
            clean_nested, leaked = scrub(nested, secrets)
            if leaked:
                continue
            cleaned_items.append(clean_nested)
        return tuple(cleaned_items), False
    if secrets.leaks_scalar(value):
        return None, True
    return value, False


def sanitize_messages(messages: typing.Any, secrets: SecretSet) -> typing.Any:
    """Recursively sanitize a validation message structure."""

    if isinstance(messages, str):
        return sanitize_text(messages, secrets)
    if isinstance(messages, bytes):
        return sanitize_text(messages.decode(errors="ignore"), secrets)
    if isinstance(messages, dict):
        return {
            sanitize_text(key, secrets)
            if isinstance(key, str)
            else key: sanitize_messages(value, secrets)
            for key, value in messages.items()
        }
    if isinstance(messages, (list, tuple)):
        return [sanitize_messages(item, secrets) for item in messages]
    return sanitize_text(str(messages), secrets)
