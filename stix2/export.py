"""Policy-aware STIX bundle export.

The normal STIX serialization path is intentionally permissive: callers can
serialize entire bundles without stating what may be shared.  That is fine for
storage, but it is not sufficient for controlled disclosure.  Two objects may
each be releasable in isolation while their combination reveals an association
which has not been cleared for release.

This module adds an explicit policy layer on top of the normal STIX objects:

* :class:`ForbiddenCombination` rules reject the simultaneous presence of all
  of their selectors.
* :class:`RequiredField` rules pin fields which must remain in the export.
* :class:`ExportPolicy` combines both kinds of rule with reference-integrity
  checking.
* :func:`export_bundle` looks for a releasable subset of fields/objects.  If
  the policy cannot be satisfied because a forbidden combination is pinned by
  required fields, the raised :class:`ExportConstraintError` names the rule
  which blocked the whole bundle.
* :func:`merge_bundles` performs the same check after combining several
  individually releasable bundles.

Selectors
---------
Rules refer to objects and fields with small, human-readable selectors::

    indicator                       an object of type ``indicator``
    indicator:pattern               the ``pattern`` field of an indicator
    malware--<uuid>                 one specific object
    malware--<uuid>:description     one field of one specific object
    *:description                   a field on any object type
    indicator:external_references.url
                                    a nested field (``*`` can be used for
                                    lists/dictionaries)

An object/field counts as present when at least one matching object (and, for
a field selector, at least one non-empty field value) is in the bundle.
"""

from __future__ import annotations

import copy
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Iterable, Iterator, Sequence

from .exceptions import STIXError


__all__ = [
    "ConstraintViolation",
    "ExportBackend",
    "ExportConstraintError",
    "ExportPolicy",
    "FieldSelector",
    "ForbiddenCombination",
    "RequiredField",
    "RequiredFields",
    "check_bundle",
    "export_bundle",
    "merge_bundles",
    "validate_bundle",
    # Common alternative names ------------------------------------------------
    "CombinationProhibition",
    "CombinationRule",
    "ExportPolicyError",
    "ExportRuleViolation",
    "FieldRequirement",
    "PolicyViolation",
    "ReleaseBackend",
    "ReleaseConstraintError",
    "ReleasePolicy",
    "ReleasePolicyError",
    "RequiredFieldConstraint",
    "STIXExportBackend",
    "UnreleasableBundleError",
    "export",
    "merge",
    "release",
    "release_bundle",
]


_ID_RE = re.compile(
    r"^[a-z0-9][a-z0-9-]*--[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$",
)
_TYPE_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
_MISSING = object()


def _looks_like_id(value: str) -> bool:
    return bool(_ID_RE.match(value))


def _split_field(path: str) -> tuple[str, ...]:
    """Split a dotted field path, preserving ``[*]`` wildcard segments."""
    if not path:
        return ()
    parts = []
    for part in path.split("."):
        if part.endswith("]") and "[" in part:
            base, index = part[:-1].split("[", 1)
            if base:
                parts.append(base)
            parts.append(index)
        else:
            parts.append(part)
    return tuple(parts)


def _iter_paths(value: Any, parts: Sequence[str]) -> Iterator[Any]:
    """Yield values matched by a field path (wildcards supported)."""
    if not parts:
        yield value
        return

    part = parts[0]
    rest = parts[1:]

    if part == "*":
        if isinstance(value, list):
            for item in value:
                yield from _iter_paths(item, rest)
        elif isinstance(value, Mapping):
            for item in value.values():
                yield from _iter_paths(item, rest)
        return

    if isinstance(value, Mapping) and part in value:
        yield from _iter_paths(value[part], rest)
        return

    if isinstance(value, list):
        if part.isdigit():
            index = int(part)
            if index < len(value):
                yield from _iter_paths(value[index], rest)
        else:
            # A non-wildcard path segment applies to every item in a list.
            for item in value:
                yield from _iter_paths(item, parts)


def _has_path(value: Any, parts: Sequence[str]) -> bool:
    for found in _iter_paths(value, parts):
        if (
            found is not None
            and found is not _MISSING
            and found != ""
            and found != []
            and found != {}
        ):
            return True
    return False


def _remove_path(value: Any, parts: Sequence[str]) -> bool:
    """Remove every value addressed by ``parts`` in-place.

    Returns ``True`` if at least one value was removed.
    """
    if not parts:
        return False

    part = parts[0]
    rest = parts[1:]
    removed = False

    if isinstance(value, Mapping):
        if part == "*":
            for key in list(value):
                removed |= _remove_path(value[key], rest)
            return removed
        if part not in value:
            return False
        if not rest:
            del value[part]
            return True
        return _remove_path(value[part], rest)

    if isinstance(value, list):
        if part == "*":
            for item in value:
                removed |= _remove_path(item, rest)
            return removed
        if part.isdigit():
            index = int(part)
            if index >= len(value):
                return False
            if not rest:
                del value[index]
                return True
            return _remove_path(value[index], rest)
        for item in value:
            removed |= _remove_path(item, parts)

    return removed


class FieldSelector:
    """A parsed object or field selector used by release constraints."""

    __slots__ = ("raw", "object_type", "object_id", "field", "parts")

    def __init__(self, selector: Any):
        if isinstance(selector, FieldSelector):
            self.raw = selector.raw
            self.object_type = selector.object_type
            self.object_id = selector.object_id
            self.field = selector.field
            self.parts = selector.parts
            return

        if not isinstance(selector, str):
            raise TypeError("selectors must be strings or FieldSelector instances")

        raw = selector.strip()
        if not raw:
            raise ValueError("selector must not be empty")

        prefix: str | None = None
        field: str | None = None

        if ":" in raw:
            prefix, field = raw.split(":", 1)
            if not prefix or not field:
                raise ValueError(f"invalid selector {raw!r}")
        else:
            # Accept `type.field` as a convenience spelling.  Object IDs never
            # contain dots, and type names are single tokens, so the first dot
            # is unambiguous when the prefix looks like a type or is `*`.
            head, dot, tail = raw.partition(".")
            if dot and tail and (head == "*" or _TYPE_RE.match(head)):
                prefix, field = head, tail
            else:
                prefix = raw

        if prefix is None:
            raise ValueError(f"invalid selector {raw!r}")

        self.raw = raw
        self.field = field
        self.parts = _split_field(field) if field else ()

        if _looks_like_id(prefix):
            self.object_id = prefix
            self.object_type = None
        elif prefix == "*":
            self.object_id = None
            self.object_type = "*"
        elif field is None and not _is_known_type(prefix) and "-" not in prefix:
            # A bare property name such as ``description`` is shorthand for
            # the same field on any object type.  Bare names containing ``-``
            # are still treated as (custom) object types.
            self.object_id = None
            self.object_type = "*"
            self.field = prefix
            self.parts = _split_field(prefix)
        else:
            self.object_id = None
            self.object_type = prefix

    def matches_object(self, obj: Mapping[str, Any]) -> bool:
        if self.object_id is not None and obj.get("id") != self.object_id:
            return False
        if self.object_type not in (None, "*") and obj.get("type") != self.object_type:
            return False
        return True

    def is_present(self, obj: Mapping[str, Any]) -> bool:
        if not self.matches_object(obj):
            return False
        if self.field is None:
            return True
        return _has_path(obj, self.parts)

    def key(self) -> tuple:
        return (self.object_id, self.object_type, self.parts)

    def __str__(self) -> str:
        return self.raw

    def __repr__(self) -> str:
        return f"FieldSelector({self.raw!r})"


def _is_known_type(name: str) -> bool:
    try:
        from .registry import STIX2_OBJ_MAPS
    except ImportError:
        return False
    return any(
        name in class_map
        for version_maps in STIX2_OBJ_MAPS.values()
        for class_map in version_maps.values()
    )


def _looks_like_selector_token(value: str) -> bool:
    """Heuristic used only to disambiguate ``(rule_id, selector)`` forms."""
    return (
        _is_known_type(value)
        or ":" in value
        or value.startswith("x-")
        or _looks_like_id(value)
    )


@dataclass(frozen=True)
class ConstraintViolation:
    """A single failed release constraint."""

    rule: Any
    rule_id: str
    kind: str
    selectors: tuple[str, ...]
    message: str

    def __str__(self) -> str:
        return self.message


class ExportConstraintError(STIXError):
    """Raised when no bundle satisfying the release policy can be produced.

    The exception always exposes the blocking rule as ``rule``/``rule_id`` so
    callers can point at the exact combination which prevented the whole
    package from being released.  ``violations`` contains every problem seen
    while checking the bundle.
    """

    def __init__(self, message=None, *, violations=None, blocking_rule=None):
        violations = tuple(violations or ())
        blocking_rule = blocking_rule or (violations[0].rule if violations else None)
        if message is None:
            if violations:
                message = str(violations[0])
            elif blocking_rule is not None:
                message = f"Export blocked by rule '{getattr(blocking_rule, 'rule_id', blocking_rule)}'."
            else:
                message = "Export blocked by the release policy."

        super().__init__(message)
        self.message = message
        self.violations = violations
        self.blocking_rule = blocking_rule
        self.rule = blocking_rule
        self.rule_id = getattr(
            blocking_rule,
            "rule_id",
            violations[0].rule_id if violations else None,
        )
        self.rule_ids = tuple(v.rule_id for v in violations)
        self.blocking_rule_id = self.rule_id
        self.rule_name = self.rule_id
        self.kind = violations[0].kind if violations else None
        self.selectors = violations[0].selectors if violations else ()

    def __str__(self) -> str:
        return self.message


class ForbiddenCombination:
    """An explicit prohibition on releasing all selectors at the same time.

    Example::

        ForbiddenCombination(
            "ASSOC-001",
            ["malware", "indicator"],
            description="Do not reveal that these two sets are related.",
        )

    The constructor accepts both ``(rule_id, selectors)`` and
    ``(selectors, rule_id=...)`` forms.  ``fields=`` and ``objects=`` keyword
    arguments are convenient ways to spell selectors.
    """

    kind = "combination"

    def __init__(
        self,
        *args,
        rule_id=None,
        id=None,
        name=None,
        selectors=None,
        fields=None,
        objects=None,
        description=None,
        reason=None,
        message=None,
    ):
        explicit_id = id if id is not None else (name if name is not None else rule_id)
        raw_args = list(args)
        if selectors is not None:
            raw_args.append(selectors)

        if explicit_id is not None:
            # Every positional argument is a selector.
            raw_selectors = raw_args
            self.rule_id = str(explicit_id)
        elif len(raw_args) == 1 and _is_selector_collection(raw_args[0]):
            raw_selectors = list(raw_args[0])
            self.rule_id = None
        elif len(raw_args) >= 2 and isinstance(raw_args[0], str) and not _looks_like_id(raw_args[0]):
            first = raw_args[0]
            if _looks_like_selector_token(first):
                # (selector, selector, ...) without an explicit id.
                self.rule_id = None
                raw_selectors = raw_args
            else:
                # (rule_id, selectors[, ...])
                self.rule_id = str(first)
                raw_selectors = raw_args[1:]
        else:
            raw_selectors = raw_args
            self.rule_id = None

        if (
            self.rule_id is None
            and (fields or objects)
            and len(raw_selectors) == 1
            and isinstance(raw_selectors[0], str)
            and not _looks_like_selector_token(raw_selectors[0])
        ):
            self.rule_id = raw_selectors[0]
            raw_selectors = []

        if fields:
            raw_selectors = list(raw_selectors) + [f"*:{f}" for f in fields]
        if objects:
            raw_selectors = list(raw_selectors) + list(objects)

        expanded = []
        for item in raw_selectors:
            if _is_selector_collection(item):
                expanded.extend(item)
            else:
                expanded.append(item)

        if not expanded:
            raise ValueError("ForbiddenCombination requires at least one selector")

        self.selectors = tuple(FieldSelector(s) for s in expanded)
        if self.rule_id is None:
            self.rule_id = "combination:" + "&".join(s.raw for s in self.selectors)
        self.description = description or reason or message

    def describe(self) -> str:
        names = ", ".join(str(s) for s in self.selectors)
        text = f"forbidden combination ({names})"
        if self.description:
            text += f": {self.description}"
        return text

    @property
    def id(self) -> str:
        return self.rule_id

    @property
    def name(self) -> str:
        return self.rule_id

    def __str__(self) -> str:
        return f"{self.rule_id}: {self.describe()}"

    def __repr__(self) -> str:
        return (
            f"ForbiddenCombination({self.rule_id!r}, "
            f"{[s.raw for s in self.selectors]!r})"
        )


class RequiredField:
    """A selector whose presence is mandatory in the released bundle.

    ``RequiredField("malware:name")`` creates an automatically named rule;
    ``RequiredField("REQ-001", "malware:name")`` gives it an explicit id.  A
    :class:`RequiredFields` instance may hold several selectors.

    Field requirements are conditional by default: if no malware object is
    being released, ``malware:name`` is not an obligation.  Pass
    ``conditional=False`` to make the field globally required.
    """

    kind = "required"

    def __init__(
        self,
        *args,
        rule_id=None,
        id=None,
        name=None,
        selector=None,
        selectors=None,
        fields=None,
        object_type=None,
        conditional=True,
        description=None,
        reason=None,
        message=None,
    ):
        explicit_id = id if id is not None else (name if name is not None else rule_id)
        raw_args = list(args)
        if selector is not None:
            raw_args.append(selector)
        if selectors is not None:
            raw_args.append(selectors)

        if explicit_id is not None:
            raw_selectors = raw_args
            self.rule_id = str(explicit_id)
        elif len(raw_args) == 1 and _is_selector_collection(raw_args[0]):
            raw_selectors = list(raw_args[0])
            self.rule_id = None
        elif len(raw_args) >= 2 and isinstance(raw_args[0], str) and not _looks_like_id(raw_args[0]):
            first = raw_args[0]
            if _looks_like_selector_token(first):
                self.rule_id = None
                raw_selectors = raw_args
            else:
                self.rule_id = str(first)
                raw_selectors = raw_args[1:]
        else:
            raw_selectors = raw_args
            self.rule_id = None

        if (
            self.rule_id is None
            and (selectors or fields)
            and len(raw_selectors) == 1
            and isinstance(raw_selectors[0], str)
            and not _looks_like_selector_token(raw_selectors[0])
        ):
            self.rule_id = raw_selectors[0]
            raw_selectors = []

        if fields:
            if object_type:
                raw_selectors = list(raw_selectors) + [f"{object_type}:{f}" for f in fields]
            else:
                raw_selectors = list(raw_selectors) + [f"*:{f}" for f in fields]

        expanded = []
        for item in raw_selectors:
            if _is_selector_collection(item):
                expanded.extend(item)
            else:
                expanded.append(item)

        if not expanded:
            raise ValueError("RequiredField requires at least one selector")

        self.selectors = tuple(FieldSelector(s) for s in expanded)
        self.conditional = bool(conditional)
        if self.rule_id is None:
            self.rule_id = "required:" + "&".join(s.raw for s in self.selectors)
        self.description = description or reason or message

    def describe(self) -> str:
        names = ", ".join(str(s) for s in self.selectors)
        return f"required field(s) ({names})"

    @property
    def id(self) -> str:
        return self.rule_id

    @property
    def name(self) -> str:
        return self.rule_id

    def __str__(self) -> str:
        return f"{self.rule_id}: {self.describe()}"

    def __repr__(self) -> str:
        return (
            f"RequiredField({self.rule_id!r}, "
            f"{[s.raw for s in self.selectors]!r})"
        )


class RequiredFields(RequiredField):
    """A required-field rule holding one or more selectors."""


def _is_selector_collection(value: Any) -> bool:
    if isinstance(value, (str, bytes, FieldSelector)):
        return False
    try:
        iter(value)
    except TypeError:
        return False
    return True


class ExportPolicy:
    """A set of release constraints for bundle export.

    Args:
        forbidden_combinations: Iterable of :class:`ForbiddenCombination`
            (or selector collections, which are wrapped automatically).
        required_fields: Iterable of :class:`RequiredField` (or selectors,
            which are wrapped automatically).
        rules/constraints: Mixed iterable of both rule kinds.
        require_reference_integrity: Every reference in the output must point
            to an object shipped in the same bundle.
        prune_dangling_references: During export, remove relationships/fields
            which would otherwise leave dangling references.
        allow_object_removal: Also allow whole objects to be removed when a
            combination prohibits an object type/id.  The default is field
            redaction only; reference repair may still drop dangling
            relationship objects.
        max_search_nodes: Safety bound for the combination search.

    The aliases ``combinations``/``forbidden``/``prohibitions`` and
    ``required``/``mandatory_fields`` are accepted by the constructor for
    callers that prefer different names.
    """

    def __init__(
        self,
        forbidden_combinations=None,
        required_fields=None,
        *,
        combinations=None,
        forbidden=None,
        required=None,
        prohibitions=None,
        prohibited=None,
        prohibited_combinations=None,
        combination_prohibitions=None,
        deny=None,
        denied_combinations=None,
        forbidden_fields=None,
        mandatory_fields=None,
        must_include=None,
        rules=None,
        constraints=None,
        require_reference_integrity=True,
        prune_dangling_references=True,
        allow_object_removal=False,
        max_search_nodes=10000,
    ):
        self.forbidden_combinations = []
        self.required_fields = []
        self.require_reference_integrity = bool(require_reference_integrity)
        self.prune_dangling_references = bool(prune_dangling_references)
        self.allow_object_removal = bool(allow_object_removal)
        self.max_search_nodes = int(max_search_nodes)

        for source in (
            forbidden_combinations,
            combinations,
            forbidden,
            prohibitions,
            prohibited,
            prohibited_combinations,
            combination_prohibitions,
            deny,
            denied_combinations,
            forbidden_fields,
        ):
            if source is None:
                continue
            for rule in _normalise_forbidden(source):
                if not isinstance(rule, ForbiddenCombination):
                    raise TypeError(f"unsupported combination rule: {rule!r}")
                self.forbidden_combinations.append(rule)

        for source in (required_fields, required, mandatory_fields, must_include):
            if source is None:
                continue
            for rule in _normalise_required(source):
                if not isinstance(rule, RequiredField):
                    raise TypeError(f"unsupported required-field rule: {rule!r}")
                self.required_fields.append(rule)

        for source in (rules, constraints):
            if source is None:
                continue
            for rule in _normalise_rules(source):
                if isinstance(rule, ForbiddenCombination):
                    self.forbidden_combinations.append(rule)
                elif isinstance(rule, RequiredField):
                    self.required_fields.append(rule)
                elif getattr(rule, "kind", None) == "combination":
                    self.forbidden_combinations.append(rule)
                elif getattr(rule, "kind", None) == "required":
                    self.required_fields.append(rule)
                else:
                    raise TypeError(f"unsupported release rule: {rule!r}")

    def violations(self, bundle) -> list[ConstraintViolation]:
        objects = _objects_of(bundle)
        found = _forbidden_violations(self.forbidden_combinations, objects)
        found.extend(_required_violations(self.required_fields, objects))
        if self.require_reference_integrity:
            dangling = _dangling_references(objects)
            if dangling:
                found.append(
                    ConstraintViolation(
                        rule=_ReferenceIntegrityRule(),
                        rule_id="reference-integrity",
                        kind="reference",
                        selectors=tuple(sorted({ref for _, _, ref in dangling})),
                        message=(
                            "Export blocked by reference-integrity rule "
                            "'reference-integrity': dangling reference(s) "
                            + ", ".join(sorted({ref for _, _, ref in dangling}))
                            + "."
                        ),
                    ),
                )
        return found

    @property
    def prohibitions(self):
        return self.forbidden_combinations

    @property
    def combinations(self):
        return self.forbidden_combinations

    @property
    def forbidden(self):
        return self.forbidden_combinations

    @property
    def required(self):
        return self.required_fields

    @property
    def rules(self):
        return self.forbidden_combinations + self.required_fields

    def check(self, bundle) -> list[ConstraintViolation]:
        """Return all policy violations without modifying ``bundle``."""
        return self.violations(bundle)

    def validate(self, bundle) -> bool:
        """Raise :class:`ExportConstraintError` if the bundle violates policy."""
        return validate_bundle(bundle, self)

    def is_releasable(self, bundle) -> bool:
        return not self.violations(bundle)

    def allows(self, bundle) -> bool:
        """Alias for :meth:`is_releasable`."""
        return self.is_releasable(bundle)

    def is_allowed(self, bundle) -> bool:
        """Alias for :meth:`is_releasable`."""
        return self.is_releasable(bundle)

    def export(self, bundle, **kwargs):
        return export_bundle(bundle, self, **kwargs)

    def merge(self, *bundles, **kwargs):
        return merge_bundles(*bundles, policy=self, **kwargs)

    def forbid(self, *args, **kwargs):
        """Append a :class:`ForbiddenCombination` rule and return ``self``."""
        self.forbidden_combinations.append(ForbiddenCombination(*args, **kwargs))
        return self

    def require(self, *args, **kwargs):
        """Append a :class:`RequiredField` rule and return ``self``."""
        self.required_fields.append(RequiredField(*args, **kwargs))
        return self

    def add_rule(self, rule):
        """Append a combination or required-field rule and return ``self``."""
        if isinstance(rule, RequiredField) or getattr(rule, "kind", None) == "required":
            self.required_fields.append(rule)
        else:
            self.forbidden_combinations.append(rule)
        return self

    def __repr__(self) -> str:
        return (
            f"ExportPolicy(forbidden_combinations={self.forbidden_combinations!r}, "
            f"required_fields={self.required_fields!r})"
        )


class _ReferenceIntegrityRule:
    kind = "reference"
    rule_id = "reference-integrity"

    def __str__(self) -> str:
        return "reference-integrity"


def _normalise_rules(source) -> list[Any]:
    if isinstance(source, (ForbiddenCombination, RequiredField)):
        return [source]
    if isinstance(source, FieldSelector):
        return [RequiredField(source)]
    if isinstance(source, str):
        return [RequiredField(source)]
    if isinstance(source, Mapping):
        if "selectors" in source or "fields" in source or "objects" in source:
            if source.get("kind") == "required":
                return [RequiredField(**{k: v for k, v in source.items() if k != "kind"})]
            return [ForbiddenCombination(**{k: v for k, v in source.items() if k != "kind"})]
        return [
            ForbiddenCombination(rule_id, selectors)
            for rule_id, selectors in source.items()
        ]
    try:
        items = list(source)
    except TypeError:
        return [source]

    normalised = []
    for item in items:
        if isinstance(item, (ForbiddenCombination, RequiredField)):
            normalised.append(item)
        elif isinstance(item, FieldSelector):
            normalised.append(RequiredField(item))
        elif isinstance(item, str):
            normalised.append(RequiredField(item))
        elif isinstance(item, (list, tuple, set, frozenset)):
            normalised.append(ForbiddenCombination(item))
        elif isinstance(item, Mapping):
            if item.get("kind") == "required":
                normalised.append(RequiredField(**{k: v for k, v in item.items() if k != "kind"}))
            else:
                normalised.append(ForbiddenCombination(**{k: v for k, v in item.items() if k != "kind"}))
        else:
            normalised.append(item)
    return normalised


def _normalise_forbidden(source) -> list[Any]:
    if isinstance(source, ForbiddenCombination):
        return [source]
    if isinstance(source, str):
        return [ForbiddenCombination([source])]
    if isinstance(source, Mapping):
        if "selectors" in source or "fields" in source or "objects" in source:
            return [ForbiddenCombination(**dict(source))]
        return [
            ForbiddenCombination(rule_id, selectors)
            for rule_id, selectors in source.items()
        ]
    try:
        items = list(source)
    except TypeError:
        return [source]

    # A flat iterable of selector strings is one combination, not several
    # one-selector rules.  Rule objects and nested collections remain distinct
    # rules.
    if items and all(isinstance(item, (str, FieldSelector)) for item in items):
        return [ForbiddenCombination(items)]

    normalised = []
    for item in items:
        if isinstance(item, ForbiddenCombination):
            normalised.append(item)
        elif isinstance(item, Mapping):
            normalised.append(ForbiddenCombination(**dict(item)))
        elif isinstance(item, (list, tuple, set, frozenset)):
            normalised.append(ForbiddenCombination(item))
        elif isinstance(item, (str, FieldSelector)):
            normalised.append(ForbiddenCombination([item]))
        else:
            normalised.append(item)
    return normalised


def _normalise_required(source) -> list[Any]:
    if isinstance(source, RequiredField):
        return [source]
    if isinstance(source, (str, FieldSelector)):
        return [RequiredField(source)]
    if isinstance(source, Mapping):
        if "selectors" in source or "fields" in source:
            return [RequiredField(**dict(source))]
        return [
            RequiredField(rule_id, selectors)
            for rule_id, selectors in source.items()
        ]
    try:
        items = list(source)
    except TypeError:
        return [source]

    normalised = []
    for item in items:
        if isinstance(item, RequiredField):
            normalised.append(item)
        elif isinstance(item, Mapping):
            normalised.append(RequiredField(**dict(item)))
        elif isinstance(item, (str, FieldSelector)):
            normalised.append(RequiredField(item))
        else:
            normalised.append(item)
    return normalised


def _objects_of(bundle) -> list[dict[str, Any]]:
    """Return a deep-copied list of plain STIX object dictionaries."""
    from .base import _STIXBase
    from .utils import _get_dict

    if isinstance(bundle, _STIXBase):
        if bundle.get("type") == "bundle":
            return [_to_plain(obj) for obj in bundle.get("objects", [])]
        return [_to_plain(bundle)]

    if isinstance(bundle, Mapping):
        data = _to_plain(bundle)
    elif isinstance(bundle, (str, bytes)):
        data = _to_plain(_get_dict(bundle))
    elif isinstance(bundle, (list, tuple, set, frozenset)):
        return [_to_plain(obj) for obj in bundle]
    else:
        return [_to_plain(bundle)]

    if data.get("type") == "bundle":
        return [_to_plain(obj) for obj in data.get("objects", [])]
    return [data]


def _to_plain(value):
    """Recursively turn STIX mapping objects into mutable plain dictionaries."""
    if isinstance(value, Mapping):
        return {key: _to_plain(child) for key, child in value.items()}
    if isinstance(value, (list, tuple)):
        return [_to_plain(child) for child in value]
    return copy.deepcopy(value)


def _selector_present(objects: Iterable[Mapping[str, Any]], selector: FieldSelector) -> bool:
    return any(selector.is_present(obj) for obj in objects)


def _forbidden_violations(rules, objects) -> list[ConstraintViolation]:
    violations = []
    for rule in rules:
        if all(_selector_present(objects, sel) for sel in rule.selectors):
            names = tuple(str(sel) for sel in rule.selectors)
            detail = "."
            if getattr(rule, "description", None):
                detail = f" ({rule.description})."
            violations.append(
                ConstraintViolation(
                    rule=rule,
                    rule_id=rule.rule_id,
                    kind="combination",
                    selectors=names,
                    message=(
                        f"Export blocked by combination rule '{rule.rule_id}': "
                        f"forbidden combination ({', '.join(names)}) is present{detail}"
                    ),
                ),
            )
    return violations


def _required_selector_present(objects, rule, selector: FieldSelector) -> bool:
    if not rule.conditional:
        return _selector_present(objects, selector)

    matching = [obj for obj in objects if selector.matches_object(obj)]
    if selector.field is not None and not matching:
        # The object type/id is not being released at all, so its mandatory
        # field is not an obligation for this package.
        return True
    if selector.field is None and not matching:
        # Object-level obligations remain global: a required object type must
        # actually be present.
        return False
    return any(selector.is_present(obj) for obj in matching)


def _required_violations(rules, objects) -> list[ConstraintViolation]:
    violations = []
    for rule in rules:
        missing = [
            str(sel)
            for sel in rule.selectors
            if not _required_selector_present(objects, rule, sel)
        ]
        if missing:
            violations.append(
                ConstraintViolation(
                    rule=rule,
                    rule_id=rule.rule_id,
                    kind="required",
                    selectors=tuple(missing),
                    message=(
                        f"Export blocked by required-field rule '{rule.rule_id}': "
                        f"required field(s) ({', '.join(missing)}) missing."
                    ),
                ),
            )
    return violations


def _dangling_references(objects) -> list[tuple[dict, tuple, str]]:
    ids = {obj.get("id") for obj in objects if obj.get("id")}
    dangling = []
    for obj in objects:
        for path, ref in _iter_refs(obj):
            if ref not in ids:
                dangling.append((obj, path, ref))
    return dangling


def _iter_refs(value, path=()):
    if isinstance(value, Mapping):
        for key, child in value.items():
            if isinstance(key, str) and (key.endswith("_ref") or key.endswith("_refs")):
                if isinstance(child, str) and _looks_like_id(child):
                    yield path + (key,), child
                elif isinstance(child, list):
                    for index, item in enumerate(child):
                        if isinstance(item, str) and _looks_like_id(item):
                            yield path + (key, index), item
            else:
                yield from _iter_refs(child, path + (key,))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _iter_refs(child, path + (index,))


def _remove_at_path(value, path) -> bool:
    if not path:
        return False
    current = value
    for part in path[:-1]:
        try:
            current = current[part]
        except (KeyError, IndexError, TypeError):
            return False
    last = path[-1]
    if isinstance(current, Mapping):
        return current.pop(last, _MISSING) is not _MISSING
    if isinstance(current, list) and isinstance(last, int) and last < len(current):
        del current[last]
        return True
    return False


def _top_level_field(path) -> str | None:
    return path[0] if path and isinstance(path[0], str) else None


def _schema_required(obj, field: str) -> bool:
    if field in {"type", "id", "spec_version"}:
        return True
    from .registry import class_for_type

    version = obj.get("spec_version", "2.1")
    cls = class_for_type(obj.get("type"), version, "objects")
    if cls is None:
        cls = class_for_type(obj.get("type"), version, "observables")
    prop = getattr(cls, "_properties", {}).get(field) if cls else None
    return bool(getattr(prop, "required", False))


def _repair_references(objects, policy: ExportPolicy):
    """Remove dangling relationships/fields, returning ``None`` if impossible."""
    if not policy.require_reference_integrity:
        return objects

    objects = copy.deepcopy(objects)
    for _ in range(len(objects) + 1):
        ids = {obj.get("id") for obj in objects if obj.get("id")}
        changed = False

        for obj in list(objects):
            dangling = [(path, ref) for path, ref in _iter_refs(obj) if ref not in ids]
            if not dangling:
                continue

            obj_type = obj.get("type")
            relationship_like = obj_type in {"relationship", "sighting"}

            for path, _ref in dangling:
                field = _top_level_field(path)
                if relationship_like or (field and _schema_required(obj, field)):
                    objects.remove(obj)
                    changed = True
                    break

                if not policy.prune_dangling_references:
                    return None
                if _remove_at_path(obj, path):
                    changed = True
                elif path:
                    objects.remove(obj)
                    changed = True
                break

        if not changed:
            break

    if _dangling_references(objects):
        return None
    return objects


def _required_selectors(policy: ExportPolicy):
    return tuple(
        (sel, rule.conditional)
        for rule in policy.required_fields
        for sel in rule.selectors
    )


def _matches_required_field(selector: FieldSelector, obj, required: Sequence) -> bool:
    for req, conditional in required:
        if req.field is None:
            if req.matches_object(obj):
                return True
            continue
        if conditional and not req.matches_object(obj):
            continue
        if not req.matches_object(obj):
            continue
        if req.parts == selector.parts:
            return True
        # A required parent/child field also pins the branch that contains it.
        if _is_path_prefix(req.parts, selector.parts) or _is_path_prefix(selector.parts, req.parts):
            return True
    return False


def _is_path_prefix(prefix: Sequence[str], path: Sequence[str]) -> bool:
    return len(prefix) <= len(path) and tuple(path[: len(prefix)]) == tuple(prefix)


def _matching_indices(objects, selector: FieldSelector) -> list[int]:
    return [i for i, obj in enumerate(objects) if selector.is_present(obj)]


def _selector_is_removable(
    selector: FieldSelector,
    objects,
    required,
    allow_object_removal=False,
) -> bool:
    indices = _matching_indices(objects, selector)
    if not indices:
        return False

    if selector.field is None and not allow_object_removal:
        return False

    for index in indices:
        obj = objects[index]
        if selector.field is None:
            if any(
                req.field is None and req.matches_object(obj)
                for req, _conditional in required
            ):
                return False
            if any(
                req.field is not None and not conditional and req.matches_object(obj)
                for req, conditional in required
            ):
                return False
            continue

        if _matches_required_field(selector, obj, required):
            return False
        if len(selector.parts) == 1 and _schema_required(obj, selector.parts[0]):
            return False

    return True


def _remove_selector(objects, selector: FieldSelector) -> None:
    if selector.field is None:
        for index in range(len(objects) - 1, -1, -1):
            if selector.matches_object(objects[index]):
                del objects[index]
        return

    for obj in objects:
        if selector.matches_object(obj):
            original = copy.deepcopy(obj)
            _remove_path(obj, selector.parts)
            # Removing a nested leaf can violate STIX's intra-object
            # constraints (for example, an ExternalReference with no
            # url/description/external_id).  Fall back to the containing
            # top-level property, which is a safe superset redaction.
            if len(selector.parts) > 1 and not _object_is_valid(obj):
                obj.clear()
                obj.update(original)
                _remove_path(obj, selector.parts[:1])


def _solve(objects, policy: ExportPolicy, required, depth=0, visited=None):
    if depth > policy.max_search_nodes:
        return None
    if visited is None:
        visited = set()

    signature = repr(objects)
    if signature in visited:
        return None
    visited.add(signature)

    violations = _forbidden_violations(policy.forbidden_combinations, objects)
    if not violations:
        repaired = _repair_references(objects, policy)
        if repaired is None:
            return None
        if _required_violations(policy.required_fields, repaired):
            return None
        if _forbidden_violations(policy.forbidden_combinations, repaired):
            return None
        if not _objects_are_valid(repaired):
            return None
        return repaired

    # Resolve the most constrained violation first.  This keeps the search
    # small and makes deterministic choices for equivalent policies.
    violations.sort(
        key=lambda violation: sum(
            1
            for selector in violation.rule.selectors
            if _selector_is_removable(
                selector, objects, required, policy.allow_object_removal,
            )
        ),
    )

    for violation in violations:
        candidates = [
            selector
            for selector in violation.rule.selectors
            if _selector_present(objects, selector)
            and _selector_is_removable(
                selector, objects, required, policy.allow_object_removal,
            )
        ]
        for selector in candidates:
            branch = copy.deepcopy(objects)
            _remove_selector(branch, selector)
            repaired = _repair_references(branch, policy)
            if repaired is None:
                continue
            result = _solve(repaired, policy, required, depth + 1, visited)
            if result is not None:
                return result

    return None


def _objects_are_valid(objects) -> bool:
    """Check that redaction did not violate STIX's own object constraints."""
    from .parsing import parse

    return all(_object_is_valid(obj) for obj in objects)


def _object_is_valid(obj) -> bool:
    from .parsing import parse

    try:
        parse(obj, allow_custom=True)
    except Exception:
        return False
    return True


def _initial_violations(objects, policy: ExportPolicy) -> list[ConstraintViolation]:
    violations = _forbidden_violations(policy.forbidden_combinations, objects)
    violations.extend(_required_violations(policy.required_fields, objects))
    return violations


def export_bundle(
    bundle,
    policy: ExportPolicy | None = None,
    *,
    forbidden_combinations=None,
    required_fields=None,
    forbidden=None,
    required=None,
    forbidden_fields=None,
    mandatory_fields=None,
    rules=None,
    constraints=None,
    require_reference_integrity=True,
    prune_dangling_references=True,
    allow_object_removal=False,
    **kwargs,
):
    """Export ``bundle`` under ``policy``.

    If ``policy`` is omitted, keyword constraints are used to build one.  The
    function searches for a releasable subset of fields/objects while keeping
    every remaining STIX reference resolvable.  If no such subset exists, an
    :class:`ExportConstraintError` is raised and its ``rule_id`` identifies the
    combination (or required-field) rule that blocked the package.

    The returned value has the same general shape as the input: a Bundle-like
    object for a bundle/single object, or a list-backed 2.1 Bundle for a list.
    """
    if policy is None and (
        forbidden_combinations is not None
        or required_fields is not None
        or forbidden is not None
        or required is not None
        or forbidden_fields is not None
        or mandatory_fields is not None
        or rules is not None
        or constraints is not None
    ):
        policy = ExportPolicy(
            forbidden_combinations=forbidden_combinations,
            required_fields=required_fields,
            forbidden=forbidden,
            required=required,
            forbidden_fields=forbidden_fields,
            mandatory_fields=mandatory_fields,
            rules=rules,
            constraints=constraints,
            require_reference_integrity=require_reference_integrity,
            prune_dangling_references=prune_dangling_references,
            allow_object_removal=allow_object_removal,
        )
    elif policy is None:
        policy = ExportPolicy(
            require_reference_integrity=require_reference_integrity,
            prune_dangling_references=prune_dangling_references,
            allow_object_removal=allow_object_removal,
        )
    elif not isinstance(policy, ExportPolicy):
        policy = ExportPolicy(rules=policy)

    objects = _objects_of(bundle)
    initial = _initial_violations(objects, policy)
    required = _required_selectors(policy)

    result = _solve(objects, policy, required)
    if result is None:
        violations = initial or policy.violations(objects)
        blocking = next(
            (violation for violation in violations if violation.kind == "combination"),
            violations[0] if violations else None,
        )
        raise ExportConstraintError(violations=violations, blocking_rule=blocking.rule if blocking else None)

    released = _build_output(bundle, result, single=_is_single_object(bundle))
    removed_objects = [obj for obj in objects if obj not in result]
    removed_fields = _removed_fields(objects, result)
    try:
        released._export_removed_objects = removed_objects
        released._export_removed_fields = removed_fields
        released._export_policy = policy
    except (AttributeError, TypeError):
        pass
    return released


def _build_output(template, objects, single=False):
    import stix2
    from .base import _STIXBase

    if single:
        if not objects:
            raise ExportConstraintError("Export removed the only object in the package.")
        obj = objects[0]
        if isinstance(template, _STIXBase):
            try:
                return type(template)(allow_custom=True, **obj)
            except TypeError:
                return type(template)(**obj)
        from .parsing import parse

        return parse(obj, allow_custom=True)

    bundle_cls = stix2.v21.Bundle

    if isinstance(template, _STIXBase):
        if template.get("type") == "bundle":
            bundle_cls = type(template)
            if "spec_version" in template and template.get("spec_version") == "2.0":
                bundle_cls = stix2.v20.Bundle
        elif "spec_version" in template and template.get("spec_version") == "2.0":
            bundle_cls = stix2.v20.Bundle
    elif isinstance(template, Mapping):
        if template.get("spec_version") == "2.0":
            bundle_cls = stix2.v20.Bundle
    elif isinstance(template, (str, bytes)):
        from .utils import _get_dict

        try:
            data = _get_dict(template)
        except (TypeError, ValueError):
            data = {}
        if isinstance(data, Mapping) and data.get("spec_version") == "2.0":
            bundle_cls = stix2.v20.Bundle

    try:
        return bundle_cls(objects=objects, allow_custom=True)
    except TypeError:
        return bundle_cls(objects=objects)


def _is_single_object(bundle) -> bool:
    from .base import _STIXBase
    from .utils import _get_dict

    if isinstance(bundle, _STIXBase):
        return bundle.get("type") != "bundle"
    if isinstance(bundle, Mapping):
        return bundle.get("type") != "bundle"
    if isinstance(bundle, (str, bytes)):
        try:
            data = _get_dict(bundle)
        except (TypeError, ValueError):
            return False
        return isinstance(data, Mapping) and data.get("type") != "bundle"
    return False


def _removed_fields(before, after):
    after_by_id = {obj.get("id"): obj for obj in after if obj.get("id")}
    removed = []
    for obj in before:
        oid = obj.get("id")
        remaining = after_by_id.get(oid)
        if remaining is None:
            continue
        for key in obj:
            if key not in remaining:
                removed.append((oid, key))
    return removed


def check_bundle(bundle, policy=None, **kwargs) -> list[ConstraintViolation]:
    """Return all violations without attempting to redact anything."""
    if policy is None:
        policy = ExportPolicy(**kwargs)
    elif not isinstance(policy, ExportPolicy):
        policy = ExportPolicy(rules=policy)
    return policy.violations(bundle)


def validate_bundle(bundle, policy=None, **kwargs) -> bool:
    """Validate ``bundle`` against a policy, raising on the first failure."""
    violations = check_bundle(bundle, policy, **kwargs)
    if violations:
        blocking = next(
            (violation for violation in violations if violation.kind == "combination"),
            violations[0],
        )
        raise ExportConstraintError(violations=violations, blocking_rule=blocking.rule)
    return True


def merge_bundles(*bundles, policy=None, **kwargs):
    """Merge bundles and validate the combined result.

    Bundles which are releasable individually may become non-releasable when
    combined (for example, two objects reveal an association only when they
    appear together).  If ``policy`` is supplied, the merged bundle is checked
    and exported under it; :class:`ExportConstraintError` names the blocking
    rule.  Without a policy the merged objects are returned unchanged.
    """
    if policy is None and bundles and isinstance(bundles[-1], ExportPolicy):
        policy = bundles[-1]
        bundles = bundles[:-1]

    flattened = []
    for bundle in bundles:
        if isinstance(bundle, (list, tuple, set, frozenset)) and not _is_stix_object(bundle):
            flattened.extend(bundle)
        else:
            flattened.append(bundle)

    if policy is None and not any(
        value is not None
        for value in (
            kwargs.get("forbidden_combinations"),
            kwargs.get("required_fields"),
            kwargs.get("forbidden"),
            kwargs.get("required"),
            kwargs.get("forbidden_fields"),
            kwargs.get("mandatory_fields"),
            kwargs.get("prohibitions"),
            kwargs.get("rules"),
            kwargs.get("constraints"),
        )
    ):
        for bundle in flattened:
            inferred = getattr(bundle, "_export_policy", None)
            if isinstance(inferred, ExportPolicy):
                policy = inferred
                break

    objects = []
    by_id = {}
    order = []
    for bundle in flattened:
        for obj in _objects_of(bundle):
            oid = obj.get("id")
            if oid is None:
                objects.append(obj)
                continue
            if oid not in by_id:
                by_id[oid] = obj
                order.append(oid)
            elif by_id[oid] != obj:
                # Prefer the newest representation of an existing id.
                if str(obj.get("modified", "")) > str(by_id[oid].get("modified", "")):
                    by_id[oid] = obj

    objects = [by_id[oid] for oid in order] + objects
    template = next(
        (
            bundle for bundle in flattened
            if _is_stix_object(bundle) and bundle.get("type") == "bundle"
        ),
        None,
    )
    if template is None:
        template = next(
            (
                bundle for bundle in flattened
                if isinstance(bundle, Mapping) and bundle.get("type") == "bundle"
            ),
            None,
        )
    merged = _build_output(template, objects)

    if policy is None and not any(
        value is not None
        for value in (
            kwargs.get("forbidden_combinations"),
            kwargs.get("required_fields"),
            kwargs.get("forbidden"),
            kwargs.get("required"),
            kwargs.get("forbidden_fields"),
            kwargs.get("mandatory_fields"),
            kwargs.get("prohibitions"),
            kwargs.get("rules"),
            kwargs.get("constraints"),
        )
    ):
        return merged

    return export_bundle(merged, policy, **kwargs)


def _is_stix_object(value) -> bool:
    from .base import _STIXBase

    return isinstance(value, _STIXBase)


class ExportBackend:
    """Small stateful facade around a release policy."""

    def __init__(self, policy: ExportPolicy | None = None, **policy_kwargs):
        self.policy = policy or ExportPolicy(**policy_kwargs)

    def export(self, bundle, **kwargs):
        return export_bundle(bundle, self.policy, **kwargs)

    def validate(self, bundle):
        return validate_bundle(bundle, self.policy)

    def check(self, bundle):
        return check_bundle(bundle, self.policy)

    def merge(self, *bundles, **kwargs):
        return merge_bundles(*bundles, policy=self.policy, **kwargs)


# Readable aliases ----------------------------------------------------------
CombinationProhibition = ForbiddenCombination
CombinationRule = ForbiddenCombination
RequiredFieldConstraint = RequiredField
ReleasePolicy = ExportPolicy
ExportPolicyError = ExportConstraintError
ReleaseConstraintError = ExportConstraintError
UnreleasableBundleError = ExportConstraintError
PolicyViolation = ConstraintViolation
ExportRuleViolation = ConstraintViolation
FieldRequirement = RequiredField
STIXExportBackend = ExportBackend
ReleaseBackend = ExportBackend
ReleasePolicyError = ExportConstraintError

export = export_bundle
release = export_bundle
release_bundle = export_bundle
merge = merge_bundles
