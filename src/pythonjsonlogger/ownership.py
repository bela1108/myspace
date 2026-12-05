"""Field ownership, conflict diagnostics and platform redaction.

The public log contract fixes the names (and shapes) of the fields a formatter
publishes.  Team supplied ``extra`` attributes and dictionary messages are
dynamic extensions and may declare keys with the same output names as those
contract fields, including nested same-named trees.

This opt-in layer keeps field ownership fixed across construction, renaming
and serialization:

* :class:`FieldOwnership` records the output keys owned by the platform contract
  and collects minimal conflict diagnostics.
* :class:`RedactionPolicy` applies the platform's redaction declarations to the
  final serialized tree.  Declarations are formatter configuration and can never
  be overridden by log data, regardless of field order or entry channel.
* :func:`get_platform_license` supplies the public license marker from package
  metadata rather than from extension data.

The legacy formatter behaviour is unchanged unless the ownership mode is
enabled (via ``field_ownership``, ``redact_fields`` or ``license_marker``).

*Added in 4.3*
"""

### IMPORTS
### ============================================================================
## Future
from __future__ import annotations

## Standard Library
from dataclasses import dataclass
from functools import lru_cache
from importlib import metadata
import warnings
from typing import Any, Mapping, Sequence

## Installed

## Application


### CONSTANTS
### ============================================================================
FIELD_OWNER_PLATFORM = "platform"
"""Owner label for fields declared by the platform formatter configuration."""

FIELD_OWNER_EXTENSION = "extension"
"""Owner label for dynamic fields supplied through ``extra`` or a dict message."""

DEFAULT_REDACTION_MASK = "***"
"""Default replacement value for redacted paths."""

LICENSE_FIELD_NAME = "license"
"""Canonical output key of the platform license marker."""

PLATFORM_LICENSE_FALLBACK = "BSD-2-Clause"
"""License identifier used when package metadata is unavailable."""


### DATA TYPES
### ============================================================================
class FieldConflictWarning(UserWarning):
    """Warning emitted when an extension field collides with a platform field.

    The collision is resolved in favour of the platform-owned value; the warning
    is the minimal diagnostic for the conflict.

    *Added in 4.3*
    """


@dataclass(frozen=True)
class FieldSpec:
    """A field of the public log contract.

    Args:
        name: canonical field name (a :class:`logging.LogRecord` attribute or a
            formatter configuration key).
        shape: short description of the expected value shape.
        description: human readable description of the field.
    """

    name: str
    shape: str
    description: str = ""


@dataclass(frozen=True)
class FieldConflict:
    """A single ownership conflict detected while assembling a log record.

    Args:
        output_key: final JSON output key that collided.
        source: extension source that supplied the value (``"extra"`` or
            ``"message_dict"``).
        platform_source: platform layer that owns ``output_key``.
        message: minimal, one-line diagnostic.
    """

    output_key: str
    source: str
    platform_source: str
    message: str

    def __str__(self) -> str:
        return self.message


@dataclass(frozen=True)
class RedactionRule:
    """A single dotted-path redaction declaration.

    Args:
        path: tuple of dictionary segments identifying the sensitive value.
        mask: replacement value written at the path.
    """

    path: tuple[str, ...]
    mask: str


@dataclass(frozen=True)
class _PlatformField:
    output_key: str
    source: str
    canonical: str | None = None
    shape: str | None = None


### PUBLIC LOG CONTRACT
### ============================================================================
PUBLIC_LOG_FIELDS: tuple[FieldSpec, ...] = (
    FieldSpec("args", "any", "Arguments used to format the log message."),
    FieldSpec("asctime", "str", "Human readable time the record was created."),
    FieldSpec("created", "float", "Creation time as a POSIX timestamp."),
    FieldSpec(
        "exc_info",
        "tuple[type, BaseException, TracebackType] | str | list[str] | None",
        "Exception information, optionally formatted as lines.",
    ),
    FieldSpec("exc_text", "str | None", "Cached formatted exception text."),
    FieldSpec("filename", "str", "Filename where the log call was made."),
    FieldSpec("funcName", "str", "Function name where the log call was made."),
    FieldSpec("levelname", "str", "Text representation of the logging level."),
    FieldSpec("levelno", "int", "Numeric logging level."),
    FieldSpec("lineno", "int", "Line number where the log call was made."),
    FieldSpec("module", "str", "Module name where the log call was made."),
    FieldSpec("msecs", "float", "Millisecond component of the creation time."),
    FieldSpec("message", "str", "Formatted log message."),
    FieldSpec("msg", "str | dict", "Original message argument."),
    FieldSpec("name", "str", "Logger name."),
    FieldSpec("pathname", "str", "Full pathname where the log call was made."),
    FieldSpec("process", "int", "Process identifier."),
    FieldSpec("processName", "str", "Process name."),
    FieldSpec("relativeCreated", "float", "Milliseconds since logging configuration."),
    FieldSpec("stack_info", "str | list[str] | None", "Formatted stack information."),
    FieldSpec("taskName", "str", "Asyncio task name (Python 3.12 and later)."),
    FieldSpec("thread", "int", "Thread identifier."),
    FieldSpec("threadName", "str", "Thread name."),
)
"""The standard field names and shapes published by the logging contract.

These mirror the default :class:`logging.LogRecord` attributes tracked by
:data:`pythonjsonlogger.core.RESERVED_ATTRS`.  The ownership registry additionally
tracks the final output keys produced by ``rename_fields``.
"""

CANONICAL_FIELD_SHAPES: dict[str, str] = {spec.name: spec.shape for spec in PUBLIC_LOG_FIELDS}


@lru_cache(maxsize=1)
def get_platform_license() -> str:
    """Return the platform's public license marker value.

    The value is sourced from package metadata (``License-Expression``) and falls
    back to the license declared by the project.  Log data and extension fields
    can never change this value.

    *Added in 4.3*
    """
    try:
        package_metadata = metadata.metadata("python-json-logger")
    except metadata.PackageNotFoundError:
        return PLATFORM_LICENSE_FALLBACK
    license_expression = package_metadata.get("License-Expression")
    if license_expression:
        return license_expression
    license_value = package_metadata.get("License")
    if license_value and license_value != "UNKNOWN":
        return license_value
    return PLATFORM_LICENSE_FALLBACK


### REDACTION
### ============================================================================
class RedactionPolicy:
    """Platform redaction declarations applied to the final log tree.

    Declarations may be given as:

    * a sequence of dotted paths, e.g. ``["employee.ssn", "user.email"]``;
    * a mapping of dotted path to replacement mask, e.g.
      ``{"employee.ssn": "[redacted]"}``;
    * a single dotted path string.

    Paths address the **final JSON output** names, i.e. after ``rename_fields``.
    Rules are normalized once at construction and applied after every field
    source has been merged, so extension fields supplied in any order or through
    any channel can neither disable a declaration nor leave a declared value
    unmasked.

    *Added in 4.3*
    """

    def __init__(
        self,
        declarations: Sequence[str] | Mapping[str, str] | str | None = None,
        *,
        default_mask: str = DEFAULT_REDACTION_MASK,
    ) -> None:
        self.default_mask = default_mask
        self.rules: tuple[RedactionRule, ...] = self._normalize(declarations, default_mask)

    @staticmethod
    def _normalize(
        declarations: Sequence[str] | Mapping[str, str] | str | None,
        default_mask: str,
    ) -> tuple[RedactionRule, ...]:
        if declarations is None:
            return ()
        if isinstance(declarations, Mapping):
            raw_rules: list[tuple[Any, Any]] = list(declarations.items())
        elif isinstance(declarations, str):
            raw_rules = [(declarations, default_mask)]
        else:
            raw_rules = [(path, default_mask) for path in declarations]

        rules: list[RedactionRule] = []
        for path, mask in raw_rules:
            if not isinstance(path, str) or not path.strip():
                raise ValueError("Redaction paths must be non-empty dotted strings")
            segments = tuple(path.split("."))
            if any(not segment for segment in segments):
                raise ValueError(f"Redaction path {path!r} has no field segments")
            if mask is None:
                mask = default_mask
            if not isinstance(mask, str):
                raise TypeError(
                    f"Redaction mask for {path!r} must be a string, got {type(mask).__name__}"
                )
            rules.append(RedactionRule(path=segments, mask=mask))
        return tuple(rules)

    def __bool__(self) -> bool:
        return bool(self.rules)

    def paths(self) -> tuple[str, ...]:
        """Return the declared dotted paths in normalized form."""
        return tuple(".".join(rule.path) for rule in self.rules)

    def apply(self, data: dict[str, Any]) -> dict[str, Any]:
        """Mask every declared path in ``data`` in place and return ``data``."""
        for rule in self.rules:
            self._apply_rule(data, rule)
        return data

    @staticmethod
    def _apply_rule(data: dict[str, Any], rule: RedactionRule) -> None:
        current: Any = data
        for segment in rule.path[:-1]:
            if not isinstance(current, dict) or segment not in current:
                return
            current = current[segment]
        leaf = rule.path[-1]
        if isinstance(current, dict) and leaf in current:
            current[leaf] = rule.mask


### OWNERSHIP REGISTRY
### ============================================================================
class FieldOwnership:
    """Fixed ownership of output fields for one formatter.

    The registry is populated while the formatter is constructed (taking
    ``rename_fields`` into account) and consulted while fields are serialized.
    It is the single authority deciding whether an output key belongs to the
    platform contract or to dynamic extension data.

    Conflicts are recorded as :class:`FieldConflict` diagnostics and a minimal
    :class:`FieldConflictWarning` is emitted once per output key and extension
    source.  The platform-owned value always wins.

    *Added in 4.3*
    """

    def __init__(self) -> None:
        self._platform_fields: dict[str, _PlatformField] = {}
        self._protected_trees: dict[str, RedactionRule] = {}
        self.conflicts: list[FieldConflict] = []
        self._diagnosed: set[tuple[str, str]] = set()

    def register_platform(
        self,
        output_key: str,
        *,
        source: str,
        canonical: str | None = None,
        shape: str | None = None,
    ) -> None:
        """Declare ``output_key`` as owned by a platform configuration layer."""
        if output_key not in self._platform_fields:
            self._platform_fields[output_key] = _PlatformField(
                output_key=output_key, source=source, canonical=canonical, shape=shape
            )
        return

    def register_protected_tree(self, root_key: str, rule: RedactionRule) -> None:
        """Declare a tree root covered by a platform redaction rule."""
        self._protected_trees.setdefault(root_key, rule)
        return

    def is_platform_owned(self, output_key: str) -> bool:
        """Return whether ``output_key`` is a platform-owned output field."""
        return output_key in self._platform_fields

    def platform_source(self, output_key: str) -> str | None:
        """Return the platform layer owning ``output_key``, if any."""
        field = self._platform_fields.get(output_key)
        return field.source if field is not None else None

    def platform_keys(self) -> frozenset[str]:
        """Return all platform-owned output keys."""
        return frozenset(self._platform_fields)

    def is_protected_tree_root(self, output_key: str) -> bool:
        """Return whether ``output_key`` roots a redaction-protected tree."""
        return output_key in self._protected_trees

    def record_conflict(
        self,
        output_key: str,
        *,
        source: str,
        platform_source: str | None = None,
        warn: bool = True,
    ) -> FieldConflict:
        """Record a collision and emit a minimal diagnostic warning."""
        owner_source = platform_source or self.platform_source(output_key) or FIELD_OWNER_PLATFORM
        message = (
            f"Field {output_key!r} is owned by the platform log contract "
            f"({owner_source}); the {source} value cannot override it."
        )
        conflict = FieldConflict(
            output_key=output_key,
            source=source,
            platform_source=owner_source,
            message=message,
        )
        self.conflicts.append(conflict)
        dedupe_key = (output_key, source)
        if warn and dedupe_key not in self._diagnosed:
            self._diagnosed.add(dedupe_key)
            warnings.warn(message, FieldConflictWarning, stacklevel=2)
        return conflict

    def reset_conflicts(self) -> None:
        """Clear recorded conflicts and the warning deduplication state."""
        self.conflicts.clear()
        self._diagnosed.clear()
        return
