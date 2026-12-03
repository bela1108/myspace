from __future__ import annotations

import copy
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from csp.constants import NONE, SELF
from csp.utils import build_policy, default_config

DIRECTIVES_T = dict[str, Any]

#: Directives that a bounded tightening pass is allowed to constrain further.
#: Tightening only appends restrictions and is limited to these directives;
#: it can never remove inherited sources or touch unrelated directives.
TIGHTENABLE_DIRECTIVES: frozenset[str] = frozenset(
    {
        # Fetch directives.
        "default-src",
        "child-src",
        "connect-src",
        "font-src",
        "frame-src",
        "img-src",
        "manifest-src",
        "media-src",
        "object-src",
        "prefetch-src",  # Deprecated.
        "script-src",
        "script-src-attr",
        "script-src-elem",
        "style-src",
        "style-src-attr",
        "style-src-elem",
        "worker-src",
        # Document and navigation directives.
        "base-uri",
        "form-action",
        "frame-ancestors",
        "navigate-to",
        "sandbox",
        # Security toggles that a tightening pass may only enable.
        "upgrade-insecure-requests",
        "block-all-mixed-content",  # Deprecated.
    }
)

#: Boolean directives that a tightening pass may only enable.
BOOLEAN_DIRECTIVES: frozenset[str] = frozenset({"upgrade-insecure-requests", "block-all-mixed-content"})

#: The bounded hardening applied by the public read-only entry on top of the
#: inherited normal base policy. Each entry either adds a missing restriction
#: or appends a stricter source expression; nothing inherited is removed.
READ_ONLY_TIGHTENING: DIRECTIVES_T = {
    "object-src": [NONE],
    "base-uri": [SELF],
    "form-action": [SELF],
    "frame-ancestors": [SELF],
}


class PolicyConfigurationError(ValueError):
    """Raised when a base policy inheritance or tightening operation is invalid."""


def _coerce_values(value: Any) -> list[Any]:
    if isinstance(value, (list, tuple, set, frozenset)):
        return list(value)
    return [value]


def _copy_directives(directives: Mapping[str, Any] | None) -> DIRECTIVES_T:
    if not directives:
        return {}
    return {key: copy.deepcopy(value) for key, value in directives.items()}


@dataclass
class PolicyBase:
    """A selectable, named Content-Security-Policy base policy.

    Policies form an explicit inheritance chain. A child policy inherits every
    directive from its parent: directives declared in the child's
    ``directives`` layer replace the inherited value for that key, while the
    ``updates`` layer appends values. This mirrors the config/replace/update
    layers understood by :func:`csp.utils.build_policy`.

    Use :meth:`inherit` to derive a policy with explicit overrides and
    :meth:`tighten` to derive a restricted policy. Tightening is deliberately
    bounded: it only accepts directives in ``allowed`` and only appends
    restrictions, so a derived entry can never silently loosen the base it
    inherits. Instances and their resolved mappings are never mutated by
    derivation, which keeps a shared middleware safe across requests.
    """

    name: str
    directives: DIRECTIVES_T = field(default_factory=dict)
    updates: DIRECTIVES_T = field(default_factory=dict)
    parent: PolicyBase | None = field(default=None, repr=False)

    @classmethod
    def from_directives(cls, directives: Mapping[str, Any] | None = None, name: str = "custom") -> PolicyBase:
        """Create a standalone base policy from a directive mapping."""
        return cls(name=name, directives=_copy_directives(directives))

    def inherit(
        self,
        name: str,
        directives: Mapping[str, Any] | None = None,
        *,
        updates: Mapping[str, Any] | None = None,
    ) -> PolicyBase:
        """Return a child policy that inherits this policy.

        ``directives`` replace inherited values for the given keys; ``updates``
        append to inherited list values. The parent policy is not modified.
        """
        return PolicyBase(
            name=name,
            directives=_copy_directives(directives),
            updates=_copy_directives(updates),
            parent=self,
        )

    def tighten(
        self,
        changes: Mapping[str, Any],
        *,
        allowed: frozenset[str] | set[str] = TIGHTENABLE_DIRECTIVES,
        name: str | None = None,
    ) -> PolicyBase:
        """Return a derived policy with bounded, append-only restrictions.

        Every targeted directive must be in ``allowed``. Source directives
        receive non-empty source expressions that are appended to the inherited
        values; boolean directives may only be enabled. This makes the
        tightening a limited, auditable strengthening rather than an arbitrary
        replacement that could weaken the inherited policy.
        """
        validated = self._validate_tightening(changes, frozenset(allowed))
        return self.inherit(name or f"{self.name}-tightened", updates=validated)

    @staticmethod
    def _validate_tightening(changes: Mapping[str, Any], allowed: frozenset[str]) -> DIRECTIVES_T:
        if not isinstance(changes, Mapping):
            raise PolicyConfigurationError("A tightening pass must be a mapping of directive to values.")
        validated: DIRECTIVES_T = {}
        for directive, value in changes.items():
            if directive not in allowed:
                raise PolicyConfigurationError(f"Cannot tighten {directive!r}: the directive is outside the allowed tightening set.")
            values = _coerce_values(value)
            if directive in BOOLEAN_DIRECTIVES:
                if not values or any(item is not True for item in values):
                    raise PolicyConfigurationError(f"Boolean directive {directive!r} can only be enabled by a tightening pass.")
            elif not values or any(not isinstance(item, str) or not item for item in values):
                raise PolicyConfigurationError(f"Tightening values for {directive!r} must be non-empty source expressions.")
            validated[directive] = copy.deepcopy(values)
        return validated

    def resolved_directives(self) -> DIRECTIVES_T:
        """Merge the inheritance chain into one directive mapping.

        Replace layers (``directives``) override inherited keys; append layers
        (``updates``) extend inherited values. The returned mapping and its
        values are fresh copies, so callers cannot mutate the policy chain.
        """
        chain: list[PolicyBase] = []
        node: PolicyBase | None = self
        while node is not None:
            chain.append(node)
            node = node.parent

        resolved: DIRECTIVES_T = {}
        for policy in reversed(chain):
            for key, value in policy.directives.items():
                resolved[key] = _coerce_values(copy.deepcopy(value))
            for key, value in policy.updates.items():
                appended = _coerce_values(copy.deepcopy(value))
                if key in resolved and resolved[key] is not None:
                    resolved[key] = [*resolved[key], *appended]
                else:
                    resolved[key] = appended
        return resolved

    def build(self, *, nonce: str | None = None, report_only: bool = False) -> str:
        """Render the resolved policy to a CSP header value."""
        return build_policy(
            config=default_config(self.resolved_directives()),
            nonce=nonce,
            report_only=report_only,
        )


#: The conventional minimal base shared by the entries: same-origin default
#: sources. This matches django-csp's built-in default when no directives are
#: configured.
STANDARD_POLICY: PolicyBase = PolicyBase.from_directives({"default-src": [SELF]}, name="standard")

#: The public read-only base. It inherits :data:`STANDARD_POLICY` and applies
#: :data:`READ_ONLY_TIGHTENING`, adding plugin blocking and same-origin
#: document/navigation guards without removing the inherited baseline.
READ_ONLY_POLICY: PolicyBase = STANDARD_POLICY.tighten(READ_ONLY_TIGHTENING, name="public-read-only")

#: Named base policies that the middleware entries can select explicitly.
BASE_POLICIES: dict[str, PolicyBase] = {
    "standard": STANDARD_POLICY,
    "read-only": READ_ONLY_POLICY,
    "readonly": READ_ONLY_POLICY,
}


def get_base_policy(name: str) -> PolicyBase:
    """Return a registered base policy by name."""
    try:
        return BASE_POLICIES[name]
    except KeyError as exc:
        choices = ", ".join(sorted(BASE_POLICIES))
        raise PolicyConfigurationError(f"Unknown base policy {name!r}; choose from: {choices}.") from exc
