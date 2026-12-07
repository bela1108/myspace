# defusedxml
#
# Copyright (c) 2013-2026 by Christian Heimes <christian@python.org>
# Licensed to PSF under a Contributor Agreement.
# See https://www.python.org/psf/license for licensing details.
"""Material-category bound parsing policy contexts.

Archive imports handle two kinds of XML material:

* ordinary forms, which keep the historical strict defusedxml defaults
  (entity declarations and external references are refused);
* offline templates delivered by trusted departments, which may rely on a
  legacy parser compatibility setting (for example expanding internal
  entities).

The trust decision is never made by this module from a category name.  The
caller validates the material metadata and then binds an explicit
MaterialPolicy (or a description of one) to the current scope with
policy_context.  ElementTree and SAX parsers created while the context is
active resolve the same policy, including parsers driven by
defusedxml.ElementTree.iterparse.

The active policy is stored in a contextvars.ContextVar and managed with a
reset token, so nested contexts restore their outer policy, exceptions tear
the context down correctly and consecutive reads on the same worker thread
(or different worker threads) cannot leak policy state.
"""

from __future__ import annotations

import contextvars
from contextlib import contextmanager
from typing import Any, Iterator, Mapping, Optional

__all__ = [
    "UNSET",
    "MaterialPolicy",
    "Policy",
    "ParsePolicy",
    "MaterialParsePolicy",
    "MaterialCategory",
    "MaterialMetadata",
    "PolicyContext",
    "MaterialPolicyContext",
    "policy_context",
    "material_policy",
    "material_policy_context",
    "material_context",
    "policy_scope",
    "material_scope",
    "bind_policy",
    "bind_material_policy",
    "current_policy",
    "get_current_policy",
    "active_policy",
    "get_policy",
    "coerce_policy",
    "resolve_policy",
    "resolve_bound_policy",
    "register_policy",
    "register_material_policy",
    "policy_for",
    "policy_for_category",
    "DEFAULT_POLICY",
    "STRICT_POLICY",
    "STRICT",
    "STRICT_ALL_POLICY",
    "STRICT_ALL",
    "COMPAT_POLICY",
    "COMPATIBILITY_POLICY",
    "LEGACY_TEMPLATE_POLICY",
    "TEMPLATE_COMPAT_POLICY",
    "COMPAT",
    "COMPATIBILITY",
]

UNSET = object()

DEFAULT_FORBID_DTD = False
DEFAULT_FORBID_ENTITIES = True
DEFAULT_FORBID_EXTERNAL = True

COMPAT_FORBID_DTD = False
COMPAT_FORBID_ENTITIES = False
COMPAT_FORBID_EXTERNAL = True

_POLICY_VAR: Any = contextvars.ContextVar("defusedxml_active_material_policy", default=None)

_NAMED_POLICIES: dict = {}
_CATEGORY_POLICIES: dict = {}

CATEGORY_KEYS = ("material_category", "category", "material_type", "material")

_STRICT_NAME_ALIASES = {
    "strict",
    "strict-policy",
    "strict_policy",
    "default",
    "standard",
    "ordinary",
    "form",
    "forms",
    "regular-form",
    "regular_form",
    "regular form",
    "normal",
}

_COMPAT_NAME_ALIASES = {
    "compat",
    "compatible",
    "compatibility",
    "compatibility-policy",
    "legacy",
    "legacy-template",
    "legacy_template",
    "old-template",
    "old_template",
    "template",
    "templates",
    "offline-template",
    "offline_template",
    "trusted-template",
    "trusted_template",
    "trusted-department-template",
}


class MaterialPolicy:
    """Explicit parser guard policy bound to a material category.

    The three forbid_* flags mirror the keyword arguments accepted by
    DefusedXMLParser and DefusedExpatParser.
    """

    def __init__(
        self,
        name: str = "strict",
        material_category: Optional[str] = None,
        forbid_dtd: bool = DEFAULT_FORBID_DTD,
        forbid_entities: bool = DEFAULT_FORBID_ENTITIES,
        forbid_external: bool = DEFAULT_FORBID_EXTERNAL,
        compatibility: bool = False,
        trusted: bool = False,
        description: Optional[str] = None,
        metadata: Optional[Mapping[str, Any]] = None,
        category: Optional[str] = None,
        **extra: Any,
    ) -> None:
        self.name = str(name)
        category_value = material_category if material_category is not None else category
        self.material_category = category_value
        self.category = category_value
        self.forbid_dtd = bool(forbid_dtd)
        self.forbid_entities = bool(forbid_entities)
        self.forbid_external = bool(forbid_external)
        self.compatibility = bool(compatibility)
        self.trusted = bool(trusted)
        self.description = description
        self.metadata = dict(metadata or {})
        if extra:
            self.metadata.update(extra)

    @classmethod
    def strict(
        cls, material_category: Optional[str] = None, **overrides: Any
    ) -> "MaterialPolicy":
        """Current strict policy used for ordinary forms."""
        options = dict(
            name="strict",
            material_category=material_category,
            forbid_dtd=DEFAULT_FORBID_DTD,
            forbid_entities=DEFAULT_FORBID_ENTITIES,
            forbid_external=DEFAULT_FORBID_EXTERNAL,
        )
        options.update(overrides)
        return cls(**options)

    @classmethod
    def strict_all(
        cls, material_category: Optional[str] = None, **overrides: Any
    ) -> "MaterialPolicy":
        """Maximum-protection policy that also bans DTD declarations."""
        options = dict(
            name="strict-all",
            material_category=material_category,
            forbid_dtd=True,
            forbid_entities=True,
            forbid_external=True,
        )
        options.update(overrides)
        return cls(**options)

    @classmethod
    def compatible(
        cls, material_category: Optional[str] = None, **overrides: Any
    ) -> "MaterialPolicy":
        """Legacy compatibility policy for trusted offline templates."""
        options = dict(
            name="compat",
            material_category=material_category,
            forbid_dtd=COMPAT_FORBID_DTD,
            forbid_entities=COMPAT_FORBID_ENTITIES,
            forbid_external=COMPAT_FORBID_EXTERNAL,
            compatibility=True,
            trusted=True,
        )
        options.update(overrides)
        return cls(**options)

    legacy = compatible

    @classmethod
    def from_metadata(
        cls, metadata: Any, policy: Any = None, **overrides: Any
    ) -> "MaterialPolicy":
        """Build a policy from caller-validated material metadata.

        The caller validates metadata (department trust, template
        eligibility, ...); this method only reads the validated description
        and never invents trust for an unknown category.
        """
        data = _metadata_to_mapping(metadata)
        category = _first_value(data, CATEGORY_KEYS, None)
        policy_description = policy
        if policy_description is None:
            policy_description = _first_value(
                data, ("policy", "policy_name", "profile", "mode"), None
            )
        built = coerce_policy(policy_description, category=category)
        if built is None:
            is_compat = bool(
                _first_value(
                    data,
                    ("compatibility", "compat", "legacy", "allow_legacy"),
                    False,
                )
                or _first_value(data, ("trusted", "trusted_department", "template"), False)
            )
            built = cls.compatible(category) if is_compat else cls.strict(category)
        return built.replace(**overrides)

    def replace(self, **changes: Any) -> "MaterialPolicy":
        """Return a copy with the given fields overridden."""
        values = dict(
            name=self.name,
            material_category=self.material_category,
            forbid_dtd=self.forbid_dtd,
            forbid_entities=self.forbid_entities,
            forbid_external=self.forbid_external,
            compatibility=self.compatibility,
            trusted=self.trusted,
            description=self.description,
            metadata=self.metadata,
        )
        values.update(changes)
        return type(self)(**values)

    def with_category(self, category: Optional[str]) -> "MaterialPolicy":
        return self.replace(material_category=category)

    def bind(
        self,
        category: Optional[str] = None,
        **options: Any,
    ) -> "PolicyContext":
        """Bind this policy (and optionally a category) as a context scope."""
        return PolicyContext(
            self,
            category=category if category is not None else self.material_category,
            **options,
        )

    def guard_kwargs(self) -> dict:
        """Keyword arguments accepted by the defusedxml parsers."""
        return {
            "forbid_dtd": self.forbid_dtd,
            "forbid_entities": self.forbid_entities,
            "forbid_external": self.forbid_external,
        }

    def label(self) -> str:
        if self.material_category:
            return "{}@{}".format(self.name, self.material_category)
        return self.name

    def __eq__(self, other: Any) -> bool:
        if not isinstance(other, MaterialPolicy):
            return NotImplemented
        return self.guard_kwargs() == other.guard_kwargs() and (
            self.name == other.name and self.material_category == other.material_category
        )

    def __hash__(self) -> int:
        return hash(
            (
                self.name,
                self.material_category,
                self.forbid_dtd,
                self.forbid_entities,
                self.forbid_external,
            )
        )

    def __repr__(self) -> str:
        return (
            "MaterialPolicy(name={!r}, material_category={!r}, "
            "forbid_dtd={}, forbid_entities={}, forbid_external={})"
        ).format(
            self.name,
            self.material_category,
            self.forbid_dtd,
            self.forbid_entities,
            self.forbid_external,
        )

    def __str__(self) -> str:
        return self.label()


Policy = MaterialPolicy
ParsePolicy = MaterialPolicy
MaterialParsePolicy = MaterialPolicy


class MaterialMetadata:
    """Validated material metadata descriptor.

    The caller constructs this (or an equivalent mapping) only after verifying
    department trust and template eligibility.  The policy context treats the
    descriptor as data; it does not perform the trust validation itself.
    """

    def __init__(
        self,
        material_category: str,
        *,
        policy: Any = None,
        trusted_department: bool = False,
        template: bool = False,
        validated: bool = True,
        department: Optional[str] = None,
        **extra: Any,
    ) -> None:
        self.material_category = material_category
        self.category = material_category
        self.policy = policy
        self.trusted_department = trusted_department
        self.template = template
        self.validated = validated
        self.department = department
        self.extra = extra

    def to_mapping(self) -> Mapping[str, Any]:
        data = {
            "material_category": self.material_category,
            "policy": self.policy,
            "trusted_department": self.trusted_department,
            "template": self.template,
            "validated": self.validated,
            "department": self.department,
        }
        data.update(self.extra)
        return data

    def to_policy(self, **overrides: Any) -> MaterialPolicy:
        return MaterialPolicy.from_metadata(self.to_mapping(), **overrides)

    def __repr__(self) -> str:
        return "MaterialMetadata(material_category={!r}, validated={})".format(
            self.material_category, self.validated
        )


class MaterialCategory(MaterialPolicy):
    """A material category bound to an optional explicit policy.

    Convenience value object for callers that describe a category first and
    attach the caller-validated policy (or policy description) afterwards.
    Instances are themselves MaterialPolicy objects and are accepted by
    every policy-aware parser and context helper.
    """

    def __init__(
        self,
        category: Optional[str] = None,
        policy: Any = None,
        name: Optional[str] = None,
        material_category: Optional[str] = None,
        **flags: Any,
    ) -> None:
        category_value = material_category if material_category is not None else category
        if policy is not None and not isinstance(policy, MaterialPolicy):
            policy = coerce_policy(policy, category=category_value)
        if policy is not None:
            options = dict(
                name=name or policy.name,
                material_category=category_value or policy.material_category,
                compatibility=policy.compatibility,
                trusted=policy.trusted,
                description=policy.description,
                metadata=policy.metadata,
            )
            options.update(policy.guard_kwargs())
            options.update(flags)
            super().__init__(**options)
        else:
            super().__init__(
                name=name or "strict",
                material_category=category_value,
                **flags,
            )

    def __repr__(self) -> str:
        return "MaterialCategory(category={!r}, policy={})".format(
            self.material_category, MaterialPolicy.__repr__(self)
        )


DEFAULT_POLICY = MaterialPolicy(
    name="default",
    material_category=None,
    forbid_dtd=DEFAULT_FORBID_DTD,
    forbid_entities=DEFAULT_FORBID_ENTITIES,
    forbid_external=DEFAULT_FORBID_EXTERNAL,
    description="Historical defusedxml defaults.",
)

STRICT_POLICY = MaterialPolicy.strict()
STRICT = STRICT_POLICY
STRICT_ALL_POLICY = MaterialPolicy.strict_all()
STRICT_ALL = STRICT_ALL_POLICY

COMPAT_POLICY = MaterialPolicy.compatible()
COMPATIBILITY_POLICY = COMPAT_POLICY
LEGACY_TEMPLATE_POLICY = COMPAT_POLICY
TEMPLATE_COMPAT_POLICY = COMPAT_POLICY
COMPAT = COMPAT_POLICY
COMPATIBILITY = COMPAT_POLICY


def _metadata_to_mapping(metadata: Any) -> Mapping[str, Any]:
    if metadata is None:
        return {}
    if isinstance(metadata, Mapping):
        return metadata
    to_mapping = getattr(metadata, "to_mapping", None)
    if callable(to_mapping):
        try:
            return to_mapping()
        except Exception:  # pragma: no cover - defensive
            pass
    return {
        key: getattr(metadata, key)
        for key in dir(metadata)
        if not key.startswith("_") and not callable(getattr(metadata, key, None))
    }


def _first_value(data: Mapping[str, Any], keys: tuple, default: Any = None) -> Any:
    for key in keys:
        if key in data and data[key] is not None:
            return data[key]
    return default


def _policy_from_object(obj: Any) -> MaterialPolicy:
    if isinstance(obj, MaterialPolicy):
        return obj
    name = getattr(obj, "name", None) or getattr(obj, "policy_name", None) or "strict"
    category = getattr(obj, "material_category", None) or getattr(obj, "category", None)
    return MaterialPolicy(
        name=name,
        material_category=category,
        forbid_dtd=getattr(obj, "forbid_dtd", DEFAULT_FORBID_DTD),
        forbid_entities=getattr(obj, "forbid_entities", DEFAULT_FORBID_ENTITIES),
        forbid_external=getattr(obj, "forbid_external", DEFAULT_FORBID_EXTERNAL),
        compatibility=bool(getattr(obj, "compatibility", False)),
        trusted=bool(getattr(obj, "trusted", False)),
    )


def _policy_from_mapping(data: Mapping[str, Any]) -> MaterialPolicy:
    category = _first_value(data, CATEGORY_KEYS, None)
    name = _first_value(data, ("name", "policy_name", "policy"), "strict")
    if not isinstance(name, str):
        name = getattr(name, "name", "strict") or "strict"
    compatibility = bool(_first_value(data, ("compatibility", "compat", "legacy"), False))
    defaults = COMPAT_POLICY if compatibility else STRICT_POLICY
    return MaterialPolicy(
        name=name,
        material_category=category,
        forbid_dtd=_first_value(data, ("forbid_dtd",), defaults.forbid_dtd),
        forbid_entities=_first_value(data, ("forbid_entities",), defaults.forbid_entities),
        forbid_external=_first_value(data, ("forbid_external",), defaults.forbid_external),
        compatibility=compatibility,
        trusted=bool(_first_value(data, ("trusted", "trusted_department"), False)),
        metadata=dict(data),
    )


def _lookup_named_policy(name: str) -> Optional[MaterialPolicy]:
    if name in _NAMED_POLICIES:
        return _NAMED_POLICIES[name]
    lowered = name.strip().lower()
    normalized = lowered.replace(" ", "-").replace("_", "-")
    if normalized in _STRICT_NAME_ALIASES or lowered in _STRICT_NAME_ALIASES:
        return STRICT_POLICY
    if normalized in _COMPAT_NAME_ALIASES or lowered in _COMPAT_NAME_ALIASES:
        return COMPAT_POLICY
    return None


def _coerce_base(policy: Any, meta: Mapping[str, Any]) -> Optional[MaterialPolicy]:
    if isinstance(policy, MaterialPolicy):
        return policy
    if isinstance(policy, str):
        base = _lookup_named_policy(policy)
        if base is None:
            base = _CATEGORY_POLICIES.get(policy)
        if base is None:
            # An unknown string is treated as a caller-supplied material
            # category bound to the strict profile.
            base = MaterialPolicy.strict(policy)
        return base
    if isinstance(policy, Mapping):
        return _policy_from_mapping(policy)
    if policy is not None:
        return _policy_from_object(policy)
    meta_policy = _first_value(meta, ("policy", "policy_name", "profile", "mode"), None)
    if isinstance(meta_policy, MaterialPolicy):
        return meta_policy
    if isinstance(meta_policy, Mapping):
        return _policy_from_mapping(meta_policy)
    if isinstance(meta_policy, str):
        return _lookup_named_policy(meta_policy) or _CATEGORY_POLICIES.get(meta_policy)
    if meta_policy is not None:
        return _policy_from_object(meta_policy)
    return None


def coerce_policy(
    policy: Any = None,
    category: Optional[str] = None,
    *,
    name: Optional[str] = None,
    forbid_dtd: Any = None,
    forbid_entities: Any = None,
    forbid_external: Any = None,
    compatibility: Optional[bool] = None,
    trusted: Optional[bool] = None,
    metadata: Any = None,
    **extra: Any,
) -> Optional[MaterialPolicy]:
    """Normalize any supported policy description into a MaterialPolicy.

    Returns None when no policy information was supplied.
    """
    if (
        policy is None
        and category is None
        and name is None
        and metadata is None
        and forbid_dtd is None
        and forbid_entities is None
        and forbid_external is None
        and compatibility is None
        and trusted is None
        and not extra
    ):
        return None

    meta = _metadata_to_mapping(metadata)
    if category is None:
        category = _first_value(meta, CATEGORY_KEYS, None)

    base = _coerce_base(policy, meta)

    meta_flags: dict = {}
    for flag_key in ("forbid_dtd", "forbid_entities", "forbid_external"):
        if flag_key in meta and meta[flag_key] is not None:
            meta_flags[flag_key] = bool(meta[flag_key])
    meta_compat = _first_value(meta, ("compatibility", "compat", "legacy", "allow_legacy"), None)
    meta_trusted = _first_value(meta, ("trusted", "trusted_department"), None)

    if base is None:
        if category is not None and category in _CATEGORY_POLICIES:
            # The application explicitly bound this validated category to a
            # policy via register_material_policy().
            base = _CATEGORY_POLICIES[category]
        else:
            inferred_compat = bool(meta_compat) or bool(
                meta_trusted and _first_value(meta, ("template",), False)
            )
            if compatibility is True or (compatibility is None and inferred_compat):
                base = COMPAT_POLICY
            else:
                base = STRICT_POLICY

    changes: dict = {}
    if category is not None:
        changes["material_category"] = category
    elif base.material_category is not None:
        changes["material_category"] = base.material_category
    if name is not None:
        changes["name"] = name

    for flag_key, explicit in (
        ("forbid_dtd", forbid_dtd),
        ("forbid_entities", forbid_entities),
        ("forbid_external", forbid_external),
    ):
        if explicit is not None:
            changes[flag_key] = bool(explicit)
        elif flag_key in meta_flags:
            changes[flag_key] = meta_flags[flag_key]

    if compatibility is not None:
        changes["compatibility"] = bool(compatibility)
    elif meta_compat is not None:
        changes["compatibility"] = bool(meta_compat)

    if trusted is not None:
        changes["trusted"] = bool(trusted)
    elif meta_trusted is not None:
        changes["trusted"] = bool(meta_trusted)

    effective_compat = changes.get("compatibility", base.compatibility)
    if (
        effective_compat
        and not any(
            key in changes for key in ("forbid_dtd", "forbid_entities", "forbid_external")
        )
        and base is STRICT_POLICY
    ):
        changes["forbid_dtd"] = COMPAT_FORBID_DTD
        changes["forbid_entities"] = COMPAT_FORBID_ENTITIES
        changes["forbid_external"] = COMPAT_FORBID_EXTERNAL
        changes.setdefault("name", "compat")

    if extra:
        changes["metadata"] = {**base.metadata, **extra}

    return base.replace(**changes) if changes else base


def register_policy(name: str, policy: Any = None, **options: Any) -> MaterialPolicy:
    """Register a named policy preset (or build one from options)."""
    if policy is None:
        policy = MaterialPolicy(name=name, **options)
    else:
        policy = coerce_policy(policy) or MaterialPolicy(name=name, **options)
    _NAMED_POLICIES[name] = policy
    return policy


def register_material_policy(
    category: str, policy: Any = None, *, overwrite: bool = False, **options: Any
) -> MaterialPolicy:
    """Bind a caller-validated material category to a policy.

    Registration is an explicit act of the importing application; the library
    never registers trust for a category on its own.
    """
    if not overwrite and category in _CATEGORY_POLICIES:
        return _CATEGORY_POLICIES[category]
    if policy is None:
        policy = MaterialPolicy.strict(category, **options)
    else:
        policy = coerce_policy(policy, category=category) or MaterialPolicy.strict(
            category, **options
        )
    if policy.material_category != category:
        policy = policy.with_category(category)
    _CATEGORY_POLICIES[category] = policy
    return policy


def policy_for_category(category: str) -> Optional[MaterialPolicy]:
    return _CATEGORY_POLICIES.get(category)


def policy_for(category: str) -> Optional[MaterialPolicy]:
    """Resolve a registered category or named policy."""
    if category in _CATEGORY_POLICIES:
        return _CATEGORY_POLICIES[category]
    return _lookup_named_policy(category)


def current_policy() -> Optional[MaterialPolicy]:
    """Return the policy bound to the current context, or None."""
    return _POLICY_VAR.get()


get_current_policy = current_policy
active_policy = current_policy


def get_policy(policy: Any = None, category: Optional[str] = None, **options: Any):
    """Resolve an explicit policy argument, falling back to the context."""
    bound = coerce_policy(policy, category=category, **options)
    if bound is not None:
        return bound
    return current_policy()


def resolve_policy(
    policy: Any = None, category: Optional[str] = None, **options: Any
) -> MaterialPolicy:
    """Resolve the applicable policy for a parser call.

    Explicit arguments win; otherwise the active context policy is used;
    when nothing is bound the historical strict defaults are returned.
    """
    bound = get_policy(policy, category=category, **options)
    return bound if bound is not None else DEFAULT_POLICY


def resolve_bound_policy(
    policy: Any = None, category: Optional[str] = None, **options: Any
) -> MaterialPolicy:
    """Resolve the policy that a new context scope should bind."""
    bound = coerce_policy(policy, category=category, **options)
    if bound is not None:
        return bound
    active = current_policy()
    if active is not None:
        return active
    return STRICT_POLICY


class PolicyContext:
    """Context manager that explicitly binds a material policy.

    Supports the same flexible arguments as policy_context and can be used
    directly as PolicyContext(category=..., policy=...).
    """

    def __init__(
        self,
        policy: Any = None,
        category: Optional[str] = None,
        material_category: Optional[str] = None,
        **options: Any,
    ) -> None:
        self.policy = resolve_bound_policy(
            policy,
            category=category if category is not None else material_category,
            **options,
        )
        self._token: Any = None

    def __enter__(self) -> MaterialPolicy:
        self._token = _POLICY_VAR.set(self.policy)
        return self.policy

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> bool:
        if self._token is not None:
            _POLICY_VAR.reset(self._token)
            self._token = None
        return False


MaterialPolicyContext = PolicyContext


@contextmanager
def policy_context(
    policy: Any = None,
    category: Optional[str] = None,
    material_category: Optional[str] = None,
    **options: Any,
) -> Iterator[MaterialPolicy]:
    """Bind a material-category policy for the duration of a with block.

    Example::

        with policy_context(category="regular-form"):
            ElementTree.parse(form_bytesio)

        with policy_context(COMPAT_POLICY.with_category("trusted-template")):
            ElementTree.parse(template_bytesio)

    The binding is isolated with a context-variable reset token, so nesting,
    exceptions and consecutive reads on the same worker do not leak policy.
    """
    context = PolicyContext(
        policy, category=category, material_category=material_category, **options
    )
    with context as bound:
        yield bound


material_policy = policy_context
material_policy_context = policy_context
material_context = policy_context
policy_scope = policy_context
material_scope = policy_context
bind_policy = policy_context
bind_material_policy = policy_context
