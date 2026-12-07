"""Composed (layered) object-permission policies built on django-guardian.

The ordinary :func:`guardian.shortcuts.get_objects_for_user` interface answers
a *single permission layer* question ("does the identity hold this permission on
this object?").  Some domains need a *combination* of layers instead:

* child resources (for example documents) inherit the authorization of their
  container (a directory);
* individual children may carry a higher classification that requires an
  additional permission on the child itself;
* explicit deny rules override every grant (deny-first composition);
* moving a child to another container changes the inherited layer, and the
  new combination must take effect immediately -- even when the batch
  prefetch cache of :class:`guardian.core.ObjectPermissionChecker` is still
  warm.

This module is deliberately opt-in: ``get_objects_for_user`` and
``ObjectPermissionChecker`` keep their existing behaviour.  The entry points
are :class:`ComposedPolicy` (SQL list composition),
:class:`ComposedPermissionChecker` (per-instance decisions with batch
prefetch and binding-aware caching) and the functional shortcut
:func:`get_composed_objects_for_user`.

Example
-------

    >>> from guardian.policy import ComposedPolicy, ObjectDenySource
    >>> policy = ComposedPolicy(
    ...     child_model=DocFile,
    ...     container_model=DocDirectory,
    ...     container_perm="testapp.browse_directory",
    ...     parent_field="directory",
    ...     level_field="classification",
    ...     level_permissions={"public": None, "secret": "testapp.view_secret"},
    ...     deny_source=ObjectDenySource(DocAccessDeny),
    ... )
    >>> list(policy.filter_queryset(user))          # combined list
    [<DocFile: public.txt>, <DocFile: secret.txt>]
    >>> checker = policy.checker(user)
    >>> checker.prefetch_perms(DocFile.objects.all())  # batch prefetch
    >>> checker.allows(secret_file)                    # same rule, single object
    True
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping, Protocol, runtime_checkable

from django.contrib.auth.models import AnonymousUser
from django.db.models import Model, Q, QuerySet
from django.utils.encoding import force_str

from guardian.core import ObjectPermissionChecker
from guardian.ctypes import get_content_type
from guardian.shortcuts import get_objects_for_user
from guardian.utils import get_anonymous_user

#: Layer effect that grants access when the layer passes.
ALLOW = "allow"
#: Layer effect that vetoes access when the layer matches.
DENY = "deny"


@dataclass(frozen=True)
class PolicyDecision:
    """Result of composing ordered permission layers."""

    allowed: bool
    #: Names of deny layers that matched (deny-first short-circuit).
    matched_denies: tuple[str, ...] = ()
    #: Names of allow layers that failed.
    failed_layers: tuple[str, ...] = ()

    def __bool__(self) -> bool:
        return self.allowed


@dataclass(frozen=True)
class LayerResult:
    """Outcome of evaluating a single policy layer."""

    name: str
    passed: bool
    effect: str = ALLOW


def combine_policy_layers(
    layers: Iterable[LayerResult],
    *,
    deny_first: bool = True,
) -> PolicyDecision:
    """Combine layer outcomes with deny-priority (deny-first) ordering.

    Deny layers are always evaluated before allow layers.  When
    ``deny_first`` is true (the default) a matching deny short-circuits the
    composition and the failing allow layers are not reported.  When false,
    every already-computed layer result is reported; the security outcome is
    unchanged: any matching deny or failed allow layer denies access.
    """
    results = tuple(layers)
    matched_denies = tuple(layer.name for layer in results if layer.effect == DENY and layer.passed)
    failed_allows = tuple(layer.name for layer in results if layer.effect == ALLOW and not layer.passed)

    if deny_first:
        if matched_denies:
            return PolicyDecision(False, matched_denies=matched_denies)
        if failed_allows:
            return PolicyDecision(False, failed_layers=failed_allows)
        return PolicyDecision(True)

    if matched_denies or failed_allows:
        return PolicyDecision(
            False,
            matched_denies=matched_denies,
            failed_layers=failed_allows,
        )
    return PolicyDecision(True)


def object_cache_key(obj: Model) -> tuple[int, str]:
    """Return the ``(content_type_id, stringified_pk)`` cache key for ``obj``."""
    return get_content_type(obj).id, force_str(obj.pk)


@runtime_checkable
class DenySource(Protocol):
    """Protocol for sources of explicit deny targets.

    ``denied_keys`` yields ``(content_type_id, object_pk)`` pairs for every
    object the identity is explicitly denied on (including both the child
    and its current container when denies are inherited).
    """

    def denied_keys(self, identity: Any) -> Iterable[tuple[int, str]]: ...


class ObjectDenySource:
    """Adapt an explicit-deny table to the :class:`DenySource` protocol.

    The deny model is expected to have generic target columns and identity
    columns (all field names are configurable)::

        user          = ForeignKey(AUTH_USER_MODEL, null=True)
        group         = ForeignKey(auth.Group, null=True)
        content_type  = ForeignKey(ContentType)
        object_pk     = CharField()

    A row matches an identity when its user is the identity, or its group is
    one of the identity's groups (for users) / the identity group itself.
    """

    def __init__(
        self,
        deny_model: type[Model],
        *,
        user_field: str = "user",
        group_field: str = "group",
        content_type_field: str = "content_type",
        object_pk_field: str = "object_pk",
    ) -> None:
        self.deny_model = deny_model
        self.user_field = user_field
        self.group_field = group_field
        self.content_type_field = content_type_field
        self.object_pk_field = object_pk_field

    def denied_keys(self, identity: Any) -> set[tuple[int, str]]:
        if identity is None:
            return set()
        if isinstance(identity, AnonymousUser):
            identity = get_anonymous_user()
        if not getattr(identity, "pk", None):
            return set()

        match = Q(**{f"{self.user_field}__pk": identity.pk})
        groups = getattr(identity, "groups", None)
        if groups is not None:
            group_pks = list(groups.values_list("pk", flat=True))
            if group_pks:
                match |= Q(**{f"{self.group_field}__pk__in": group_pks})
        elif identity._meta.model_name == "group":
            match |= Q(**{f"{self.group_field}__pk": identity.pk})

        rows = self.deny_model._default_manager.filter(match).values_list(
            f"{self.content_type_field}_id", self.object_pk_field
        )
        return {(int(content_type_id), force_str(object_pk)) for content_type_id, object_pk in rows}


class _CallableDenySource:
    """Wrap a plain ``identity -> iterable[(content_type_id, pk)]`` callable."""

    def __init__(self, func: Any) -> None:
        self._func = func

    def denied_keys(self, identity: Any) -> set[tuple[int, str]]:
        keys: set[tuple[int, str]] = set()
        for content_type_id, object_pk in self._func(identity):
            keys.add((int(content_type_id), force_str(object_pk)))
        return keys


def _coerce_deny_source(deny_source: Any) -> DenySource | None:
    if deny_source is None:
        return None
    if isinstance(deny_source, DenySource):
        return deny_source
    if callable(deny_source):
        return _CallableDenySource(deny_source)
    raise TypeError("deny_source must be a DenySource, a callable or None")


class ComposedPolicy:
    """Configuration and SQL composition for a container/child hierarchy.

    Parameters:
        child_model: Model of the leaf resources (e.g. ``DocFile``).
        container_model: Model of the containers (e.g. ``DocDirectory``).
        container_perm: Permission required on the *current* container for
            the inherited layer (full ``app_label.codename`` or codename).
        parent_field: Foreign key field on ``child_model`` pointing at the
            current container.
        level_field: Optional field on the child holding the classification.
        level_permissions: Mapping of classification value to the permission
            required on the child itself.  A falsy value means the level adds
            no gate (the container grant is sufficient).
        deny_source: Optional :class:`DenySource` (or callable) providing
            explicit deny targets; denies are evaluated first and veto.
        use_groups: Passed through to :func:`get_objects_for_user`.
        accept_global_perms: Passed through to :func:`get_objects_for_user`.
        with_superuser: Passed through to :func:`get_objects_for_user` and
            :class:`ObjectPermissionChecker` semantics.
        decision_cache: Whether :class:`ComposedPermissionChecker` caches
            composed verdicts per binding.
    """

    def __init__(
        self,
        *,
        child_model: type[Model],
        container_model: type[Model],
        container_perm: str,
        parent_field: str = "directory",
        level_field: str | None = None,
        level_permissions: Mapping[Any, str | None] | None = None,
        deny_source: DenySource | Callable[..., Iterable[tuple[int, str]]] | None = None,
        use_groups: bool = True,
        accept_global_perms: bool = True,
        with_superuser: bool = True,
        decision_cache: bool = True,
    ) -> None:
        self.child_model = child_model
        self.container_model = container_model
        self.container_perm = container_perm
        self.parent_field = parent_field
        self.level_field = level_field
        self.level_permissions: dict[Any, str | None] = dict(level_permissions or {})
        self.deny_source = _coerce_deny_source(deny_source)
        self.use_groups = use_groups
        self.accept_global_perms = accept_global_perms
        self.with_superuser = with_superuser
        self.decision_cache_enabled = decision_cache

    def level_perm_for(self, child: Model) -> str | None:
        """Return the extra child permission required by ``child``'s level."""
        if not self.level_field:
            return None
        level = getattr(child, self.level_field, None)
        perm = self.level_permissions.get(level)
        return perm or None

    def filter_queryset(
        self,
        user: Any,
        queryset: QuerySet | None = None,
    ) -> QuerySet:
        """Return the children visible to ``user`` under the composed policy.

        The result is a fresh, lazily evaluated queryset built from the
        *current* database relationships, so moving a child between containers
        is reflected without any cache invalidation.  The rule is identical to
        :meth:`ComposedPermissionChecker.allows`.
        """
        child_model = self.child_model
        if queryset is None:
            queryset = child_model._default_manager.all()

        # Layer 1 -- inherited container authorization.  Reuse the existing
        # get_objects_for_user query machinery for the container permission.
        accessible_containers = get_objects_for_user(
            user,
            self.container_perm,
            self.container_model,
            use_groups=self.use_groups,
            accept_global_perms=self.accept_global_perms,
            with_superuser=self.with_superuser,
        )
        queryset = queryset.filter(**{f"{self.parent_field}__in": accessible_containers})

        # Layer 2 -- per-child classification gates.  Each level maps to a
        # permission queried through the same get_objects_for_user entry.
        if self.level_field and self.level_permissions:
            level_gate = Q()
            exempt_levels: list[Any] = []
            for level, perm in self.level_permissions.items():
                if not perm:
                    exempt_levels.append(level)
                    continue
                allowed_children = get_objects_for_user(
                    user,
                    perm,
                    child_model,
                    use_groups=self.use_groups,
                    accept_global_perms=self.accept_global_perms,
                    with_superuser=self.with_superuser,
                ).values("pk")
                level_gate |= Q(**{self.level_field: level, "pk__in": allowed_children})
            if exempt_levels:
                level_gate |= Q(**{f"{self.level_field}__in": exempt_levels})
            queryset = queryset.filter(level_gate)

        # Layer 3 -- explicit denies (deny-first veto) on the child or its
        # current container.
        if self.deny_source is not None:
            denied_keys = list(self.deny_source.denied_keys(user))
            child_content_type = get_content_type(child_model)
            container_content_type = get_content_type(self.container_model)
            denied_child_pks = [pk for content_type_id, pk in denied_keys if content_type_id == child_content_type.id]
            denied_container_pks = [
                pk for content_type_id, pk in denied_keys if content_type_id == container_content_type.id
            ]
            if denied_child_pks:
                queryset = queryset.exclude(pk__in=denied_child_pks)
            if denied_container_pks:
                queryset = queryset.exclude(**{f"{self.parent_field}_id__in": denied_container_pks})

        return queryset

    def checker(
        self,
        user: Any,
        checker: ObjectPermissionChecker | None = None,
    ) -> ComposedPermissionChecker:
        """Create a per-identity decision checker bound to this policy."""
        return ComposedPermissionChecker(self, user, checker=checker)


class ComposedPermissionChecker:
    """Per-instance composed decisions with batch prefetch and binding cache.

    Wraps an :class:`~guardian.core.ObjectPermissionChecker` (reusing its
    per-object permission cache and :meth:`prefetch_perms` batch prefetch) and
    adds the container-inheritance + classification + deny composition.

    The composed verdict cache is keyed by ``(child_key, current_container_key)``
    rather than by the child alone.  Moving a child to another container changes
    the binding key, so a verdict computed for the old directory can never be
    reused for the new one -- even if the underlying permission prefetch cache
    still holds the child's file-level grants.
    """

    def __init__(
        self,
        policy: ComposedPolicy,
        user: Any,
        checker: ObjectPermissionChecker | None = None,
    ) -> None:
        self.policy = policy
        self._checker = checker if checker is not None else ObjectPermissionChecker(user)
        identity = self._checker.user or self._checker.group
        self._identity = identity
        self._decision_cache: dict[tuple[tuple[int, str] | None, tuple[int, str] | None], PolicyDecision] = {}
        self._container_cache: dict[tuple[int, str], Model] = {}
        self._deny_cache: frozenset[tuple[int, str]] | None = None

    @property
    def raw_checker(self) -> ObjectPermissionChecker:
        """The underlying guardian checker used for every layer query."""
        return self._checker

    def prefetch_perms(self, objects: Iterable[Model] | QuerySet) -> ComposedPermissionChecker:
        """Batch-prefetch permissions for children and their current containers.

        Delegates to :meth:`ObjectPermissionChecker.prefetch_perms` for both
        layers so the existing bulk queries and instance cache are reused.
        """
        self._checker.prefetch_perms(objects)

        parent_ids = self._collect_parent_ids(objects, self.policy.parent_field)
        if parent_ids:
            containers = list(self.policy.container_model._default_manager.filter(pk__in=parent_ids))
            # Prefetch container permissions as a homogeneous list and remember
            # the resolved instances so ``allows`` needs no extra lookup.
            self._checker.prefetch_perms(containers)
            for container in containers:
                self._container_cache[object_cache_key(container)] = container
        return self

    def visible_objects(
        self,
        objects: Iterable[Model] | QuerySet | None = None,
        *,
        prefetch: bool = True,
    ) -> list[Model]:
        """Return the objects for which :meth:`allows` is true.

        When ``prefetch`` is true (default) the batch prefetch is warmed first.
        Pass ``prefetch=False`` to reuse a prefetch already performed on this
        checker, e.g. to verify that a directory move is not masked by stale
        prefetched data.
        """
        if objects is None:
            objects = self.policy.child_model._default_manager.all()
        if prefetch:
            self.prefetch_perms(objects)
        return [obj for obj in objects if self.allows(obj)]

    def decide(self, child: Model) -> PolicyDecision:
        """Evaluate the full composed policy for a single child instance."""
        child_key = object_cache_key(child)
        container = self._resolve_container(child)
        container_key = object_cache_key(container) if container is not None else None
        cache_key = (child_key, container_key)

        if self.policy.decision_cache_enabled and cache_key in self._decision_cache:
            return self._decision_cache[cache_key]

        deny_results = self._build_deny_layers(child_key, container_key)
        decision = combine_policy_layers(deny_results, deny_first=True)
        if decision.allowed is False and decision.matched_denies:
            self._store_decision(cache_key, decision)
            return decision

        allow_results: list[LayerResult] = []
        container_perm = self.policy.container_perm
        container_allowed = container is not None and self._checker.has_perm(container_perm, container)
        allow_results.append(LayerResult(f"allow:container:{container_perm}", container_allowed, ALLOW))

        level_perm = self.policy.level_perm_for(child)
        if level_perm:
            level_allowed = self._checker.has_perm(level_perm, child)
            allow_results.append(LayerResult(f"allow:classification:{level_perm}", level_allowed, ALLOW))

        decision = combine_policy_layers([*deny_results, *allow_results], deny_first=True)
        self._store_decision(cache_key, decision)
        return decision

    def allows(self, child: Model) -> bool:
        """Whether the identity may access ``child`` under the composed policy."""
        return self.decide(child).allowed

    def has_perm(self, perm: str, obj: Model) -> bool:
        """Compatibility shim mirroring :class:`ObjectPermissionChecker`.

        For policy children the composed decision is returned (the configured
        layers define the required permissions); for any other object the
        raw guardian layer check is delegated to the underlying checker.
        """
        if isinstance(obj, self.policy.child_model):
            return self.allows(obj)
        return self._checker.has_perm(perm, obj)

    def invalidate(self) -> None:
        """Drop composed verdict/deny/container caches.

        The underlying guardian permission cache is owned by the wrapped
        :class:`ObjectPermissionChecker`; pass a fresh checker (or clear its
        ``_obj_perms_cache``) when permission rows themselves changed.
        """
        self._decision_cache.clear()
        self._deny_cache = None
        self._container_cache.clear()

    def _store_decision(self, cache_key: Any, decision: PolicyDecision) -> None:
        if self.policy.decision_cache_enabled:
            self._decision_cache[cache_key] = decision

    def _resolve_container(self, child: Model) -> Model | None:
        parent_id = getattr(child, f"{self.policy.parent_field}_id", None)
        if parent_id is None:
            return None
        key = (get_content_type(self.policy.container_model).id, force_str(parent_id))
        cached = self._container_cache.get(key)
        if cached is not None:
            return cached
        container = self.policy.container_model._default_manager.filter(pk=parent_id).first()
        if container is not None:
            self._container_cache[key] = container
        return container

    def _denied_keys(self) -> frozenset[tuple[int, str]]:
        if self.policy.deny_source is None:
            return frozenset()
        if self._deny_cache is None:
            self._deny_cache = frozenset(self.policy.deny_source.denied_keys(self._identity))
        return self._deny_cache

    def _build_deny_layers(
        self,
        child_key: tuple[int, str],
        container_key: tuple[int, str] | None,
    ) -> list[LayerResult]:
        denied_keys = self._denied_keys()
        layers: list[LayerResult] = []
        if child_key in denied_keys:
            layers.append(LayerResult("deny:object", True, DENY))
        if container_key is not None and container_key in denied_keys:
            layers.append(LayerResult("deny:container", True, DENY))
        return layers

    @staticmethod
    def _collect_parent_ids(objects: Iterable[Model] | QuerySet, parent_field: str) -> set[Any]:
        if isinstance(objects, QuerySet):
            return {
                parent_id for parent_id in objects.values_list(f"{parent_field}_id", flat=True) if parent_id is not None
            }
        parent_ids: set[Any] = set()
        for obj in objects:
            parent_id = getattr(obj, f"{parent_field}_id", None)
            if parent_id is not None:
                parent_ids.add(parent_id)
        return parent_ids


def get_composed_objects_for_user(
    user: Any,
    *,
    child_model: type[Model],
    container_model: type[Model],
    container_perm: str,
    parent_field: str = "directory",
    level_field: str | None = None,
    level_permissions: Mapping[Any, str | None] | None = None,
    deny_source: DenySource | Callable[..., Iterable[tuple[int, str]]] | None = None,
    queryset: QuerySet | None = None,
    use_groups: bool = True,
    accept_global_perms: bool = True,
    with_superuser: bool = True,
) -> QuerySet:
    """Functional policy-composition entry point (opt-in companion to

    :func:`guardian.shortcuts.get_objects_for_user`).

    Builds a :class:`ComposedPolicy` and returns its combined visible
    queryset.  The ordinary ``get_objects_for_user`` is not modified and keeps
    its original single-layer semantics.
    """
    policy = ComposedPolicy(
        child_model=child_model,
        container_model=container_model,
        container_perm=container_perm,
        parent_field=parent_field,
        level_field=level_field,
        level_permissions=level_permissions,
        deny_source=deny_source,
        use_groups=use_groups,
        accept_global_perms=accept_global_perms,
        with_superuser=with_superuser,
    )
    return policy.filter_queryset(user, queryset)


#: Alias emphasizing the combined-permission wording of the policy entry.
get_combined_objects_for_user = get_composed_objects_for_user

__all__ = [
    "ALLOW",
    "DENY",
    "ComposedPolicy",
    "ComposedPermissionChecker",
    "LayerResult",
    "ObjectDenySource",
    "PolicyDecision",
    "DenySource",
    "combine_policy_layers",
    "get_composed_objects_for_user",
    "get_combined_objects_for_user",
    "object_cache_key",
]
