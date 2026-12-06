"""Archive identity compatibility for object permissions.

When a live record is moved into cold storage it is replaced by a read-only
placeholder (a *stub*) that keeps the same business identity (its number). There
is a transition window in which the ORM can find both records, and a later stage
in which only the cold storage stub exists.

Guardian permissions are always stored against concrete rows, so this module
keeps a single, shared description of how a stub resolves back to its archived
identity. Every permission entry point - single object checks, the auto-prefetch
cache (batch prefetching), direct permission models and generic foreign key
models - consults the same :class:`ArchiveBinding` instead of re-implementing the
rules.

Permission inheritance rule:

* preservation/``view`` access granted on the archived identity is preserved on
  the read-only stub, so custodians keep their read-only preservation view;
* mutating permissions (``change`` and any custom permission such as
  ``export``) are never inherited - they have to be granted on the stub record
  separately and therefore require separate approval.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from django.db.models import Model, QuerySet

if TYPE_CHECKING:
    from guardian.core import ObjectPermissionChecker

#: Permissions that flow from the archived live record to its read-only stub.
DEFAULT_PRESERVATION_PERMS = frozenset({"view"})


@dataclass(frozen=True)
class ArchiveBinding:
    """Describes how a read-only stub model maps to its archived live model.

    Attributes:
        stub_model: model holding the read-only cold storage placeholders.
        live_model: model holding the original (possibly still present) records.
        identity_field: field carrying the shared business identity (the
            preserved number) on both models.
        preservation_perms: codenames inherited by the stub from its live
            record. Everything else requires a separate grant on the stub.
    """

    stub_model: type[Model]
    live_model: type[Model]
    identity_field: str = "number"
    preservation_perms: frozenset[str] = DEFAULT_PRESERVATION_PERMS

    def is_preserved(self, codename: str) -> bool:
        return _permission_action(codename) in self.preservation_perms

    def live_for_stub(self, stub: Model) -> Model | None:
        """Return the archived live record keeping the stub identity, if any."""
        identity = getattr(stub, self.identity_field)
        return self.live_model.objects.filter(**{self.identity_field: identity}).first()


class ArchiveRegistry:
    """Process-wide registry of :class:`ArchiveBinding` instances."""

    def __init__(self) -> None:
        self._bindings: dict[type[Model], ArchiveBinding] = {}

    def register(self, binding: ArchiveBinding) -> ArchiveBinding:
        self._bindings[binding.stub_model] = binding
        return binding

    def clear(self) -> None:
        self._bindings.clear()

    def binding_for(self, model: type[Model] | Model) -> ArchiveBinding | None:
        model_class = model if isinstance(model, type) else type(model)
        return self._bindings.get(model_class)

    def is_stub(self, obj: Model) -> bool:
        return self.binding_for(obj) is not None

    def _checker(self, identity: Any) -> ObjectPermissionChecker:
        from guardian.core import ObjectPermissionChecker

        return ObjectPermissionChecker(identity)

    def _explicit_stub_perms(self, checker: ObjectPermissionChecker, stub: Model) -> set[str]:
        """Codenames granted directly on the stub row, ignoring inheritance."""
        from guardian.conf import settings as guardian_settings

        if guardian_settings.AUTO_PREFETCH:
            checker._prefetch_cache()
        return set(checker._get_row_perms(stub))

    def get_perms(self, identity: Any, stub: Model, checker: ObjectPermissionChecker | None = None) -> set[str]:
        """Effective codenames for a stub, applying the inheritance rules.

        Preservation permissions come from both an explicit grant on the stub
        and the grant carried by the archived live record. Every other
        permission is returned only when granted directly on the stub.
        """
        binding = self.binding_for(stub)
        if binding is None:
            raise TypeError(f"{stub!r} is not a registered cold storage stub")

        checker = checker or self._checker(identity)
        effective = self._explicit_stub_perms(checker, stub)
        live_record = binding.live_for_stub(stub)
        if live_record is not None:
            live_perms = checker._get_row_perms(live_record)
            effective.update(codename for codename in live_perms if binding.is_preserved(codename))
        return effective

    def has_perm(
        self,
        identity: Any,
        perm: str,
        stub: Model,
        checker: ObjectPermissionChecker | None = None,
    ) -> bool:
        action = _permission_action(perm)
        perms = self.get_perms(identity, stub, checker=checker)
        return any(_permission_action(codename) == action for codename in perms)

    def allowed_pks(
        self,
        identity: Any,
        stub_queryset: QuerySet,
        codenames: set[str],
        any_perm: bool = False,
    ) -> set[Any]:
        """Primary keys of stubs the identity holds the codenames on.

        This is the list-level counterpart of :meth:`has_perm` and shares the
        same binding and checker, so list views and single object checks cannot
        disagree.
        """
        binding = self.binding_for(stub_queryset.model)
        if binding is None:
            raise TypeError(f"{stub_queryset.model!r} is not a registered cold storage stub")

        checker = self._checker(identity)
        actions = {_permission_action(codename) for codename in codenames}
        allowed: set[Any] = set()
        for stub in stub_queryset:
            granted = self._explicit_stub_perms(checker, stub)
            live_record = binding.live_for_stub(stub)
            if live_record is not None:
                live_perms = checker._get_row_perms(live_record)
                granted.update(code for code in live_perms if binding.is_preserved(code))
            granted_actions = {_permission_action(code) for code in granted}
            if any_perm:
                if granted_actions.intersection(actions):
                    allowed.add(stub.pk)
            elif actions.issubset(granted_actions):
                allowed.add(stub.pk)
        return allowed

    def filter_queryset(
        self,
        identity: Any,
        queryset: QuerySet,
        perms: str | Iterable[str],
        any_perm: bool = False,
    ) -> QuerySet:
        """Filter a stub queryset according to the archive inheritance rules."""
        if self.binding_for(queryset.model) is None:
            raise TypeError(f"{queryset.model!r} is not a registered cold storage stub")

        codenames = {perm.split(".", 1)[-1] for perm in _as_list(perms)}
        allowed = self.allowed_pks(identity, queryset, codenames, any_perm=any_perm)
        return queryset.filter(pk__in=allowed)


registry = ArchiveRegistry()


def register_archive_binding(
    stub_model: type[Model],
    live_model: type[Model],
    identity_field: str = "number",
    preservation_perms: Iterable[str] = DEFAULT_PRESERVATION_PERMS,
) -> ArchiveBinding:
    """Register the archive relationship between a stub and its live model."""
    return registry.register(
        ArchiveBinding(
            stub_model=stub_model,
            live_model=live_model,
            identity_field=identity_field,
            preservation_perms=frozenset(preservation_perms),
        )
    )


def _as_list(perms: str | Iterable[str]) -> list[str]:
    if isinstance(perms, str):
        return [perms]
    return list(perms)


def _permission_action(codename: str) -> str:
    """Return the action part of a permission codename (``view_exhibit`` -> ``view``)."""
    codename = codename.split(".", 1)[-1]
    return codename.split("_", 1)[0]
