from collections import defaultdict
from collections.abc import Iterable
from itertools import chain
import logging

from django.contrib.auth.models import Permission
from django.db import DEFAULT_DB_ALIAS, router
from django.db.models import Model
from django.db.models.query import QuerySet
from django.utils.encoding import force_str

from guardian.conf import settings as guardian_settings
from guardian.ctypes import get_content_type
from guardian.utils import get_group_obj_perms_model, get_identity, get_user_obj_perms_model

logger = logging.getLogger(__name__)


def get_db_alias(obj=None, using: str | None = None) -> str:
    """Return the database alias an object's rows belong to.

    An explicit ``using`` always wins. Otherwise model instances use
    ``_state.db`` (set by ``.using(...)`` or by the query that loaded them),
    querysets use their resolved database, and model classes defer to Django's
    read router. Unsaved instances fall back to the router as well.

    This is the convention used by permission prefetching and checking so that
    two instances with the same content type and primary key - but loaded from
    different shards - never share permission cache entries.
    """
    if using is not None:
        return using
    if obj is None:
        return DEFAULT_DB_ALIAS
    if isinstance(obj, QuerySet):
        return obj.db or DEFAULT_DB_ALIAS

    db = getattr(getattr(obj, "_state", None), "db", None)
    if db:
        return db

    model = obj if isinstance(obj, type) and issubclass(obj, Model) else type(obj)
    if isinstance(model, type) and issubclass(model, Model):
        return router.db_for_read(model) or DEFAULT_DB_ALIAS
    return DEFAULT_DB_ALIAS


def _get_pks_by_db(objects, using: str | None = None) -> dict[tuple[str, type[Model]], list[str]]:
    """Group primary keys by ``(database alias, model)`` without touching
    more than one row per object.

    A queryset is evaluated once on its own database. For an iterable of model
    instances each instance's ``_state.db`` decides where its permission rows
    live; identical primary keys loaded from different aliases therefore stay
    in separate groups.
    """
    grouped: dict[tuple[str, type[Model]], list[str]] = defaultdict(list)

    if isinstance(objects, QuerySet):
        alias = get_db_alias(objects, using)
        queryset = objects if alias == objects.db else objects.using(alias)
        grouped[(alias, queryset.model)] = [force_str(pk) for pk in queryset.values_list("pk", flat=True)]
        return dict(grouped)

    for obj in objects:
        grouped[(get_db_alias(obj, using), type(obj))].append(force_str(obj.pk))
    return dict(grouped)


def _get_pks_model_and_ctype(objects):
    """
    Returns the primary keys, model and content type of an iterable of Django model objects.
    Assumes that all objects are of the same content type.
    """

    model = None
    ctype = None
    pks = None

    if isinstance(objects, QuerySet):
        model = objects.model
        pks = [force_str(pk) for pk in objects.values_list("pk", flat=True)]
        ctype = get_content_type(model)
    else:
        pks = []
        for idx, obj in enumerate(objects):
            if not idx:
                model = type(obj)
                ctype = get_content_type(model)
            pks.append(force_str(obj.pk))

    return pks, model, ctype


class ObjectPermissionChecker:
    """Generic object permissions checker class being the heart of `django-guardian`.

    Note:
       Once checked for a single object, permissions are stored, and we don't hit
       the database again if another check is called for this object. This is great
       for templates, views or other request-based checks (assuming we don't
       have hundreds of permissions on a single object as we fetch all
       permissions for checked object).

       if we call `has_perm` for perm1/object1, then we
       change permission state and call `has_perm` again for same
       perm1/object1 on the same instance of ObjectPermissionChecker we won't see a
       difference as permissions are already fetched and stored within the cache
       dictionary.
    """

    def __init__(self, user_or_group: Model | None = None, using: str | None = None) -> None:
        """Constructor for ObjectPermissionChecker.

        Parameters:
            user_or_group (User, AnonymousUser, Group): The user or group to check permissions for.
            using (str): Optional default database alias for permission queries.
                When omitted, each checked object's own database is used.
        """
        self.user, self.group = get_identity(user_or_group)  # type: ignore[arg-type] # None is not allowed
        self.using = using
        self._obj_perms_cache: dict = {}
        self.query_log: list[dict] = []

    def get_query_log(self) -> list[dict]:
        """Return a copy of the queries issued by prefetch/check operations.

        Each record contains the database alias, model, operation and number
        of objects covered. This makes shard routing visible in diagnostics
        without enabling Django's global ``DEBUG`` query capture.
        """
        return [dict(record) for record in self.query_log]

    @property
    def prefetch_query_log(self) -> list[dict]:
        """Alias for :meth:`get_query_log`, kept for readability."""
        return self.query_log

    def get_db_alias(self, obj: Model | None = None, using: str | None = None) -> str:
        """Resolve the alias for an object, preferring explicit arguments."""
        return get_db_alias(obj, using or self.using)

    def has_perm(self, perm: str, obj: Model, using: str | None = None) -> bool:
        """Checks if user/group has the specified permission for the given object.

        Parameters:
            perm (str): permission as string, may or may not contain app_label
                prefix (if not prefixed, we grab app_label from `obj`)
            obj (Model): Django model instance for which permission should be checked
            using (str): Optional database alias override. Defaults to the
                alias the object was loaded from.

        Returns:
            True if user/group has the permission, False otherwise
        """
        if self.user and not self.user.is_active:
            return False
        elif self.user and self.user.is_superuser:
            return True
        if "." in perm:
            _, perm = perm.split(".", 1)
        return perm in self.get_perms(obj, using=using)

    def _user_groups(self, alias: str):
        groups = self.user.groups.all()
        return groups.using(alias) if hasattr(groups, "using") else groups

    def get_group_filters(self, obj, using: str | None = None):
        alias = self.get_db_alias(obj, using)
        ctype = get_content_type(obj, using=alias)
        model = get_group_obj_perms_model(obj)
        related_name = model.permission.field.related_query_name()

        if self.user:
            group_filters = {f"{related_name}__group__in": self._user_groups(alias)}
        else:
            group_filters = {f"{related_name}__group": self.group}

        if model.objects.is_generic():
            group_filters.update(
                {
                    "%s__content_type" % related_name: ctype,
                    "%s__object_pk" % related_name: obj.pk,
                }
            )
        else:
            group_filters["%s__content_object" % related_name] = obj

        return group_filters

    def get_user_filters(self, obj: Model, using: str | None = None):
        alias = self.get_db_alias(obj, using)
        ctype = get_content_type(obj, using=alias)
        model = get_user_obj_perms_model(obj)
        related_name = model.permission.field.related_query_name()  # type: ignore[attr-defined]

        user_filters = {f"{related_name}__user": self.user}

        if model.objects.is_generic():  # type: ignore[attr-defined]
            user_filters.update(
                {
                    "%s__content_type" % related_name: ctype,
                    "%s__object_pk" % related_name: obj.pk,
                }
            )
        else:
            user_filters["%s__content_object" % related_name] = obj

        return user_filters

    def get_user_perms(self, obj: Model, using: str | None = None) -> QuerySet[str]:
        if self.user and not self.user.is_active:
            return Permission.objects.none().values_list("codename", flat=True)

        alias = self.get_db_alias(obj, using)
        ctype = get_content_type(obj, using=alias)

        perms_qs = Permission.objects.using(alias).filter(content_type=ctype)
        user_filters = self.get_user_filters(obj, using=alias)
        user_perms_qs = perms_qs.filter(**user_filters)
        user_perms: QuerySet[str] = user_perms_qs.values_list("codename", flat=True)

        return user_perms

    def get_group_perms(self, obj: Model, using: str | None = None) -> QuerySet[str]:
        if self.user and not self.user.is_active:
            return Permission.objects.none().values_list("codename", flat=True)

        alias = self.get_db_alias(obj, using)
        ctype = get_content_type(obj, using=alias)

        perms_qs = Permission.objects.using(alias).filter(content_type=ctype)
        group_filters = self.get_group_filters(obj, using=alias)
        group_perms_qs = perms_qs.filter(**group_filters)
        group_perms: QuerySet[str] = group_perms_qs.values_list("codename", flat=True)

        return group_perms

    def get_perms(self, obj: Model, using: str | None = None) -> list[str]:
        """Get a list of permissions for the given object.

        Parameters:
            obj (Model): Django model instance for which permission should be checked.
            using (str): Optional database alias override. Defaults to the
                alias the object was loaded from.

        Returns:
            list of codenames for all permissions for given `obj`.
        """
        if self.user and not self.user.is_active:
            return []

        alias = self.get_db_alias(obj, using)

        # Superusers have every permission, so the prefetch cache (which only
        # holds explicitly assigned permissions) is not used for them.
        if guardian_settings.AUTO_PREFETCH and not (self.user and self.user.is_superuser):
            self._prefetch_cache(using=alias)

        ctype = get_content_type(obj, using=alias)
        key = self.get_local_cache_key(obj, using=alias)
        if key not in self._obj_perms_cache:
            if self.user and self.user.is_superuser:
                perms: list[str] = list(
                    Permission.objects.using(alias).filter(content_type=ctype).values_list("codename", flat=True)
                )
            # If auto-prefetching enabled, do not hit the database
            elif guardian_settings.AUTO_PREFETCH:
                return []
            elif self.user:
                # Query user and group permissions separately and then combine
                # the results to avoid a slow query
                user_perms = self.get_user_perms(obj, using=alias)
                group_perms = self.get_group_perms(obj, using=alias)
                perms: list[str] = list(set(chain(user_perms, group_perms)))  # type: ignore[no-redef]
            else:
                perms: list[str] = list(set(self.get_group_perms(obj, using=alias)))  # type: ignore[no-redef]
            self._obj_perms_cache[key] = perms
        return self._obj_perms_cache[key]

    def get_local_cache_key(self, obj: Model, using: str | None = None) -> tuple:
        """Returns cache key for `_obj_perms_cache` dict.

        The database alias is part of the key: shards can legitimately expose
        the same content type and primary key while holding different rows.
        """
        alias = self.get_db_alias(obj, using)
        ctype = get_content_type(obj, using=alias)
        return alias, ctype.id, force_str(obj.pk)

    def _record_query(self, alias: str, model, operation: str, count: int, queryset=None) -> None:
        record = {
            "alias": alias,
            "database": alias,
            "model": model._meta.label_lower if hasattr(model, "_meta") else str(model),
            "operation": operation,
            "objects": count,
        }
        if queryset is not None:
            try:
                record["sql"] = str(queryset.query)
            except Exception:  # pragma: no cover - defensive diagnostics only
                pass
        self.query_log.append(record)
        logger.debug(
            "guardian permission query alias=%s model=%s operation=%s objects=%s",
            alias,
            record["model"],
            operation,
            count,
        )

    def prefetch_perms(self, objects: QuerySet | Iterable[Model], using: str | None = None) -> bool:
        """Prefetches the permissions for objects in `objects` and puts them in the cache.

        Parameters:
            objects (list[Model]): Iterable of Django model objects.
            using (str): Optional database alias override. By default each
                queryset or instance keeps its own database.

        Queries are grouped by ``(database alias, model)`` so the number of
        queries is independent of the number of objects. Objects with the same
        content type and primary key on different aliases receive separate
        cache entries and cannot leak permissions into each other.
        """
        if self.user and not self.user.is_active:
            return []

        effective_using = using if using is not None else self.using
        groups = _get_pks_by_db(objects, using=effective_using)
        for (alias, model), pks in groups.items():
            if not pks:
                continue

            ctype = get_content_type(model, using=alias)

            if self.user and self.user.is_superuser:
                perms_qs = Permission.objects.using(alias).filter(content_type=ctype)
                self._record_query(alias, Permission, "superuser", len(pks), perms_qs)
                perms = list(perms_qs.values_list("codename", flat=True))
                for pk in pks:
                    self._obj_perms_cache[(alias, ctype.id, force_str(pk))] = list(perms)
                continue

            if self.user:
                group_filters = {"group__in": self._user_groups(alias)}
            else:
                group_filters = {"group": self.group}

            group_model = get_group_obj_perms_model(model)
            group_is_generic = group_model.objects.is_generic()
            if group_is_generic:
                group_filters.update({"content_type": ctype, "object_pk__in": pks})
            else:
                group_filters.update({"content_object_id__in": pks})

            # Initialize entries for every requested object on this alias.
            for pk in pks:
                key = (alias, ctype.id, force_str(pk))
                if key not in self._obj_perms_cache:
                    self._obj_perms_cache[key] = []

            querysets = []
            if self.user:
                user_model = get_user_obj_perms_model(model)
                user_filters = {"user": self.user}
                if user_model.objects.is_generic():
                    user_filters.update({"content_type": ctype, "object_pk__in": pks})
                else:
                    user_filters.update({"content_object_id__in": pks})
                querysets.append(
                    (
                        "user",
                        user_model,
                        user_model.objects.using(alias).filter(**user_filters).select_related("permission"),
                    )
                )

            querysets.append(
                (
                    "group",
                    group_model,
                    group_model.objects.using(alias).filter(**group_filters).select_related("permission"),
                )
            )

            for operation, perm_model, perm_qs in querysets:
                self._record_query(alias, perm_model, operation, len(pks), perm_qs)
                perm_is_generic = perm_model.objects.is_generic()
                for perm in perm_qs:
                    if perm_is_generic:
                        object_pk = force_str(perm.object_pk)
                    else:
                        object_pk = force_str(perm.content_object_id)
                    key = (alias, ctype.id, object_pk)
                    # Rows can only belong to this queryset's alias, and all
                    # requested pks were initialized above.
                    self._obj_perms_cache.setdefault(key, []).append(perm.permission.codename)

        return True

    @staticmethod
    def _init_obj_prefetch_cache(obj, *querysets, cache=None):
        cache = {} if cache is None else cache
        for qs in querysets:
            alias = get_db_alias(qs)
            model = qs.model
            if model.objects.is_generic():
                perms = qs.select_related("permission__codename").values_list(
                    "content_type_id", "object_pk", "permission__codename"
                )
                perms = ((alias, ctype_id, force_str(object_pk), codename) for ctype_id, object_pk, codename in perms)
            else:
                # Direct models have no content_type/object_pk columns of their
                # own: they point at one target model via `content_object`, so
                # that target's content type is constant for the whole queryset
                # and already available off the joined `permission` row - reuse
                # it instead of resolving the target's ContentType separately.
                rows = qs.values_list("permission__content_type_id", "content_object_id", "permission__codename")
                perms = ((alias, ctype_id, force_str(object_pk), codename) for ctype_id, object_pk, codename in rows)
            for p in perms:
                cache.setdefault(p[:3], []).append(p[3])
        obj._guardian_perms_cache = cache
        return obj, cache

    def _prefetch_cache(self, using: str | None = None):
        obj = self.user if self.user else self.group
        alias = self.get_db_alias(obj, using)

        # Cache hits should stay O(1): bail out before scanning the app
        # registry for direct permission models and building their querysets.
        # A cache may contain several aliases, so only bail out when this
        # alias has already been populated.
        if hasattr(obj, "_guardian_perms_cache"):
            cache = obj._guardian_perms_cache
            covered = getattr(obj, "_guardian_perms_cache_aliases", set())
            covered |= {key[0] for key in cache if isinstance(key, tuple) and key and isinstance(key[0], str)}
            self._obj_perms_cache = cache
            if alias in covered:
                return
        else:
            cache = {}
            covered = set()

        from guardian.models import GroupObjectPermissionBase, UserObjectPermissionBase
        from guardian.utils import get_direct_obj_perms_models, get_group_obj_perms_model, get_user_obj_perms_model

        UserObjectPermission = get_user_obj_perms_model()
        GroupObjectPermission = get_group_obj_perms_model()
        direct_user_models = get_direct_obj_perms_models(UserObjectPermissionBase, UserObjectPermission)
        direct_group_models = get_direct_obj_perms_models(GroupObjectPermissionBase, GroupObjectPermission)

        if self.user:
            querysets = (
                [UserObjectPermission.objects.using(alias).filter(user=obj)]
                + [model.objects.using(alias).filter(user=obj) for model in direct_user_models]
                + [GroupObjectPermission.objects.using(alias).filter(group__user=obj)]
                + [model.objects.using(alias).filter(group__user=obj) for model in direct_group_models]
            )
        else:
            querysets = [GroupObjectPermission.objects.using(alias).filter(group=obj)] + [
                model.objects.using(alias).filter(group=obj) for model in direct_group_models
            ]

        for qs in querysets:
            self._record_query(alias, qs.model, "auto_prefetch", 0, qs)

        obj, cache = self._init_obj_prefetch_cache(obj, *querysets, cache=cache)
        covered.add(alias)
        obj._guardian_perms_cache_aliases = covered
        self._obj_perms_cache = cache
