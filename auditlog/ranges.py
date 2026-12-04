from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Any, Mapping, Sequence

from django.db.models import Q
from django.utils.translation import gettext_lazy as _

PROJECTION_VERSION = 1
MISSING_BUCKET_KEY = "__missing__"
DEFAULT_RESTRICTED_RANGE_PERMISSION = "auditlog.view_restricted_change"

DEFAULT_RANGE_THRESHOLDS = (
    Decimal("100"),
    Decimal("1000"),
    Decimal("10000"),
    Decimal("100000"),
    Decimal("1000000"),
)


@dataclass(frozen=True)
class RangeBucket:
    key: str
    label: str
    lower: Decimal | None = None
    upper: Decimal | None = None
    lower_inclusive: bool = True
    upper_inclusive: bool = False

    def contains(self, value: Decimal) -> bool:
        if self.lower is not None:
            if value < self.lower or (not self.lower_inclusive and value == self.lower):
                return False
        if self.upper is not None:
            if value > self.upper or (not self.upper_inclusive and value == self.upper):
                return False
        return True

    def projection(self, kind: str = "delta") -> dict[str, Any]:
        return {
            "version": PROJECTION_VERSION,
            "kind": kind,
            "bucket": self.key,
            "label": str(self.label),
            "lower": decimal_to_string(self.lower),
            "upper": decimal_to_string(self.upper),
            "lower_inclusive": self.lower_inclusive,
            "upper_inclusive": self.upper_inclusive,
        }


def decimal_to_string(value: Decimal | None) -> str | None:
    if value is None:
        return None
    return format(value, "f")


def parse_decimal(value: Any) -> Decimal | None:
    if isinstance(value, Decimal):
        return value
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return Decimal(str(value))
    if isinstance(value, str):
        normalized = value.strip().replace(",", "")
        if not normalized:
            return None
        try:
            return Decimal(normalized)
        except InvalidOperation:
            return None
    return None


def _bucket_key(boundary: Decimal | None) -> str:
    if boundary is None:
        return "open"
    return format(boundary, "f").replace(".", "_").replace("-", "neg")


def format_boundary(value: Decimal) -> str:
    return f"{value:,.2f}"


def buckets_from_thresholds(
    thresholds: Sequence[Any],
) -> tuple[RangeBucket, ...]:
    normalized_thresholds = sorted(
        {parse_decimal(threshold) for threshold in thresholds},
        key=lambda value: value or Decimal(0),
    )
    normalized_thresholds = [
        value for value in normalized_thresholds if value is not None
    ]
    boundaries: list[Decimal | None] = [None, *normalized_thresholds, None]
    buckets = []

    for index in range(len(boundaries) - 1):
        lower = boundaries[index]
        upper = boundaries[index + 1]
        if lower is None:
            key = f"lt_{_bucket_key(upper)}"
            label = _("Less than {boundary}").format(
                boundary=format_boundary(upper) if upper is not None else "?"
            )
        elif upper is None:
            key = f"gte_{_bucket_key(lower)}"
            label = _("{boundary} or more").format(boundary=format_boundary(lower))
        else:
            key = f"{_bucket_key(lower)}_to_{_bucket_key(upper)}"
            label = _("{lower}–{upper}").format(
                lower=format_boundary(lower),
                upper=format_boundary(upper),
            )
        buckets.append(RangeBucket(key=key, label=str(label), lower=lower, upper=upper))

    return tuple(buckets)


def default_range_buckets() -> tuple[RangeBucket, ...]:
    from django.conf import settings

    configured = getattr(settings, "AUDITLOG_RANGE_BUCKETS", None)
    if configured is None:
        return buckets_from_thresholds(DEFAULT_RANGE_THRESHOLDS)
    return normalize_buckets(configured)


def _bucket_from_mapping(data: Mapping[str, Any]) -> RangeBucket:
    key = data.get("key") or data.get("name")
    if not key:
        raise ValueError("A range bucket requires a 'key'.")
    label = data.get("label") or data.get("verbose_name") or key
    lower = parse_decimal(data.get("lower", data.get("min")))
    upper = parse_decimal(data.get("upper", data.get("max")))
    return RangeBucket(
        key=str(key),
        label=str(label),
        lower=lower,
        upper=upper,
        lower_inclusive=bool(
            data.get("lower_inclusive", data.get("min_inclusive", True))
        ),
        upper_inclusive=bool(
            data.get("upper_inclusive", data.get("max_inclusive", False))
        ),
    )


def normalize_buckets(config: Any) -> tuple[RangeBucket, ...]:
    from django.utils.module_loading import import_string

    if config is None:
        return default_range_buckets()
    if isinstance(config, str):
        return normalize_buckets(import_string(config)())
    if isinstance(config, RangeBucket):
        return (config,)
    if isinstance(config, Mapping):
        if "buckets" in config:
            return normalize_buckets(config["buckets"])
        if "bins" in config:
            return normalize_buckets(config["bins"])
        if "thresholds" in config:
            return buckets_from_thresholds(config["thresholds"])
        return (_bucket_from_mapping(config),)
    if isinstance(config, Sequence) and not isinstance(config, (str, bytes)):
        if all(isinstance(item, RangeBucket) for item in config):
            return tuple(config)
        if all(isinstance(item, Mapping) for item in config):
            return tuple(_bucket_from_mapping(item) for item in config)
        if all(parse_decimal(item) is not None for item in config):
            return buckets_from_thresholds(config)
    raise TypeError(
        "Range buckets must be RangeBucket objects, mappings, thresholds, or a sequence of those."
    )


def normalize_range_field_configs(
    range_fields: Mapping[str, Any] | Sequence[str] | None,
) -> dict[str, dict[str, Any]]:
    if range_fields is None:
        return {}
    if isinstance(range_fields, Sequence) and not isinstance(
        range_fields, (str, bytes)
    ):
        if all(isinstance(field_name, str) for field_name in range_fields):
            return {
                field_name: {
                    "buckets": default_range_buckets(),
                    "mode": "delta",
                    "permission": None,
                    "groups": (),
                }
                for field_name in range_fields
            }
        raise TypeError("range_fields sequence must contain field name strings.")
    if not isinstance(range_fields, Mapping):
        raise TypeError(
            "range_fields must be a mapping of field names to range configs."
        )

    normalized: dict[str, dict[str, Any]] = {}
    for field_name, config in range_fields.items():
        if config is None:
            buckets = default_range_buckets()
            mode = "delta"
            permission = None
            groups: Sequence[str] = ()
        elif config is True:
            buckets = default_range_buckets()
            mode = "delta"
            permission = None
            groups = ()
        elif isinstance(config, RangeBucket):
            buckets = (config,)
            mode = "delta"
            permission = None
            groups = ()
        elif isinstance(config, Mapping):
            raw_buckets = config.get(
                "buckets", config.get("bins", config.get("thresholds"))
            )
            if raw_buckets is None and any(
                key in config for key in ("lower", "upper", "min", "max")
            ):
                raw_buckets = [config]
            buckets = normalize_buckets(raw_buckets)
            mode = str(config.get("mode", "delta"))
            if mode not in {"delta", "old_value", "new_value", "value"}:
                raise ValueError(
                    f"Unsupported range projection mode {mode!r} for field {field_name!r}."
                )
            permission = config.get("permission")
            groups = tuple(config.get("groups", ()) or ())
        elif isinstance(config, Sequence) and not isinstance(config, (str, bytes)):
            buckets = normalize_buckets(config)
            mode = "delta"
            permission = None
            groups = ()
        else:
            raise TypeError(f"Invalid range configuration for field {field_name!r}.")

        normalized[field_name] = {
            "buckets": buckets,
            "mode": mode,
            "permission": permission,
            "groups": tuple(groups),
        }
    return normalized


def project_value(value: Any, buckets: Sequence[RangeBucket]) -> dict[str, Any] | None:
    number = parse_decimal(value)
    if number is None:
        return None
    for bucket in buckets:
        if bucket.contains(number):
            return bucket.projection()
    return None


def project_change(
    old_value: Any, new_value: Any, config: Mapping[str, Any]
) -> dict[str, Any] | None:
    buckets = config["buckets"]
    mode = config.get("mode", "delta")
    if mode == "delta":
        old_number = parse_decimal(old_value)
        new_number = parse_decimal(new_value)
        if old_number is None or new_number is None:
            return None
        projection = project_value(abs(new_number - old_number), buckets)
    elif mode == "old_value":
        projection = project_value(old_value, buckets)
    elif mode == "new_value":
        projection = project_value(new_value, buckets)
    else:
        projection = project_value(
            new_value if new_value is not None else old_value, buckets
        )
    if projection is not None:
        projection["kind"] = mode
    return projection


def get_range_field_config(entry: Any, field_name: str) -> Mapping[str, Any] | None:
    from auditlog.registry import auditlog

    model = entry.content_type.model_class() if entry.content_type_id else None
    if model is None or not auditlog.contains(model):
        return None
    return auditlog.get_range_fields(model).get(field_name)


def build_range_projections(entry: Any) -> dict[str, dict[str, Any]] | None:
    from auditlog.registry import auditlog

    model = entry.content_type.model_class() if entry.content_type_id else None
    if model is None or not auditlog.contains(model):
        return None

    field_configs = auditlog.get_range_fields(model)
    if not field_configs:
        return None

    changes = entry.changes_dict or {}
    projections: dict[str, dict[str, Any]] = {}
    for field_name, config in field_configs.items():
        change = changes.get(field_name)
        if not isinstance(change, (list, tuple)) or len(change) != 2:
            continue
        projection = project_change(change[0], change[1], config)
        if projection is not None:
            projections[field_name] = projection
    return projections or None


def get_stored_range_projection(entry: Any, field_name: str) -> dict[str, Any] | None:
    projections = getattr(entry, "range_projections", None)
    if not isinstance(projections, Mapping):
        return None
    projection = projections.get(field_name)
    return projection if isinstance(projection, Mapping) else None


def get_effective_range_projection(
    entry: Any, field_name: str
) -> dict[str, Any] | None:
    stored = get_stored_range_projection(entry, field_name)
    if stored is not None:
        return stored
    projections = build_range_projections(entry)
    if projections:
        return projections.get(field_name)
    return None


def backfill_range_projections(queryset: Any | None = None) -> int:
    from auditlog import get_logentry_model

    if queryset is None:
        queryset = get_logentry_model().objects.all()

    updated_count = 0
    for entry in queryset.iterator():
        built_projections = build_range_projections(entry) or {}
        current_projections = entry.range_projections
        if not isinstance(current_projections, dict):
            current_projections = {}
        merged_projections = {**current_projections, **built_projections}
        if merged_projections != current_projections:
            entry.range_projections = merged_projections or None
            entry.save(update_fields=["range_projections"])
            updated_count += 1
    return updated_count


def user_can_view_exact_ranges(
    user: Any, config: Mapping[str, Any] | None = None
) -> bool:
    from django.conf import settings

    if user is None or not getattr(user, "is_authenticated", False):
        return False
    if getattr(user, "is_superuser", False):
        return True

    permission = None
    if config:
        permission = config.get("permission")
    permission = permission or getattr(
        settings,
        "AUDITLOG_RESTRICTED_RANGE_PERMISSION",
        DEFAULT_RESTRICTED_RANGE_PERMISSION,
    )
    if permission and user.has_perm(permission):
        return True

    groups: Sequence[str] = ()
    if config:
        groups = config.get("groups", ()) or ()
    groups = tuple(groups) or getattr(settings, "AUDITLOG_RESTRICTED_RANGE_GROUPS", ())
    group_names = [group for group in groups if isinstance(group, str)]
    if group_names and user.groups.filter(name__in=group_names).exists():
        return True
    return False


def get_range_view(entry: Any, field_name: str, user: Any = None) -> dict[str, Any]:
    config = get_range_field_config(entry, field_name)
    projection = get_stored_range_projection(entry, field_name)
    if user_can_view_exact_ranges(user, config):
        changes = entry.changes_dict or {}
        return {
            "access": "exact",
            "field": field_name,
            "change": changes.get(field_name),
            "projection": projection,
        }
    if projection is not None:
        return {"access": "range", "field": field_name, **projection}
    return {
        "access": "unavailable",
        "field": field_name,
        "bucket": MISSING_BUCKET_KEY,
        "label": str(_("Range unavailable for legacy record")),
    }


def range_bucket_query(
    field_name: str,
    bucket_key: str,
    *,
    app_label: str | None = None,
    model_name: str | None = None,
) -> Q:
    query = Q()
    if app_label is not None:
        query &= Q(content_type__app_label=app_label)
    if model_name is not None:
        query &= Q(content_type__model=model_name)

    if bucket_key == MISSING_BUCKET_KEY:
        missing_projection = Q(range_projections__isnull=True)
        missing_field = Q(**{f"range_projections__{field_name}__bucket__isnull": True})
        query &= missing_projection | missing_field
    else:
        query &= Q(**{f"range_projections__{field_name}__bucket": bucket_key})
    return query


def filter_by_range_bucket(
    queryset: Any,
    field_name: str,
    bucket_key: str,
    *,
    app_label: str | None = None,
    model_name: str | None = None,
):
    return queryset.filter(
        range_bucket_query(
            field_name,
            bucket_key,
            app_label=app_label,
            model_name=model_name,
        )
    )


def filter_exact_change(
    queryset: Any,
    field_name: str,
    value: Any,
    *,
    app_label: str | None = None,
    model_name: str | None = None,
    endpoints: Sequence[int] = (0, 1),
):
    number = parse_decimal(value)
    if number is None:
        return queryset.none()

    query = Q()
    if app_label is not None:
        query &= Q(content_type__app_label=app_label)
    if model_name is not None:
        query &= Q(content_type__model=model_name)

    exact_match = Q()
    for index in endpoints:
        lookup = f"changes__{field_name}__{index}"
        exact_match |= Q(**{lookup: decimal_to_string(number)})
        if number == number.to_integral_value():
            exact_match |= Q(**{lookup: int(number)})
    return queryset.filter(query & exact_match)
