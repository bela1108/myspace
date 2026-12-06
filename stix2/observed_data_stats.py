"""Public and internal statistics for ObservedData objects."""

from collections import defaultdict
from collections.abc import Mapping
from datetime import timedelta

from .utils import parse_into_datetime


UNASSIGNED_ORGANIZATION_ID = "unassigned"
UNASSIGNED_ORGANIZATION_NAME = "Unassigned"


def _flatten_stix_objects(stix_data):
    if stix_data is None:
        return []

    if hasattr(stix_data, "query"):
        return list(stix_data.query())

    if isinstance(stix_data, Mapping) and stix_data.get("type") == "bundle":
        return list(stix_data.get("objects") or [])

    if isinstance(stix_data, (list, tuple, set)):
        objects = []
        for item in stix_data:
            objects.extend(_flatten_stix_objects(item))
        return objects

    return [stix_data]


def _select_latest_versions(objects):
    versions = {}

    for obj in objects:
        if obj.get("type") != "observed-data":
            continue

        obj_id = obj.get("id")
        modified = obj.get("modified") or obj.get("created")
        current = versions.get(obj_id)

        if current is None:
            versions[obj_id] = obj
            continue

        current_modified = current.get("modified") or current.get("created")
        if modified is not None and (
            current_modified is None or modified > current_modified
        ):
            versions[obj_id] = obj

    return list(versions.values())


def _parse_timestamp(value):
    if value is None:
        return None
    return parse_into_datetime(value)


def _parse_week_start(value):
    week_start = _parse_timestamp(value)
    if week_start is None:
        return None

    return week_start - timedelta(days=week_start.weekday())


def _timestamp_in_week(timestamp, week_start, week_end):
    if week_start is None:
        return True
    return week_start <= timestamp < week_end


def _identity_index(objects):
    return {
        obj.get("id"): obj
        for obj in objects
        if obj.get("type") == "identity"
        and obj.get("identity_class") == "organization"
    }


def _organization_for(observed_data, identities):
    identity_id = observed_data.get("created_by_ref")
    identity = identities.get(identity_id)

    if identity is None:
        return (
            UNASSIGNED_ORGANIZATION_ID,
            UNASSIGNED_ORGANIZATION_NAME,
        )

    return identity_id, identity.get("name", identity_id)


def _observed_data_by_week(objects, week_start=None):
    selected_week_start = _parse_week_start(week_start)
    selected_week_end = None
    if selected_week_start is not None:
        selected_week_end = selected_week_start + timedelta(days=7)

    grouped = defaultdict(list)
    for observed_data in _select_latest_versions(objects):
        first_observed = _parse_timestamp(
            observed_data.get("first_observed"),
        )
        if first_observed is None:
            continue

        observed_week_start = first_observed - timedelta(
            days=first_observed.weekday(),
        )
        if not _timestamp_in_week(
            first_observed,
            selected_week_start,
            selected_week_end,
        ):
            continue

        grouped[observed_week_start].append(observed_data)

    return grouped


def public_observed_data_counts(stix_data, week_start=None):
    """Count publicly visible ObservedData objects by week and organization.

    This function never inspects relationships or embedded assets. Calling it
    with a public bundle therefore cannot infer the number of restricted
    assets from any total or suppressed subtotal.
    """
    objects = _flatten_stix_objects(stix_data)
    identities = _identity_index(objects)
    observed_data_by_week = _observed_data_by_week(objects, week_start)
    results = []

    for week, observed_data_objects in sorted(observed_data_by_week.items()):
        organization_counts = defaultdict(int)
        organization_names = {}

        for observed_data in observed_data_objects:
            organization_id, organization_name = _organization_for(
                observed_data,
                identities,
            )
            organization_counts[organization_id] += 1
            organization_names[organization_id] = organization_name

        visible_groups = [
            {
                "organization_id": organization_id,
                "organization_name": organization_names[organization_id],
                "observed_data_count": organization_counts[organization_id],
            }
            for organization_id in sorted(organization_counts)
        ]

        results.append({
            "week_start": week.isoformat(),
            "visible_groups": visible_groups,
        })

    return results


def _is_asset_relationship(relationship):
    if relationship.get("type") != "relationship":
        return False

    source_ref = relationship.get("source_ref")
    target_ref = relationship.get("target_ref")
    return (
        (
            isinstance(source_ref, str)
            and source_ref.startswith("observed-data--")
        )
        or (
            isinstance(target_ref, str)
            and target_ref.startswith("observed-data--")
        )
    )


def _embedded_asset_keys(observed_data):
    objects = observed_data.get("objects") or {}
    observed_data_id = observed_data.get("id")
    embedded_keys = set()

    for local_key, observable in objects.items():
        observable_id = observable.get("id") if hasattr(observable, "get") else None
        if observable_id:
            embedded_keys.add("sco:{}".format(observable_id))
        else:
            embedded_keys.add(
                "embedded:{}:{}".format(observed_data_id, local_key),
            )

    return embedded_keys


def _referenced_asset_keys(observed_data):
    return {
        "sco:{}".format(object_ref)
        for object_ref in observed_data.get("object_refs") or []
    }


def _relationship_asset_keys(observed_data, relationships):
    observed_data_id = observed_data.get("id")
    asset_keys = set()

    for relationship in relationships:
        source_ref = relationship.get("source_ref")
        target_ref = relationship.get("target_ref")

        if source_ref == observed_data_id and target_ref:
            asset_keys.add("relationship:{}".format(target_ref))
        elif target_ref == observed_data_id and source_ref:
            asset_keys.add("relationship:{}".format(source_ref))

    return asset_keys


def _asset_keys_for(observed_data, relationships):
    return (
        _embedded_asset_keys(observed_data)
        | _referenced_asset_keys(observed_data)
        | _relationship_asset_keys(observed_data, relationships)
    )


def internal_asset_audit(stix_data, week_start=None):
    """Count distinct assets available to internal users.

    The result is intentionally separate from the public result. Restricted
    relationships and assets are read here, but no restricted subtotals or
    totals are emitted through the public counting path.
    """
    objects = _flatten_stix_objects(stix_data)
    identities = _identity_index(objects)
    relationships = [obj for obj in objects if _is_asset_relationship(obj)]
    observed_data_by_week = _observed_data_by_week(objects, week_start)
    results = []

    for week, observed_data_objects in sorted(observed_data_by_week.items()):
        organization_assets = defaultdict(set)
        organization_names = {}

        for observed_data in observed_data_objects:
            organization_id, organization_name = _organization_for(
                observed_data,
                identities,
            )
            organization_names[organization_id] = organization_name
            organization_assets[organization_id].update(
                _asset_keys_for(observed_data, relationships),
            )

        organization_counts = [
            {
                "organization_id": organization_id,
                "organization_name": organization_names[organization_id],
                "asset_count": len(organization_assets[organization_id]),
                "asset_keys": sorted(organization_assets[organization_id]),
            }
            for organization_id in sorted(organization_assets)
        ]

        results.append({
            "week_start": week.isoformat(),
            "organization_counts": organization_counts,
        })

    return results


count_public_observed_data = public_observed_data_counts
audit_internal_assets = internal_asset_audit
count_observed_data_by_organization = public_observed_data_counts
count_internal_assets = internal_asset_audit
