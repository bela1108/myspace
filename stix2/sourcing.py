"""Provenance-based support evaluation for STIX intelligence objects."""

from collections.abc import Mapping


SUPPORT = "support"
CONTRADICTS = "contradicts"
PENDING = "pending"

_FORWARD_RELATIONSHIPS = {
    "based-on",
    "derived-from",
    "object",
    "observed-data",
    "related-to",
}


def evaluate_source_support(
    objects, recommendation_id, minimum_independent_sources=2,
    recommendation_relationship_types=None,
):
    """Evaluate effective support without counting same-source repetitions.

    A support branch is followed through STIX Relationship Objects to its
    terminal observed-data object.  The sampling event represented by that
    observed-data object is the unit of independent support.  Multiple reports
    or briefs that derive from the same observed-data object produce one
    effective source, not multiple independent confirmations.

    External references retain the quoted publication or source document.
    Objects marked with the ``x_verification_status`` value ``pending`` remain
    in the auditable result but receive no effective weight.  The newest
    version for each STIX id is used; a correction may mark a branch as
    contradicted and require the recommendation to be approved again.

    Args:
        objects: STIX objects, or a STIX bundle, as mappings or STIX objects.
        recommendation_id: ID of the recommendation or claim being evaluated.
        minimum_independent_sources: Number of distinct, currently effective
            sampling events required to make the recommendation submittable.
        recommendation_relationship_types: Relationship types that directly
            connect evidence to the recommendation.

    Returns:
        A JSON-serializable evaluation containing the support set, source
        classification, effective source count, and submittability decision.
    """

    if recommendation_relationship_types is None:
        recommendation_relationship_types = ("supports", "contradicts")

    if minimum_independent_sources < 1:
        raise ValueError("minimum_independent_sources must be at least one")

    catalog = _build_catalog(objects)
    relationships = _latest_relationships(catalog)
    outgoing = _build_relationship_index(
        relationships, recommendation_relationship_types,
    )

    branches = []
    for relationship in outgoing.get(recommendation_id, ()):
        relationship_type = relationship["relationship_type"]
        if relationship_type not in recommendation_relationship_types:
            continue

        evidence_id = relationship["target_ref"]
        for branch in _trace_branches(evidence_id, outgoing, catalog):
            branch["recommendation_relationship"] = relationship["id"]
            branch["initial_claim"] = relationship_type
            branch["status"] = _branch_status(branch, catalog)
            branches.append(branch)

    return _build_result(
        recommendation_id,
        branches,
        minimum_independent_sources,
        catalog,
    )


def _build_catalog(objects):
    if isinstance(objects, Mapping) and objects.get("type") == "bundle":
        objects = objects.get("objects", ())

    catalog = {}
    for obj in objects:
        if not isinstance(obj, Mapping) or "id" not in obj:
            continue

        object_id = obj["id"]
        previous = catalog.get(object_id)
        if previous is None or _modified_at(obj) > _modified_at(previous):
            catalog[object_id] = dict(obj)

    return catalog


def _latest_relationships(catalog):
    return [
        obj for obj in catalog.values()
        if obj.get("type") == "relationship" and not obj.get("revoked", False)
    ]


def _build_relationship_index(relationships, recommendation_relationship_types):
    outgoing = {}

    for relationship in relationships:
        source_ref = relationship.get("source_ref")
        target_ref = relationship.get("target_ref")
        relationship_type = relationship.get("relationship_type")

        if not source_ref or not target_ref or not relationship_type:
            continue

        if (
            relationship_type in _FORWARD_RELATIONSHIPS
            or relationship_type in recommendation_relationship_types
        ):
            outgoing.setdefault(source_ref, []).append(relationship)
    return outgoing


def _trace_branches(evidence_id, outgoing, catalog):
    queue = [(evidence_id, ())]
    results = []

    while queue:
        current_id, path = queue.pop(0)
        current = catalog.get(current_id)
        if current is None:
            continue

        traceable = []
        for relationship in outgoing.get(current_id, ()):
            target_id = relationship["target_ref"]
            if not target_id or target_id in path:
                continue
            traceable.append((relationship, target_id))

        if not traceable:
            results.append(_make_branch(current_id, path, catalog))
            continue

        for relationship, target_id in traceable:
            queue.append((target_id, path + (relationship["id"],)))

    return results


def _make_branch(root_id, relationship_path, catalog):
    root = catalog[root_id]
    return {
        "path": list(relationship_path),
        "root_id": root_id,
        "root_type": root.get("type"),
        "sampling_event_id": _sampling_event_id(root),
        "external_references": _external_reference_keys(root),
        "is_observed_data": root.get("type") == "observed-data",
        "corrections": _corrections(root),
    }


def _branch_status(branch, catalog):
    root = catalog[branch["root_id"]]
    if root.get("revoked", False) or _has_contradicting_correction(root):
        return CONTRADICTS
    if _is_pending(root):
        return PENDING
    if branch["initial_claim"] == CONTRADICTS:
        return CONTRADICTS
    return SUPPORT


def _build_result(recommendation_id, branches, minimum_independent_sources, catalog):
    support_events = set()
    pending_events = set()
    contradicting_events = set()
    unsupported_roots = set()

    for branch in branches:
        if branch["status"] == SUPPORT and branch["is_observed_data"]:
            support_events.add(branch["sampling_event_id"])
        elif branch["status"] == PENDING and branch["is_observed_data"]:
            pending_events.add(branch["sampling_event_id"])
        elif branch["status"] == CONTRADICTS and branch["is_observed_data"]:
            contradicting_events.add(branch["sampling_event_id"])
        else:
            unsupported_roots.add(branch["root_id"])

    effective_support = _source_records_for_events(
        branches, support_events, SUPPORT, catalog,
    )
    pending_sources = _source_records_for_events(
        branches, pending_events, PENDING, catalog,
    )
    contradicting_sources = _source_records_for_events(
        branches, contradicting_events, CONTRADICTS, catalog,
    )

    return {
        "recommendation_id": recommendation_id,
        "threshold": minimum_independent_sources,
        "total_evidence_references": len(branches),
        "effective_support_count": len(support_events),
        "pending_source_count": len(pending_events),
        "contradicting_source_count": len(contradicting_events),
        "effective_support": effective_support,
        "pending_sources": pending_sources,
        "contradicting_sources": contradicting_sources,
        "unweighted_roots": sorted(unsupported_roots),
        "support_branches": sorted(
            branches,
            key=lambda branch: (
                branch["recommendation_relationship"],
                branch["path"],
            ),
        ),
        "independent_contradiction_present": bool(contradicting_events),
        "reapproval_required": bool(contradicting_events),
        "submittable": (
            len(support_events) >= minimum_independent_sources
            and not contradicting_events
        ),
    }


def _source_records_for_events(branches, events, status, catalog):
    records = []
    seen_events = set()
    for branch in branches:
        event_id = branch["sampling_event_id"]
        if (
            event_id not in events
            or event_id in seen_events
            or branch["status"] != status
            or not branch["is_observed_data"]
        ):
            continue
        seen_events.add(event_id)
        records.append(_source_record(branch["root_id"], catalog))
    records.sort(key=lambda source: source["sampling_event_id"])
    return records


def _source_record(root_id, catalog):
    root = catalog[root_id]
    return {
        "observed_data_ref": root_id,
        "sampling_event_id": _sampling_event_id(root),
        "first_observed": root.get("first_observed"),
        "last_observed": root.get("last_observed"),
        "external_references": _external_reference_keys(root),
    }


def _sampling_event_id(obj):
    for extension in _custom_extensions(obj):
        sampling_event_id = extension.get("x_sampling_event_id")
        if sampling_event_id:
            return sampling_event_id
    return obj.get("id")


def _is_pending(obj):
    if obj.get("x_verification_status") == "pending":
        return True
    for extension in _custom_extensions(obj):
        if extension.get("x_verification_status") == "pending":
            return True
    return False


def _corrections(obj):
    corrections = []
    for reference in obj.get("external_references", ()):
        if reference.get("source_name") == "correction":
            corrections.append(dict(reference))
    for extension in _custom_extensions(obj):
        correction = extension.get("x_correction")
        if correction:
            corrections.append(dict(correction))
    return corrections


def _has_contradicting_correction(obj):
    for correction in _corrections(obj):
        if correction.get("effect") == CONTRADICTS:
            return True
    return False


def _custom_extensions(obj):
    extensions = obj.get("extensions")
    if not isinstance(extensions, Mapping):
        return ()
    return [
        extension for extension in extensions.values()
        if isinstance(extension, Mapping)
    ]


def _external_reference_keys(obj):
    references = []
    for reference in obj.get("external_references", ()):
        if not isinstance(reference, Mapping):
            continue
        reference_key = {}
        for field in ("source_name", "external_id", "url"):
            value = reference.get(field)
            if value is not None:
                reference_key[field] = value
        references.append(reference_key)
    return references


def _modified_at(obj):
    return obj.get("modified") or obj.get("created") or ""
