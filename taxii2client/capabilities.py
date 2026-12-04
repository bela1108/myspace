from collections import OrderedDict


TAXII_VERSION_20 = "2.0"
TAXII_VERSION_21 = "2.1"

FILTER_RULES = OrderedDict([
    (TAXII_VERSION_20, ("type", "id", "version", "added_after")),
    (TAXII_VERSION_21, ("type", "id", "version", "added_after")),
])

KNOWN_TAXII_MEDIA_TYPES = OrderedDict([
    ("application/vnd.oasis.taxii+json;version=2.0", TAXII_VERSION_20),
    ("application/taxii+json;version=2.1", TAXII_VERSION_21),
    ("taxii-2.0", TAXII_VERSION_20),
])

KNOWN_STIX_MEDIA_TYPES = OrderedDict([
    ("application/vnd.oasis.stix+json;version=2.0", TAXII_VERSION_20),
    ("application/stix+json;version=2.1", TAXII_VERSION_21),
])


def summarize_api_root_capabilities(api_root_response, collections_response):
    """Build an offline capability inventory from two in-memory responses.

    The function never performs HTTP work.  TAXII media types advertised by
    the API root establish the protocol versions.  Collection media types,
    read/write flags, and TAXII filter conventions are then combined into
    executable and explicitly unknown scope.
    """
    taxii_versions, unknown_taxii_media_types = _media_versions(
        api_root_response.get("versions", []), KNOWN_TAXII_MEDIA_TYPES
    )
    collection_summaries = [
        _summarize_collection(collection, taxii_versions)
        for collection in collections_response.get("collections", [])
    ]

    return {
        "api_root": {
            "title": api_root_response.get("title"),
            "media_versions": taxii_versions,
            "unknown_media_types": unknown_taxii_media_types,
        },
        "collections": collection_summaries,
        "executable_scope": _executable_scope(collection_summaries),
        "unknowns": _unknown_scope(api_root_response, collections_response,
                                   collection_summaries,
                                   unknown_taxii_media_types),
        "capability_table": _capability_table(collection_summaries),
    }


def _summarize_collection(collection, taxii_versions):
    content_versions, unknown_content_media_types = _media_versions(
        collection.get("media_types", []), KNOWN_STIX_MEDIA_TYPES
    )
    can_read = collection.get("can_read")
    can_write = collection.get("can_write")
    documented_media_types = "media_types" in collection
    supported_versions = [
        version for version in taxii_versions
        if version in content_versions
    ]
    read_versions = supported_versions if can_read is True else []
    write_versions = supported_versions if can_write is True else []

    return {
        "id": collection.get("id"),
        "title": collection.get("title"),
        "taxii_media_versions": taxii_versions,
        "media_versions": content_versions,
        "unknown_media_types": unknown_content_media_types,
        "read_versions": read_versions,
        "write_versions": write_versions,
        "read_promise": _promise_status(can_read),
        "write_promise": _promise_status(can_write),
        "documented_media_types": documented_media_types,
        "filter_rules": _filter_rules(taxii_versions, content_versions,
                                      documented_media_types, can_read,
                                      collection.get("id")),
    }


def _filter_rules(taxii_versions, content_versions, documented_media_types,
                  can_read, collection_id):
    rules = []
    rule_versions = content_versions if documented_media_types else taxii_versions
    for version in rule_versions:
        for filter_name in FILTER_RULES[version]:
            if can_read is False:
                status = "unsupported"
                supported = False
                manual_evidence_required = False
            elif can_read is not True or version not in content_versions:
                status = "unknown"
                supported = None
                manual_evidence_required = True
            else:
                status = "standard-convention"
                supported = None
                manual_evidence_required = True
            rules.append({
                "collection_id": collection_id,
                "rule": "filter:{}".format(filter_name),
                "media_version": version,
                "operation": "read",
                "status": status,
                "supported": supported,
                "manual_evidence_required": manual_evidence_required,
                "reason": _filter_reason(filter_name, version, content_versions,
                                          documented_media_types, can_read),
            })
    return rules


def _filter_reason(filter_name, version, content_versions,
                   documented_media_types, can_read):
    if can_read is False:
        return "collection explicitly sets can_read=false"
    if can_read is not True:
        return "collection does not include a boolean can_read"
    if not documented_media_types:
        return "collection omits media type documentation"
    if version not in content_versions:
        return "collection does not document a matching STIX media type"
    return (
        "TAXII defines the {} query convention, but this response does not "
        "state server-side filter support"
    ).format(filter_name)


def _executable_scope(collection_summaries):
    return {
        "read": sorted(set(
            version
            for collection in collection_summaries
            for version in collection["read_versions"]
        )),
        "write": sorted(set(
            version
            for collection in collection_summaries
            for version in collection["write_versions"]
        )),
    }


def _unknown_scope(api_root_response, collections_response,
                   collection_summaries, unknown_taxii_media_types):
    unknowns = []
    if not api_root_response.get("versions"):
        unknowns.append({
            "scope": "api_root",
            "field": "versions",
            "reason": "API root does not advertise a TAXII media type",
        })

    for media_type in unknown_taxii_media_types:
        unknowns.append({
            "scope": "api_root",
            "field": "versions",
            "value": media_type,
            "reason": "media type is not a recognized TAXII media type",
        })

    if "collections" not in collections_response:
        unknowns.append({
            "scope": "api_root",
            "field": "collections",
            "reason": "collections response does not contain a collections field",
        })

    for collection in collection_summaries:
        if not collection["documented_media_types"]:
            unknowns.append({
                "scope": "collection",
                "field": "media_types",
                "collection_id": collection["id"],
                "reason": "collection omits optional media type documentation",
            })
        for media_type in collection["unknown_media_types"]:
            unknowns.append({
                "scope": "collection",
                "field": "media_types",
                "collection_id": collection["id"],
                "value": media_type,
                "reason": "media type is not a recognized STIX media type",
            })
        if collection["read_promise"] == "unknown":
            unknowns.append(_promise_unknown(collection, "can_read"))
        if collection["write_promise"] == "unknown":
            unknowns.append(_promise_unknown(collection, "can_write"))
    return unknowns


def _promise_unknown(collection, field):
    return {
        "scope": "collection",
        "field": field,
        "collection_id": collection["id"],
        "reason": "collection does not include a boolean {}".format(field),
    }


def _capability_table(collection_summaries):
    table = []
    for collection in collection_summaries:
        table.extend(_operation_rules(collection))
        table.extend(collection["filter_rules"])
    return table


def _operation_rules(collection):
    rules = []
    rule_versions = collection["media_versions"]
    if not collection["documented_media_types"]:
        rule_versions = collection["taxii_media_versions"]
    for operation, promise in (
        ("read", collection["read_promise"]),
        ("write", collection["write_promise"]),
    ):
        for version in rule_versions:
            if promise == "promised" and version in collection["media_versions"]:
                status = "supported"
                supported = True
                manual_evidence_required = False
                reason = "collection promises {} and documents this media type".format(operation)
            elif promise == "denied":
                status = "unsupported"
                supported = False
                manual_evidence_required = False
                reason = "collection explicitly sets can_{}=false".format(operation)
            else:
                status = "unknown"
                supported = None
                manual_evidence_required = True
                reason = _unknown_operation_reason(collection, operation, promise)
            rules.append(_rule(
                collection, operation, version, status, supported,
                manual_evidence_required, reason
            ))
    return rules


def _unknown_operation_reason(collection, operation, promise):
    if not collection["documented_media_types"]:
        return "collection omits media type documentation"
    if promise != "promised":
        return "collection does not include can_{}".format(operation)
    return "collection does not document a matching STIX media type"


def _rule(collection, operation, media_version, status, supported,
          manual_evidence_required, reason):
    return {
        "collection_id": collection["id"],
        "rule": operation,
        "operation": operation,
        "media_version": media_version,
        "status": status,
        "supported": supported,
        "manual_evidence_required": manual_evidence_required,
        "reason": reason,
    }


def _promise_status(value):
    if value is True:
        return "promised"
    if value is False:
        return "denied"
    return "unknown"


def _media_versions(media_types, known_media_types):
    versions = []
    unknown = []
    for media_type in media_types:
        normalized = _normalize_media_type(media_type)
        version = known_media_types.get(normalized)
        if version is None:
            unknown.append(media_type)
        elif version not in versions:
            versions.append(version)
    return versions, unknown


def _normalize_media_type(media_type):
    if not isinstance(media_type, str):
        return media_type
    parts = [part.strip() for part in media_type.lower().split(";", 1)]
    if len(parts) == 1:
        return parts[0]
    parameter_name, parameter_value = parts[1].split("=", 1)
    if parameter_name.lower() == "version":
        return "{};version={}".format(parts[0].lower(), parameter_value.strip())
    return media_type.lower()
