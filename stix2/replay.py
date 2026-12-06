"""Offline point-in-time replay of locally received STIX content."""

import copy
from datetime import datetime

from .base import _STIXBase
from .utils import format_datetime, parse_into_datetime


DISAGREEING_OPINIONS = {"disagree", "strongly-disagree"}
RECEIPT_REF_FIELDS = ("object_ref", "id", "stix_id", "object_id")
RECEIPT_TIME_FIELDS = (
    "received",
    "received_at",
    "ingested",
    "ingested_at",
    "first_seen",
)
VERSION_FIELDS = ("modified", "version_modified", "object_modified")
OBJECT_RECEIPT_FIELDS = (
    "x_received",
    "x_received_at",
    "x_ingested",
    "x_ingested_at",
    "x_first_seen",
    "x_local_received",
    "x_local_received_at",
)
COUNTER_EVIDENCE_FIELDS = (
    "x_counter_evidence",
    "x_is_counter_evidence",
    "x_review",
)


def _object_dict(obj):
    if isinstance(obj, _STIXBase):
        return obj._inner
    return copy.deepcopy(obj)


def _timestamp(value):
    if isinstance(value, datetime):
        return value
    return parse_into_datetime(value)


def _format(value):
    if value is None:
        return "未记录"
    return format_datetime(value)


def _first_present(mapping, fields):
    for field in fields:
        if field in mapping:
            return mapping[field]
    return None


def _receipt(record):
    if not isinstance(record, dict):
        raise ValueError("Each receipt record must be a mapping.")

    object_ref = _first_present(record, RECEIPT_REF_FIELDS)
    received = _first_present(record, RECEIPT_TIME_FIELDS)
    if not object_ref or received is None:
        raise ValueError(
            "Each receipt record must include an object reference and receipt time.",
        )

    version_modified = _first_present(record, VERSION_FIELDS[1:])
    if version_modified is not None:
        version_modified = _timestamp(version_modified)

    metadata = {
        key: value
        for key, value in record.items()
        if key not in (
            *RECEIPT_REF_FIELDS,
            *RECEIPT_TIME_FIELDS,
            *VERSION_FIELDS,
        )
    }
    return {
        "object_ref": object_ref,
        "received": _timestamp(received),
        "version_modified": version_modified,
        "metadata": metadata,
    }


def _normalize_receipts(receipts):
    normalized = {}

    if isinstance(receipts, dict):
        for object_ref, value in receipts.items():
            if isinstance(value, dict):
                records = [value]
            elif isinstance(value, (list, tuple, set)):
                records = value
            else:
                records = [{"received": value}]
            for record in records:
                if not isinstance(record, dict):
                    record = {"received": record}
                record = dict(record)
                record.setdefault("object_ref", object_ref)
                receipt = _receipt(record)
                normalized.setdefault(object_ref, []).append(receipt)
    else:
        for record in receipts:
            if isinstance(record, (list, tuple)) and len(record) == 2:
                record = {
                    "object_ref": record[0],
                    "received": record[1],
                }
            receipt = _receipt(record)
            normalized.setdefault(receipt["object_ref"], []).append(receipt)

    for records in normalized.values():
        records.sort(key=lambda item: item["received"])

    return normalized


def _receipt_hints(object_id, versions):
    hints = []
    for item in versions:
        obj = item["object"]
        received = _first_present(obj, OBJECT_RECEIPT_FIELDS)
        if received is None:
            continue
        hints.append({
            "object_ref": object_id,
            "received": _timestamp(received),
            "version_modified": item["modified"],
            "metadata": {},
        })
    return hints


def _version_key(obj):
    if "modified" in obj:
        return _timestamp(obj["modified"])
    return None


def _normalize_objects(objects):
    versions = {}

    def add_object(obj):
        obj = _object_dict(obj)
        if obj.get("type") == "bundle":
            for bundled_object in obj.get("objects", []):
                add_object(bundled_object)
            return

        if "id" not in obj or "type" not in obj:
            raise ValueError("Each STIX object must include 'id' and 'type'.")

        versions.setdefault(obj["id"], []).append({
            "object": obj,
            "modified": _version_key(obj),
        })

    for obj in objects:
        add_object(obj)

    for object_versions in versions.values():
        if any(item["modified"] is None for item in object_versions):
            continue
        object_versions.sort(key=lambda item: item["modified"])
        unique_versions = {
            item["modified"]: item
            for item in object_versions
        }
        object_versions[:] = list(unique_versions.values())

    return versions


def _attach_receipts(object_versions, object_receipts):
    receipts = list(object_receipts)
    attached = []

    for version_index, item in enumerate(object_versions):
        modified = item["modified"]
        if modified is None:
            receipt = receipts[0]
        else:
            explicit = [
                record
                for record in receipts
                if record["version_modified"] == modified
            ]
            if explicit:
                receipt = explicit[0]
            elif len(object_versions) == len(receipts):
                receipt = receipts[version_index]
            else:
                candidates = [
                    record
                    for record in receipts
                    if record["received"] >= modified
                ]
                if not candidates and version_index == 0:
                    candidates = receipts
                if not candidates:
                    continue
                receipt = candidates[0]

        attached.append({
            **item,
            "received": receipt["received"],
            "receipt_metadata": receipt["metadata"],
        })

    return attached


def _source_timestamp(obj):
    for property_name in ("modified", "published", "valid_from", "created"):
        if property_name in obj:
            return _timestamp(obj[property_name])
    return None


def _is_counter_evidence(obj):
    if obj.get("type") == "relationship" and obj.get("revoked") is True:
        return True
    if any(bool(obj.get(field)) for field in COUNTER_EVIDENCE_FIELDS):
        return True
    return (
        obj.get("type") == "opinion"
        and obj.get("opinion") in DISAGREEING_OPINIONS
    )


def _relationship_record(item):
    obj = item["object"]
    return {
        "id": obj["id"],
        "relationship_type": obj.get("relationship_type"),
        "source_ref": obj.get("source_ref"),
        "target_ref": obj.get("target_ref"),
        "source_created": _timestamp(obj["created"]) if "created" in obj else None,
        "source_modified": item["modified"],
        "first_received": item["first_received"],
        "relationship_received": item.get("received", item["version_received"]),
        "revoked": bool(obj.get("revoked", False)),
    }


def replay_point_in_time(objects, receipts, cutoff, counter_evidence_predicate=None):
    """Build the STIX graph supported by local receipts at ``cutoff``.

    Args:
        objects: STIX objects, dictionaries, or STIX class instances.
        receipts: Local receipt records. Each record must map an STIX ID to
            a receipt timestamp using ``object_ref`` and ``received``.
        cutoff: The report cutoff timestamp. Receipts after this timestamp are
            not used to establish knowledge at report time.

    Returns:
        dict: A replay result containing the report-time graph, object and
            relationship visibility evidence, objects without usable first
            receipts, and evidence received after the cutoff.
    """
    cutoff = _timestamp(cutoff)
    object_versions = _normalize_objects(objects)
    receipts_by_id = _normalize_receipts(receipts)
    for object_id, versions in object_versions.items():
        if object_id not in receipts_by_id:
            hints = _receipt_hints(object_id, versions)
            if hints:
                hints.sort(key=lambda item: item["received"])
                receipts_by_id[object_id] = hints
    predicate = counter_evidence_predicate or _is_counter_evidence

    visible = {}
    not_known = []
    later_received = []
    later_counter_evidence = []

    for object_id, versions in object_versions.items():
        object_receipts = receipts_by_id.get(object_id, [])
        if not object_receipts:
            not_known.append({
                "object_ref": object_id,
                "reason": "missing_first_receipt",
            })
            continue

        first_received = object_receipts[0]["received"]
        if first_received > cutoff:
            later_received.append({
                "object_ref": object_id,
                "first_received": first_received,
            })

        received_versions = _attach_receipts(versions, object_receipts)
        report_versions = []
        if first_received <= cutoff:
            report_versions = [
                item
                for item in received_versions
                if item["received"] <= cutoff
            ]

        if first_received <= cutoff and not report_versions:
            not_known.append({
                "object_ref": object_id,
                "reason": "no_version_received_by_cutoff",
            })
        elif report_versions:
            current = report_versions[-1]
            obj = current["object"]
            visible[object_id] = {
                "object": obj,
                "first_received": first_received,
                "version_received": current["received"],
                "receipt_metadata": current["receipt_metadata"],
                "source_created": _timestamp(obj["created"]) if "created" in obj else None,
                "source_modified": current["modified"],
                "source_timestamp": _source_timestamp(obj),
                "available_versions": [
                    {
                        "modified": item["modified"],
                        "received": item["received"],
                        "receipt_metadata": item["receipt_metadata"],
                    }
                    for item in report_versions
                ],
            }

        for item in received_versions:
            if item["received"] <= cutoff:
                continue
            obj = item["object"]
            evidence = {
                "object_ref": object_id,
                "type": obj.get("type"),
                "first_received": first_received,
                "version_received": item["received"],
                "source_modified": item["modified"],
                "object": obj,
            }
            if predicate(obj):
                later_counter_evidence.append(evidence)

    relationships = []
    unsupported_relationships = []
    for object_id, item in visible.items():
        obj = item["object"]
        if obj.get("type") != "relationship":
            continue

        source_ref = obj.get("source_ref")
        target_ref = obj.get("target_ref")
        relationship = _relationship_record({
            **item,
            "object": obj,
            "modified": item["source_modified"],
        })
        source_ref = relationship["source_ref"]
        target_ref = relationship["target_ref"]

        if source_ref in visible and target_ref in visible:
            relationships.append(relationship)
        else:
            relationship["reason"] = "missing_visible_endpoint"
            relationship["missing_refs"] = [
                ref
                for ref in (source_ref, target_ref)
                if ref not in visible
            ]
            unsupported_relationships.append(relationship)

    relationships.sort(key=lambda item: (item["relationship_received"], item["id"]))
    later_counter_evidence.sort(
        key=lambda item: (item["version_received"], item["object_ref"]),
    )

    return {
        "cutoff": cutoff,
        "objects": visible,
        "relationships": relationships,
        "graph": {
            "nodes": sorted(visible),
            "edges": [
                {
                    "source_ref": item["source_ref"],
                    "target_ref": item["target_ref"],
                    "relationship_type": item["relationship_type"],
                    "relationship_ref": item["id"],
                    "received": item["relationship_received"],
                    "source_modified": item["source_modified"],
                }
                for item in relationships
            ],
        },
        "unsupported_relationships": unsupported_relationships,
        "not_known_at_cutoff": not_known,
        "later_received": later_received,
        "later_counter_evidence": later_counter_evidence,
    }


def render_replay_report(result, title="报告时点离线收件重放"):
    """Render a replay result as a human-readable Markdown report."""
    lines = [
        "# " + title,
        "",
        "- 报告截止入库时间：" + _format(result["cutoff"]),
        "- 当时可证关系数：" + str(len(result["relationships"])),
        "- 后续反证数：" + str(len(result["later_counter_evidence"])),
        "",
        "## 当时可证关系",
        "",
        "| 关系 | 源引用 | 目标引用 | 源声明 modified | 本地入库 |",
        "| --- | --- | --- | --- | --- |",
    ]

    for item in result["relationships"]:
        lines.append(
            "| " + item["id"]
            + " | " + item["source_ref"]
            + " | " + item["target_ref"]
            + " | " + _format(item["source_modified"])
            + " | " + _format(item["relationship_received"])
            + " |",
        )

    lines.extend(["", "## 当时可见对象", ""])
    for object_ref in sorted(result["objects"]):
        item = result["objects"][object_ref]
        lines.append(
            "- `" + object_ref + "`：源声明 created "
            + _format(item["source_created"])
            + "；首次入库 " + _format(item["first_received"])
            + "；当前版本入库 " + _format(item["version_received"]),
        )

    lines.extend(["", "## 后续反证（旁列，不回写入当时图）", ""])
    if result["later_counter_evidence"]:
        for item in result["later_counter_evidence"]:
            lines.append(
                "- `" + item["object_ref"] + "`：源声明 modified "
                + _format(item["source_modified"])
                + "；本地入库 " + _format(item["version_received"]),
            )
    else:
        lines.append("- 无")

    if result["later_received"]:
        lines.extend(["", "## 截止后首次收件对象", ""])
        for item in result["later_received"]:
            lines.append(
                "- `" + item["object_ref"] + "`：首次入库 "
                + _format(item["first_received"]),
            )

    if result["not_known_at_cutoff"]:
        lines.extend(["", "## 不能标为当时已知", ""])
        for item in result["not_known_at_cutoff"]:
            lines.append(
                "- `" + item["object_ref"] + "`：" + item["reason"],
            )

    return "\n".join(lines)


def build_point_in_time_graph(objects, receipts, cutoff, counter_evidence_predicate=None):
    """Compatibility alias for callers that request graph-shaped output."""
    return replay_point_in_time(
        objects,
        receipts,
        cutoff,
        counter_evidence_predicate=counter_evidence_predicate,
    )


def replay_report(objects, receipts, cutoff, counter_evidence_predicate=None):
    """Build a replay result and render its Markdown report."""
    result = replay_point_in_time(
        objects,
        receipts,
        cutoff,
        counter_evidence_predicate=counter_evidence_predicate,
    )
    return render_replay_report(result)
