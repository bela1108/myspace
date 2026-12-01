"""Local review of parallel STIX revisions.

The review is deliberately conservative.  It performs a field-level three-way
merge between two submissions and an optional upstream overlay, and it keeps
approvals bound to the exact object version they signed.  A relationship whose
approved version was replaced upstream is never carried forward silently: the
review report contains an explicit re-sign request instead.

The module is intended for local pre-submission review.  It does not talk to a
TAXII server and it does not replace a governance system's signing service.
"""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import hashlib
import hmac
import json
import sys
import uuid
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Optional

import stix2.base
import stix2.serialization
from stix2.utils import format_datetime, get_timestamp, parse_into_datetime


REVIEW_SCHEMA = "stix2-local-submission-review/1.0"

MERGE_CLEAN = "clean"
MERGE_CONFLICT = "conflict"

APPROVAL_VALID = "valid"
APPROVAL_RESIGN_REQUIRED = "resign_required"
APPROVAL_INVALID = "invalid"
APPROVAL_NOT_PROVIDED = "not_provided"

OVERALL_ACCEPTED = "accepted"
OVERALL_REVIEW_REQUIRED = "review_required"
OVERALL_BLOCKED = "blocked"


class _Missing:
    pass


_MISSING = _Missing()

_IMMUTABLE_PROPERTIES = {"type", "spec_version", "id", "created"}
_VERSION_PROPERTIES = {"modified"}


@dataclass
class ReviewResult:
    """Result of a local parallel-revision review."""

    status: str
    merge_status: str
    approval_status: str
    merged_bundle: Optional[dict]
    conflicts: list = field(default_factory=list)
    auto_merged_fields: list = field(default_factory=list)
    upstream_fields: list = field(default_factory=list)
    object_changes: list = field(default_factory=list)
    approvals_valid: list = field(default_factory=list)
    approvals_resign_required: list = field(default_factory=list)
    required_actions: list = field(default_factory=list)
    input_issues: list = field(default_factory=list)

    def to_dict(self) -> dict:
        """Return a JSON-serializable review report."""

        report = {
            "schema": REVIEW_SCHEMA,
            "status": self.status,
            "merge": {
                "status": self.merge_status,
                "conflicts": self.conflicts,
                "auto_merged_fields": self.auto_merged_fields,
                "upstream_fields": self.upstream_fields,
                "objects": self.object_changes,
            },
            "approvals": {
                "status": self.approval_status,
                "valid": self.approvals_valid,
                "resign_required": self.approvals_resign_required,
            },
            "required_actions": self.required_actions,
            "input_issues": self.input_issues,
            "merged_bundle": self.merged_bundle,
        }

        return report

    def __getitem__(self, key):
        return self.to_dict()[key]


def _plain(value: Any) -> Any:
    """Normalize STIX objects and mappings into plain JSON-compatible data."""

    if isinstance(value, stix2.base._STIXBase):
        return json.loads(stix2.serialization.serialize(value))
    if isinstance(value, dt.datetime):
        return format_datetime(value)
    if isinstance(value, Mapping):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    return value


def _load(value: Any) -> Any:
    if isinstance(value, (str, bytes, bytearray)):
        return json.loads(value)
    return _plain(value)


def _canonical(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def _same(left: Any, right: Any) -> bool:
    if left is _MISSING and right is _MISSING:
        return True
    if left is _MISSING or right is _MISSING:
        return False
    return _canonical(left) == _canonical(right)


def _content(value: Mapping, include_modified: bool = False) -> dict:
    excluded = set() if include_modified else _VERSION_PROPERTIES
    return {
        key: val for key, val in value.items()
        if key not in excluded
    }


def _content_equal(left: Optional[Mapping], right: Optional[Mapping]) -> bool:
    if left is None or right is None:
        return left is right
    return _canonical(_content(left)) == _canonical(_content(right))


def _parse_timestamp(value: Any) -> dt.datetime:
    if isinstance(value, dt.datetime):
        return value
    return parse_into_datetime(value)


def _version_timestamp(value: Mapping) -> Optional[str]:
    timestamp = value.get("modified") or value.get("created")
    return timestamp if isinstance(timestamp, str) else None


def _version_key(value: Mapping) -> dt.datetime:
    timestamp = _version_timestamp(value)
    if timestamp is None:
        return dt.datetime.min.replace(tzinfo=dt.timezone.utc)
    return _parse_timestamp(timestamp)


def _extract_objects(value: Any, source: str) -> list:
    if value is None:
        return []

    data = _load(value)
    if isinstance(data, Mapping) and data.get("type") == "bundle":
        objects = data.get("objects", [])
    elif isinstance(data, Mapping) and "id" in data and "type" in data:
        objects = [data]
    elif isinstance(data, (list, tuple)):
        objects = list(data)
    else:
        raise ValueError(
            "%s must be a STIX bundle, a STIX object, or a list of STIX objects" % source,
        )

    normalized = []
    for index, obj in enumerate(objects):
        obj = _plain(obj)
        if not isinstance(obj, Mapping):
            raise ValueError("%s object %d is not a JSON object" % (source, index))
        if not isinstance(obj.get("id"), str) or not isinstance(obj.get("type"), str):
            raise ValueError(
                "%s object %d must have string 'id' and 'type' properties"
                % (source, index),
            )
        normalized.append(dict(obj))

    return normalized


def _validate_objects(objects: Iterable[Mapping], source: str) -> None:
    for obj in objects:
        try:
            stix2.parse(copy.deepcopy(obj), allow_custom=True)
        except Exception as exc:
            raise ValueError(
                "%s contains an invalid STIX object %s: %s"
                % (source, obj.get("id", "<no id>"), exc),
            ) from exc


def _index_objects(objects: Iterable[Mapping], source: str, issues: list) -> dict:
    indexed = {}
    for obj in objects:
        object_id = obj["id"]
        previous = indexed.get(object_id)
        if previous is None:
            indexed[object_id] = obj
            continue

        if _canonical(previous) == _canonical(obj):
            continue

        previous_key = _version_key(previous)
        current_key = _version_key(obj)
        if previous_key == current_key:
            issues.append({
                "source": source,
                "object_id": object_id,
                "issue": "duplicate_version",
                "message": "multiple different objects share the same id and modified timestamp",
            })
            continue

        if current_key > previous_key:
            indexed[object_id] = obj

    return indexed


def object_content_sha256(stix_object: Any) -> str:
    """Return a stable digest of an exact STIX object version."""

    data = _plain(stix_object)
    return hashlib.sha256(_canonical(data).encode("utf-8")).hexdigest()


def object_version_token(stix_object: Any) -> str:
    """Return an id + modified + content digest token for a STIX object."""

    data = _plain(stix_object)
    modified = data.get("modified") or data.get("created") or ""
    return "%s@%s#%s" % (
        data.get("id", ""),
        modified,
        object_content_sha256(data),
    )


def _approval_signed_fields(approval: Mapping) -> dict:
    keys = (
        "id",
        "object_ref",
        "object_modified",
        "content_sha256",
        "version_token",
        "approved_by",
        "approved_at",
    )
    return {key: approval.get(key) for key in keys}


def _approval_signature(approval: Mapping, signing_key: Optional[str] = None) -> str:
    payload = _canonical(_approval_signed_fields(approval)).encode("utf-8")
    if signing_key is None:
        return "sha256:" + hashlib.sha256(payload).hexdigest()
    digest = hmac.new(signing_key.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return "hmac-sha256:" + digest


def build_approval(
    stix_object: Any,
    approved_by: str,
    approved_at: Optional[str] = None,
    approval_id: Optional[str] = None,
    signing_key: Optional[str] = None,
) -> dict:
    """Build an approval record bound to one exact STIX object version."""

    obj = _plain(stix_object)
    if not isinstance(obj, Mapping) or "id" not in obj:
        raise ValueError("stix_object must be a STIX object or bundle")
    if obj.get("type") == "bundle":
        raise ValueError("an approval must be bound to a STIX object, not a bundle")

    object_modified = obj.get("modified") or obj.get("created")
    if object_modified is None:
        raise ValueError("stix_object has neither 'modified' nor 'created'")

    approval = {
        "id": approval_id or "approval--%s" % uuid.uuid4(),
        "object_ref": obj["id"],
        "object_modified": object_modified,
        "content_sha256": object_content_sha256(obj),
        "version_token": object_version_token(obj),
        "approved_by": approved_by,
        "approved_at": approved_at or format_datetime(get_timestamp()),
    }
    approval["signature"] = _approval_signature(approval, signing_key)
    return approval


def verify_approval(
    approval: Mapping,
    stix_object: Optional[Any],
    signing_key: Optional[str] = None,
) -> dict:
    """Verify an approval's object-version binding and signature."""

    approval = _plain(approval)
    result = {
        "valid": False,
        "reason": None,
        "message": None,
    }

    if stix_object is None:
        result.update({
            "reason": "object_missing",
            "message": "the approved object is not present in the reviewed submission",
        })
        return result

    obj = _plain(stix_object)
    if obj.get("type") == "bundle":
        raise ValueError("stix_object must be a STIX object, not a bundle")

    if approval.get("object_ref") != obj.get("id"):
        result.update({
            "reason": "object_ref_mismatch",
            "message": "approval is bound to a different object id",
        })
        return result

    modified = obj.get("modified") or obj.get("created")
    if approval.get("object_modified") != modified:
        result.update({
            "reason": "modified_mismatch",
            "message": "approved modified timestamp does not match the current object version",
        })
        return result

    expected_digest = approval.get("content_sha256")
    if expected_digest is not None and expected_digest != object_content_sha256(obj):
        result.update({
            "reason": "content_hash_mismatch",
            "message": "approved content digest does not match the current object version",
        })
        return result

    expected_token = approval.get("version_token")
    if expected_token is not None and expected_token != object_version_token(obj):
        result.update({
            "reason": "version_token_mismatch",
            "message": "approved version token does not match the current object version",
        })
        return result

    signature = approval.get("signature")
    if signature is not None:
        expected_signature = _approval_signature(approval, signing_key)
        if not hmac.compare_digest(str(signature), expected_signature):
            result.update({
                "reason": "invalid_signature",
                "message": "approval signature could not be verified",
            })
            return result

    result["valid"] = True
    result["reason"] = "version_matches"
    result["message"] = "approval matches the exact object version"
    return result


def _find_approved_version(
    approval: Mapping,
    sources: Iterable[Mapping],
) -> Optional[Mapping]:
    object_ref = approval.get("object_ref")
    expected_modified = approval.get("object_modified")
    expected_digest = approval.get("content_sha256")
    expected_token = approval.get("version_token")

    candidates = []
    for source in sources:
        for obj in source.values():
            if obj.get("id") != object_ref:
                continue
            if expected_modified is not None:
                modified = obj.get("modified") or obj.get("created")
                if modified != expected_modified:
                    continue
            if expected_digest is not None and object_content_sha256(obj) != expected_digest:
                continue
            if expected_token is not None and object_version_token(obj) != expected_token:
                continue
            candidates.append(obj)

    if not candidates:
        return None
    return max(candidates, key=_version_key)


def _version_info(obj: Optional[Mapping]) -> Optional[dict]:
    if obj is None:
        return None
    return {
        "modified": obj.get("modified") or obj.get("created"),
        "content_sha256": object_content_sha256(obj),
        "version_token": object_version_token(obj),
    }


def _merge_object(
    object_id: str,
    base: Optional[Mapping],
    left: Optional[Mapping],
    right: Optional[Mapping],
    upstream: Optional[Mapping],
    now: Any,
) -> tuple[Optional[dict], list, list, list]:
    """Merge one object's fields and return (object, conflicts, branch_fields, upstream_fields)."""

    versions = {
        "base": base,
        "left": left,
        "right": right,
        "upstream": upstream,
    }
    present = {name: obj for name, obj in versions.items() if obj is not None}
    if not present:
        return None, [], [], []

    skeleton_source = (
        base or upstream or left or right
    )
    object_type = skeleton_source.get("type")
    conflicts = []
    branch_fields = []
    upstream_fields = []

    field_names = set()
    for obj in present.values():
        field_names.update(obj)

    merged = {}
    for field_name in sorted(field_names):
        if field_name in _VERSION_PROPERTIES:
            continue

        values = {
            name: (obj.get(field_name, _MISSING) if obj is not None else _MISSING)
            for name, obj in versions.items()
        }
        base_value = values["base"]
        left_value = values["left"]
        right_value = values["right"]
        upstream_value = values["upstream"]

        if field_name in _IMMUTABLE_PROPERTIES:
            conflicting_values = []
            if base_value is not _MISSING:
                conflicting_values = [
                    name for name in ("left", "right", "upstream")
                    if not _same(values[name], base_value)
                ]
            else:
                distinct = [
                    values[name] for name in ("left", "right", "upstream")
                    if values[name] is not _MISSING
                ]
                if distinct and any(
                    not _same(distinct[0], value) for value in distinct[1:]
                ):
                    conflicting_values = ["left", "right", "upstream"]

            if conflicting_values:
                conflicts.append({
                    "object_id": object_id,
                    "type": object_type,
                    "field": field_name,
                    "reason": "immutable_property_changed",
                    "base": None if base_value is _MISSING else base_value,
                    "left": None if left_value is _MISSING else left_value,
                    "right": None if right_value is _MISSING else right_value,
                    "upstream": None if upstream_value is _MISSING else upstream_value,
                })
                continue
            if base_value is not _MISSING:
                merged[field_name] = base_value
            else:
                for name in ("upstream", "left", "right"):
                    if values[name] is not _MISSING:
                        merged[field_name] = values[name]
                        break
            continue

        left_changed = not _same(left_value, base_value)
        right_changed = not _same(right_value, base_value)
        upstream_changed = not _same(upstream_value, base_value)

        conflict = False
        if left_changed and right_changed:
            if not _same(left_value, right_value):
                conflicts.append({
                    "object_id": object_id,
                    "type": object_type,
                    "field": field_name,
                    "reason": "both_branches_changed_field_differently",
                    "base": None if base_value is _MISSING else base_value,
                    "left": None if left_value is _MISSING else left_value,
                    "right": None if right_value is _MISSING else right_value,
                    "upstream": None if upstream_value is _MISSING else upstream_value,
                })
                conflict = True
            else:
                value = left_value
                source = "both"
        elif left_changed:
            value = left_value
            source = "left"
        elif right_changed:
            value = right_value
            source = "right"
        else:
            value = base_value
            source = None

        if conflict:
            continue

        if upstream_changed:
            if source is not None and not _same(value, upstream_value):
                conflicts.append({
                    "object_id": object_id,
                    "type": object_type,
                    "field": field_name,
                    "reason": "upstream_and_branch_changed_field_differently",
                    "base": None if base_value is _MISSING else base_value,
                    "left": None if left_value is _MISSING else left_value,
                    "right": None if right_value is _MISSING else right_value,
                    "upstream": None if upstream_value is _MISSING else upstream_value,
                })
                continue
            if source is None:
                value = upstream_value
                source = "upstream"
                upstream_fields.append({
                    "object_id": object_id,
                    "field": field_name,
                    "source": "upstream",
                })

        if source in ("left", "right", "both"):
            branch_fields.append({
                "object_id": object_id,
                "field": field_name,
                "source": source,
            })

        if value is not _MISSING:
            merged[field_name] = value

    if conflicts:
        return None, conflicts, branch_fields, upstream_fields

    branch_changed_sources = set()
    for name in ("left", "right"):
        obj = versions[name]
        if obj is not None and not _content_equal(obj, base):
            branch_changed_sources.add(name)

    merged_content = _content(merged)
    if upstream is not None and _content_equal(merged_content, upstream):
        result = copy.deepcopy(dict(upstream))
    elif len(branch_changed_sources) == 1:
        only_source = next(iter(branch_changed_sources))
        result = copy.deepcopy(dict(versions[only_source]))
        if not _content_equal(result, merged_content):
            result = copy.deepcopy(merged)
            result["modified"] = _new_modified_timestamp(present.values(), now)
    elif base is not None and _content_equal(merged_content, base):
        result = copy.deepcopy(dict(upstream or base))
    else:
        result = copy.deepcopy(merged)
        result["modified"] = _new_modified_timestamp(present.values(), now)

    if "modified" not in result and result.get("type") != "marking-definition":
        created = result.get("created")
        if created is not None:
            result["modified"] = created

    return result, conflicts, branch_fields, upstream_fields


def _new_modified_timestamp(objects: Iterable[Mapping], now: Any) -> str:
    timestamps = []
    for obj in objects:
        timestamp = _version_timestamp(obj)
        if timestamp is not None:
            timestamps.append(_parse_timestamp(timestamp))

    if timestamps:
        newest = max(timestamps)
        candidate = newest + dt.timedelta(microseconds=1)
    else:
        if now is None:
            candidate = get_timestamp()
        elif isinstance(now, dt.datetime):
            candidate = now
        else:
            candidate = _parse_timestamp(now)

    return format_datetime(candidate)


def _make_bundle(objects: Iterable[Mapping]) -> dict:
    ordered = sorted(objects, key=lambda obj: (obj["id"], _version_timestamp(obj) or ""))
    tokens = "\n".join(object_version_token(obj) for obj in ordered)
    bundle_id = "bundle--%s" % uuid.uuid5(
        uuid.NAMESPACE_URL,
        "stix2-local-review:%s" % tokens,
    )
    return {
        "type": "bundle",
        "id": bundle_id,
        "objects": ordered,
    }


def _approval_message(
    object_type: Optional[str],
    approved_modified: Optional[str],
    current_modified: Optional[str],
    reason: str,
) -> str:
    if object_type == "relationship" and reason == "relationship_version_superseded":
        return (
            "旧审批无法迁移：已签认的关系版本 %s 已被 %s 替换，"
            "合并结果未复用旧签认，请对当前关系版本重新签认。"
            % (approved_modified or "<unknown>", current_modified or "<unknown>")
        )
    if object_type == "relationship":
        return (
            "旧审批无法迁移：关系对象 %s 的已签认版本已变化，"
            "请对当前关系版本重新签认。"
            % (approved_modified or "<unknown>")
        )
    return (
        "旧审批无法迁移：对象版本 %s 已被替换，请重新签认。"
        % (approved_modified or "<unknown>")
    )


def _normalize_approvals(approvals: Any) -> list:
    if approvals is None:
        return []
    if isinstance(approvals, Mapping):
        return [approvals]
    return list(approvals)


def _review_approvals(
    approvals: Iterable[Mapping],
    merged_objects: Mapping[str, Mapping],
    base_objects: Mapping[str, Mapping],
    left_objects: Mapping[str, Mapping],
    right_objects: Mapping[str, Mapping],
    upstream_objects: Mapping[str, Mapping],
    signing_key: Optional[str],
) -> tuple[list, list, list, str]:
    valid = []
    resign = []
    actions = []

    if not approvals:
        return valid, resign, actions, APPROVAL_NOT_PROVIDED

    sources = [base_objects, left_objects, right_objects, upstream_objects]

    for approval in approvals:
        approval = _plain(approval)
        object_ref = approval.get("object_ref")
        current = merged_objects.get(object_ref)
        if current is None:
            current = upstream_objects.get(object_ref) or base_objects.get(object_ref)

        verification = verify_approval(approval, current, signing_key=signing_key)
        if verification["valid"]:
            valid.append({
                "approval_id": approval.get("id"),
                "object_ref": object_ref,
                "object_modified": approval.get("object_modified"),
                "status": APPROVAL_VALID,
                "carried_forward": True,
            })
            continue

        approved_version = _find_approved_version(approval, sources)
        approved_info = _version_info(approved_version)
        current_info = _version_info(current)
        object_type = (
            current.get("type") if current is not None
            else approved_version.get("type") if approved_version is not None
            else None
        )

        reason = verification["reason"]
        if (
            object_type == "relationship"
            and approved_info is not None
            and current_info is not None
            and approved_info["version_token"] != current_info["version_token"]
        ):
            reason = "relationship_version_superseded"

        message = _approval_message(
            object_type,
            approved_info["modified"] if approved_info else approval.get("object_modified"),
            current_info["modified"] if current_info else None,
            reason,
        )

        entry = {
            "approval_id": approval.get("id"),
            "object_ref": object_ref,
            "object_type": object_type,
            "status": APPROVAL_RESIGN_REQUIRED,
            "reason": reason,
            "approved_version": approved_info,
            "current_version": current_info,
            "old_approval_migrated": False,
            "message": message,
            "message_en": (
                "Old approval cannot be migrated: the approved relationship "
                "version was replaced; re-sign the current version."
                if object_type == "relationship"
                else "Old approval cannot be migrated; re-sign the current version."
            ),
        }
        resign.append(entry)
        actions.append({
            "action": "re_sign",
            "object_ref": object_ref,
            "object_type": object_type,
            "old_approval_id": approval.get("id"),
            "reason": reason,
            "blocking": True,
            "message": message,
        })

    if resign:
        status = APPROVAL_RESIGN_REQUIRED
    elif valid:
        status = APPROVAL_VALID
    else:
        status = APPROVAL_INVALID
    return valid, resign, actions, status


def review_parallel_revisions(
    base: Any,
    left: Any,
    right: Any,
    upstream: Optional[Any] = None,
    approvals: Optional[Iterable[Mapping]] = None,
    signing_key: Optional[str] = None,
    validate: bool = True,
    now: Any = None,
) -> ReviewResult:
    """Review and merge two parallel revisions of STIX content.

    ``base`` is the common ancestor.  ``left`` and ``right`` are the two
    submissions.  ``upstream`` is an optional overlay containing objects that
    changed while the submissions were being edited; objects omitted from the
    overlay are treated as unchanged.

    A field is merged only when the two submissions either agree or touch
    different fields.  Any edit that collides with another branch or with the
    upstream overlay produces a conflict instead of a best-effort overwrite.

    Approvals are sidecar records produced by :func:`build_approval`.  They are
    matched by object id, modified timestamp, content digest and signature.  A
    re-signed/replaced relationship version produces a blocking ``re_sign``
    action and is never copied onto the new version.
    """

    approvals = _normalize_approvals(approvals)
    issues = []

    base_objects = _index_objects(_extract_objects(base, "base"), "base", issues)
    left_objects = _index_objects(_extract_objects(left, "left"), "left", issues)
    right_objects = _index_objects(_extract_objects(right, "right"), "right", issues)
    upstream_objects = _index_objects(
        _extract_objects(upstream, "upstream"), "upstream", issues,
    )

    if validate:
        _validate_objects(base_objects.values(), "base")
        _validate_objects(left_objects.values(), "left")
        _validate_objects(right_objects.values(), "right")
        _validate_objects(upstream_objects.values(), "upstream")

    upstream_view = dict(base_objects)
    upstream_view.update(upstream_objects)

    object_ids = sorted(
        set(base_objects) | set(left_objects) | set(right_objects) | set(upstream_objects),
    )

    merged_objects = {}
    conflicts = []
    auto_merged_fields = []
    upstream_fields = []
    object_changes = []

    for object_id in object_ids:
        base_obj = base_objects.get(object_id)
        left_obj = left_objects.get(object_id)
        right_obj = right_objects.get(object_id)
        upstream_obj = upstream_view.get(object_id)

        merged_obj, object_conflicts, branch_fields, upstream_object_fields = _merge_object(
            object_id,
            base_obj,
            left_obj,
            right_obj,
            upstream_obj,
            now,
        )
        conflicts.extend(object_conflicts)
        auto_merged_fields.extend(branch_fields)
        upstream_fields.extend(upstream_object_fields)

        if merged_obj is not None:
            merged_objects[object_id] = merged_obj

        object_type = (
            base_obj or left_obj or right_obj or upstream_obj or {}
        ).get("type")
        action = "unchanged"
        if base_obj is None and merged_obj is not None:
            action = "added"
        elif object_conflicts:
            action = "conflict"
        elif upstream_obj is not None and not _content_equal(upstream_obj, base_obj):
            action = "upstream_updated"
        elif branch_fields or upstream_object_fields:
            action = "merged"
        object_changes.append({
            "object_id": object_id,
            "type": object_type,
            "action": action,
            "merged_fields": sorted({item["field"] for item in branch_fields}),
        })

    merge_status = MERGE_CONFLICT if conflicts else MERGE_CLEAN
    merged_bundle = None if conflicts else _make_bundle(merged_objects.values())

    approvals_valid, approvals_resign, required_actions, approval_status = _review_approvals(
        approvals,
        merged_objects,
        base_objects,
        left_objects,
        right_objects,
        upstream_objects,
        signing_key,
    )

    if conflicts:
        overall_status = OVERALL_BLOCKED
    elif approvals_resign or approval_status == APPROVAL_INVALID:
        overall_status = OVERALL_REVIEW_REQUIRED
    else:
        overall_status = OVERALL_ACCEPTED

    return ReviewResult(
        status=overall_status,
        merge_status=merge_status,
        approval_status=approval_status,
        merged_bundle=merged_bundle,
        conflicts=conflicts,
        auto_merged_fields=auto_merged_fields,
        upstream_fields=upstream_fields,
        object_changes=object_changes,
        approvals_valid=approvals_valid,
        approvals_resign_required=approvals_resign,
        required_actions=required_actions,
        input_issues=issues,
    )


def review_submission(package: Mapping, **kwargs) -> ReviewResult:
    """Review a submission package containing base/left/right/upstream keys."""

    package = _plain(package)
    missing = [key for key in ("base", "left", "right") if key not in package]
    if missing:
        raise ValueError("submission package is missing: %s" % ", ".join(missing))

    return review_parallel_revisions(
        package["base"],
        package["left"],
        package["right"],
        upstream=package.get("upstream"),
        approvals=package.get("approvals"),
        **kwargs,
    )


def _write_json(path: str, value: Any) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(value, handle, indent=2, ensure_ascii=False)
        handle.write("\n")


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Review two parallel STIX revisions and merge safe field edits.",
    )
    parser.add_argument("submission", help="submission package JSON file")
    parser.add_argument("--report", help="write the review report to this path")
    parser.add_argument("--merged", help="write the merged bundle to this path")
    parser.add_argument("--signing-key", help="HMAC key used to verify approvals")
    args = parser.parse_args(argv)

    with open(args.submission, encoding="utf-8") as handle:
        package = json.load(handle)

    result = review_submission(package, signing_key=args.signing_key)
    report = result.to_dict()

    if args.report:
        _write_json(args.report, report)
    else:
        json.dump(report, sys.stdout, indent=2, ensure_ascii=False)
        sys.stdout.write("\n")

    if args.merged:
        if result.merged_bundle is None:
            parser.error("review has merge conflicts; no merged bundle was produced")
        _write_json(args.merged, result.merged_bundle)

    return 0 if result.status == OVERALL_ACCEPTED else 2


if __name__ == "__main__":
    raise SystemExit(main())
