"""Offline correspondence between two bbolt inventories.

Matching is deliberately *not* based on bucket name alone:

1. Buckets are compared by the fingerprint of their direct record set, where
   each record identity is a content hash of framed ``(key, value)`` bytes.
   An exact fingerprint match across different paths is a confirmed whole-bucket
   move; the same path with the same fingerprint is a stable anchor.
2. Same-name pairs that do not share a fingerprint become independent
   unresolved name-collision relations.
3. Pairs sharing some (but not all) record identities become unresolved
   partial-mirror relations with per-record evidence links.
4. Equal keys with different values become standalone unresolved record
   key-collision relations.

Every relation carries page-level locators on both sides so the mapping can be
traced back to individual pages and bytes.
"""

from __future__ import annotations

import datetime as _datetime
from pathlib import Path

from mirror_review.inventory import Inventory, RecordInfo, sha256_bytes

TOOL_NAME = "mirror_review"
SCHEMA_VERSION = "1.0"


def _bucket_party(bucket) -> dict:
    return {
        "role": bucket.role,
        "path": list(bucket.path),
        "path_text": bucket.path_text,
        "name": bucket.name,
        "fingerprint": bucket.fingerprint,
        "record_count": len(bucket.records),
        "root_pgid": bucket.root_pgid,
        "root_offset": bucket.root_offset,
        "root_page": dict(bucket.root_page_evidence),
        "declaration": dict(bucket.declaration) if bucket.declaration else None,
    }


def _record_evidence_ref(record: RecordInfo) -> dict:
    return {
        "key": record.to_dict()["key"],
        "key_hex": record.key.hex(),
        "identity": record.identity,
        "value_size": len(record.value),
        "value_sha256": sha256_bytes(record.value),
        "evidence": dict(record.evidence),
    }


def _verify_evidence(inventory: Inventory) -> dict:
    """Re-read every record through its page offsets and compare with inventory bytes."""
    mismatches: list[dict] = []
    checked = 0
    path = Path(inventory.source_path)
    with path.open("rb") as fh:
        for bucket in inventory.buckets:
            for record in bucket.records:
                evidence = record.evidence
                fh.seek(evidence["key_offset"])
                key_on_disk = fh.read(evidence["key_size"])
                fh.seek(evidence["value_offset"])
                value_on_disk = fh.read(evidence["value_size"])
                checked += 1
                if key_on_disk != record.key or value_on_disk != record.value:
                    mismatches.append(
                        {
                            "role": inventory.role,
                            "bucket_path": bucket.path_text,
                            "key": record.key.hex(),
                            "key_offset": evidence["key_offset"],
                            "value_offset": evidence["value_offset"],
                        }
                    )
    return {"records_checked": checked, "mismatches": mismatches, "ok": not mismatches}


def _record_link(previous: RecordInfo, current: RecordInfo) -> dict:
    return {
        "key": previous.to_dict()["key"],
        "key_hex": previous.key.hex(),
        "identity": previous.identity,
        "identity_equal": previous.identity == current.identity,
        "previous": _record_evidence_ref(previous),
        "current": _record_evidence_ref(current),
    }


def _compare_pair(previous_bucket, current_bucket) -> dict:
    prev_by_key = previous_bucket.records_by_key()
    curr_by_key = current_bucket.records_by_key()
    common_keys = sorted(set(prev_by_key) & set(curr_by_key))

    shared_records: list[dict] = []
    same_key_divergent: list[dict] = []
    for key in common_keys:
        prev_record = prev_by_key[key]
        curr_record = curr_by_key[key]
        if prev_record.identity == curr_record.identity:
            shared_records.append(
                {
                    "key": prev_record.to_dict()["key"],
                    "key_hex": key.hex(),
                    "identity": prev_record.identity,
                    "previous_evidence": dict(prev_record.evidence),
                    "current_evidence": dict(curr_record.evidence),
                }
            )
        else:
            same_key_divergent.append(
                {
                    "key": prev_record.to_dict()["key"],
                    "key_hex": key.hex(),
                    "previous_identity": prev_record.identity,
                    "current_identity": curr_record.identity,
                    "previous_value_sha256": sha256_bytes(prev_record.value),
                    "current_value_sha256": sha256_bytes(curr_record.value),
                    "previous_evidence": dict(prev_record.evidence),
                    "current_evidence": dict(curr_record.evidence),
                }
            )

    previous_only = sorted(set(prev_by_key) - set(curr_by_key))
    current_only = sorted(set(curr_by_key) - set(prev_by_key))
    return {
        "fingerprint_equal": previous_bucket.fingerprint == current_bucket.fingerprint,
        "same_bucket_name": previous_bucket.name == current_bucket.name,
        "common_keys": [key_display(key) for key in common_keys],
        "shared_identical_records": shared_records,
        "same_key_divergent_values": same_key_divergent,
        "previous_only_keys": [key_display(key) for key in previous_only],
        "current_only_keys": [key_display(key) for key in current_only],
        "shared_record_count": len(shared_records),
        "divergent_key_count": len(same_key_divergent),
    }


def key_display(key: bytes) -> str:
    try:
        return key.decode("utf-8")
    except UnicodeDecodeError:
        return key.hex()


def _direct_child_paths(inventory: Inventory, path: tuple[str, ...]) -> list[str]:
    prefix_len = len(path) + 1
    children: set[str] = set()
    for bucket in inventory.buckets:
        if len(bucket.path) == prefix_len and bucket.path[: len(path)] == path:
            children.add(bucket.path_text)
    return sorted(children)


def reconcile(previous: Inventory, current: Inventory) -> dict:
    """Produce the full mirror-review report for two inventories."""
    prev_named = [bucket for bucket in previous.buckets if bucket.path]
    curr_named = [bucket for bucket in current.buckets if bucket.path]

    relations: list[dict] = []

    def add_relation(relation: dict) -> str:
        relation["id"] = f"REL-{len(relations) + 1:03d}"
        relations.append(relation)
        return relation["id"]

    confirmed_pairs: set[tuple[tuple[str, ...], tuple[str, ...]]] = set()
    confirmed_move_ids: list[dict] = []
    confirmed_anchor_ids: list[dict] = []

    # --- Phase 1: exact record-set identity matches -----------------------
    exact_candidates: list[tuple] = []
    for prev_bucket in prev_named:
        for curr_bucket in curr_named:
            if prev_bucket.records and prev_bucket.fingerprint == curr_bucket.fingerprint:
                exact_candidates.append((prev_bucket, curr_bucket))
    exact_candidates.sort(
        key=lambda pair: (
            pair[0].path != pair[1].path,
            pair[0].path_text,
            pair[1].path_text,
        )
    )
    used_prev: set[tuple[str, ...]] = set()
    used_curr: set[tuple[str, ...]] = set()

    for prev_bucket, curr_bucket in exact_candidates:
        if prev_bucket.path in used_prev or curr_bucket.path in used_curr:
            continue
        used_prev.add(prev_bucket.path)
        used_curr.add(curr_bucket.path)
        pair_key = (prev_bucket.path, curr_bucket.path)
        confirmed_pairs.add(pair_key)

        record_links = [
            _record_link(prev_bucket.records_by_key()[key], curr_bucket.records_by_key()[key])
            for key in sorted(prev_bucket.records_by_key())
            if key in curr_bucket.records_by_key()
        ]
        is_move = prev_bucket.path != curr_bucket.path
        relation = {
            "status": "confirmed",
            "kind": "confirmed_bucket_move" if is_move else "confirmed_bucket_unchanged",
            "match_basis": "bucket_record_fingerprint_over_ordered_record_identities",
            "previous": _bucket_party(prev_bucket),
            "current": _bucket_party(curr_bucket),
            "record_count": len(record_links),
            "record_links": record_links,
            "disposition": (
                "moved_whole_bucket_linked_to_original_evidence"
                if is_move
                else "same_path_identical_record_set"
            ),
        }
        if not is_move:
            relation["structure"] = {
                "direct_records_identical": True,
                "previous_direct_child_buckets": _direct_child_paths(previous, prev_bucket.path),
                "current_direct_child_buckets": _direct_child_paths(current, curr_bucket.path),
                "note": "Direct key/value records match; child-bucket moves are reconciled by their own relations.",
            }
        relation_id = add_relation(relation)
        if is_move:
            confirmed_move_ids.append(
                {
                    "relation_id": relation_id,
                    "previous_path": prev_bucket.path_text,
                    "current_path": curr_bucket.path_text,
                    "records_linked": len(record_links),
                }
            )
        else:
            confirmed_anchor_ids.append(
                {
                    "relation_id": relation_id,
                    "path": prev_bucket.path_text,
                    "records": len(record_links),
                }
            )

    # --- Phase 2: unresolved record key collisions -----------------------
    record_collision_index: dict[tuple[tuple[str, ...], tuple[str, ...], bytes], str] = {}
    bucket_comparisons: list[tuple] = []

    for prev_bucket in prev_named:
        for curr_bucket in curr_named:
            if (prev_bucket.path, curr_bucket.path) in confirmed_pairs:
                continue
            comparison = _compare_pair(prev_bucket, curr_bucket)
            has_signal = (
                comparison["same_bucket_name"]
                or comparison["shared_record_count"] > 0
                or comparison["divergent_key_count"] > 0
                or bool(comparison["common_keys"])
            )
            if not has_signal:
                continue
            bucket_comparisons.append((prev_bucket, curr_bucket, comparison))
            for divergent in comparison["same_key_divergent_values"]:
                key_hex = divergent["key_hex"]
                key_bytes = bytes.fromhex(key_hex)
                prev_record = prev_bucket.records_by_key()[key_bytes]
                curr_record = curr_bucket.records_by_key()[key_bytes]
                collision_relation = {
                    "status": "unresolved",
                    "kind": "unresolved_record_key_collision",
                    "match_basis": "same_record_key_but_different_value_identity",
                    "previous": {
                        "role": prev_bucket.role,
                        "bucket_path": prev_bucket.path_text,
                        "key": divergent["key"],
                        "key_hex": key_hex,
                        "identity": divergent["previous_identity"],
                        "value_sha256": divergent["previous_value_sha256"],
                        "evidence": divergent["previous_evidence"],
                    },
                    "current": {
                        "role": curr_bucket.role,
                        "bucket_path": curr_bucket.path_text,
                        "key": divergent["key"],
                        "key_hex": key_hex,
                        "identity": divergent["current_identity"],
                        "value_sha256": divergent["current_value_sha256"],
                        "evidence": divergent["current_evidence"],
                    },
                    "disposition": "unresolved_same_key_keep_both_versions",
                    "reason": "The key name matches but the value bytes differ; key name alone is not record identity.",
                }
                collision_id = add_relation(collision_relation)
                record_collision_index[(prev_bucket.path, curr_bucket.path, key_bytes)] = collision_id

    # --- Phase 3: unresolved bucket name collisions ----------------------
    name_collision_ids: dict[tuple[tuple[str, ...], tuple[str, ...]], str] = {}
    partial_mirror_ids: dict[tuple[tuple[str, ...], tuple[str, ...]], str] = {}

    for prev_bucket, curr_bucket, comparison in bucket_comparisons:
        pair_key = (prev_bucket.path, curr_bucket.path)
        if comparison["same_bucket_name"]:
            related_record_ids = [
                record_collision_index.get((prev_bucket.path, curr_bucket.path, bytes.fromhex(item["key_hex"])))
                for item in comparison["same_key_divergent_values"]
            ]
            related_record_ids = [rid for rid in related_record_ids if rid]
            name_relation = {
                "status": "unresolved",
                "kind": "unresolved_bucket_name_collision",
                "match_basis": "same_basename_only",
                "previous": _bucket_party(prev_bucket),
                "current": _bucket_party(curr_bucket),
                "comparison": comparison,
                "related_relation_ids": related_record_ids,
                "disposition": "keep_buckets_independent_pending_review",
                "reason": (
                    "Same bucket name but different record-set fingerprint; "
                    "a name-only merge would conflate two distinct buckets."
                ),
            }
            name_collision_ids[pair_key] = add_relation(name_relation)

    # --- Phase 4: unresolved partial mirrors -----------------------------
    for prev_bucket, curr_bucket, comparison in bucket_comparisons:
        pair_key = (prev_bucket.path, curr_bucket.path)
        if comparison["shared_record_count"] > 0:
            related_record_ids = [
                record_collision_index.get((prev_bucket.path, curr_bucket.path, bytes.fromhex(item["key_hex"])))
                for item in comparison["same_key_divergent_values"]
            ]
            related_record_ids = [rid for rid in related_record_ids if rid]
            related = [rid for rid in [name_collision_ids.get(pair_key)] if rid]
            partial_relation = {
                "status": "unresolved",
                "kind": "unresolved_partial_mirror",
                "match_basis": "partial_record_identity_overlap",
                "previous": _bucket_party(prev_bucket),
                "current": _bucket_party(curr_bucket),
                "comparison": comparison,
                "related_relation_ids": related + related_record_ids,
                "disposition": "unresolved_partial_mirror_needs_review",
                "reason": (
                    f"{comparison['shared_record_count']} identical record(s) link the buckets, "
                    "but the record sets are not equal; no whole-bucket move is confirmed."
                ),
            }
            partial_mirror_ids[pair_key] = add_relation(partial_relation)

    # --- Cross-link confirmed anchors to descendant relations ------------
    for relation in relations:
        if relation["kind"] != "confirmed_bucket_unchanged":
            continue
        anchor_path = tuple(relation["previous"]["path"])
        descendant_ids = []
        for other in relations:
            if other is relation:
                continue
            other_prev = other.get("previous", {})
            other_curr = other.get("current", {})
            for party in (other_prev, other_curr):
                party_path = tuple(party.get("path", []))
                if len(party_path) > len(anchor_path) and party_path[: len(anchor_path)] == anchor_path:
                    descendant_ids.append(other["id"])
                    break
        if descendant_ids:
            relation["structure"]["explained_by_relations"] = sorted(set(descendant_ids))

    # --- Name groups across both exports ----------------------------------
    name_groups = _build_name_groups(previous, current, relations)

    # --- Global record identity index ------------------------------------
    identity_index = _build_identity_index(previous, current)

    evidence_checks = {
        "previous": _verify_evidence(previous),
        "current": _verify_evidence(current),
    }

    unresolved_relations = [
        {"id": relation["id"], "kind": relation["kind"], "status": relation["status"]}
        for relation in relations
        if relation["status"] == "unresolved"
    ]

    independent_same_name = []
    for relation in relations:
        if relation["kind"] == "unresolved_bucket_name_collision":
            prev_party = relation["previous"]
            curr_party = relation["current"]
            exact_target = any(
                move["current_path"] == curr_party["path_text"]
                for move in confirmed_move_ids
            )
            independent_same_name.append(
                {
                    "relation_id": relation["id"],
                    "name": curr_party["name"],
                    "previous_path": prev_party["path_text"],
                    "current_path": curr_party["path_text"],
                    "current_is_confirmed_move_target": exact_target,
                    "disposition": relation["disposition"],
                }
            )

    report = {
        "tool": TOOL_NAME,
        "schema_version": SCHEMA_VERSION,
        "generated_at": _datetime.datetime.now(_datetime.timezone.utc).isoformat(),
        "inputs": {
            "previous": _input_summary(previous),
            "current": _input_summary(current),
        },
        "summary": {
            "previous_named_buckets": len(prev_named),
            "current_named_buckets": len(curr_named),
            "previous_records": sum(len(bucket.records) for bucket in prev_named),
            "current_records": sum(len(bucket.records) for bucket in curr_named),
            "confirmed_bucket_moves": len(confirmed_move_ids),
            "confirmed_bucket_unchanged": len(confirmed_anchor_ids),
            "unresolved_relations": len(unresolved_relations),
            "unresolved_bucket_name_collisions": sum(
                1 for r in relations if r["kind"] == "unresolved_bucket_name_collision"
            ),
            "unresolved_partial_mirrors": sum(
                1 for r in relations if r["kind"] == "unresolved_partial_mirror"
            ),
            "unresolved_record_key_collisions": sum(
                1 for r in relations if r["kind"] == "unresolved_record_key_collision"
            ),
            "name_groups": len(name_groups),
            "evidence_verification_ok": all(check["ok"] for check in evidence_checks.values()),
        },
        "evidence_verification": evidence_checks,
        "page_ledger": {
            "previous": previous.pages,
            "current": current.pages,
        },
        "buckets": [bucket.to_dict() for bucket in previous.buckets] + [bucket.to_dict() for bucket in current.buckets],
        "name_groups": name_groups,
        "record_identity_index": identity_index,
        "relations": relations,
        "verdict": {
            "confirmed_moves": confirmed_move_ids,
            "confirmed_anchors": confirmed_anchor_ids,
            "independent_same_name_buckets": independent_same_name,
            "unresolved_relation_ids": [item["id"] for item in unresolved_relations],
            "headline": _headline(confirmed_move_ids, independent_same_name),
        },
    }
    return report


def _input_summary(inventory: Inventory) -> dict:
    return {
        "role": inventory.role,
        "path": inventory.source_path,
        "file_size": inventory.file_size,
        "file_sha256": inventory.file_sha256,
        "meta": inventory.meta,
        "page_count": len(inventory.pages),
    }


def _build_name_groups(previous: Inventory, current: Inventory, relations: list[dict]) -> list[dict]:
    groups: dict[str, list[dict]] = {}
    for inventory in (previous, current):
        for bucket in inventory.buckets:
            if not bucket.path:
                continue
            groups.setdefault(bucket.name, []).append(
                {
                    "role": inventory.role,
                    "path": list(bucket.path),
                    "path_text": bucket.path_text,
                    "fingerprint": bucket.fingerprint,
                    "record_count": len(bucket.records),
                    "root_pgid": bucket.root_pgid,
                    "root_offset": bucket.root_offset,
                }
            )

    move_edges = [
        {
            "relation_id": relation["id"],
            "kind": relation["kind"],
            "previous_path": relation["previous"]["path_text"],
            "current_path": relation["current"]["path_text"],
        }
        for relation in relations
        if relation["kind"] in {"confirmed_bucket_move", "confirmed_bucket_unchanged"}
    ]
    unresolved_edges = [
        {
            "relation_id": relation["id"],
            "kind": relation["kind"],
            "previous_path": relation["previous"]["path_text"],
            "current_path": relation["current"]["path_text"],
        }
        for relation in relations
        if relation["status"] == "unresolved" and "path_text" in relation.get("previous", {})
    ]

    result = []
    for name in sorted(groups):
        occurrences = groups[name]
        fingerprints = {occurrence["fingerprint"] for occurrence in occurrences if occurrence["record_count"]}
        result.append(
            {
                "name": name,
                "occurrence_count": len(occurrences),
                "occurrences": occurrences,
                "distinct_record_fingerprints": len(fingerprints),
                "exact_identity_edges": [
                    edge
                    for edge in move_edges
                    if edge["previous_path"].split("/")[-1] == name
                    or edge["current_path"].split("/")[-1] == name
                ],
                "unresolved_edges": [
                    edge
                    for edge in unresolved_edges
                    if edge["previous_path"].split("/")[-1] == name
                    or edge["current_path"].split("/")[-1] == name
                ],
                "rule": "Buckets sharing only this name are never merged; correspondence requires matching record identity.",
            }
        )
    return result


def _build_identity_index(previous: Inventory, current: Inventory) -> list[dict]:
    index: dict[str, dict] = {}
    for inventory in (previous, current):
        for bucket in inventory.buckets:
            for record in bucket.records:
                entry = index.setdefault(
                    record.identity,
                    {
                        "identity": record.identity,
                        "key": key_display(record.key),
                        "key_hex": record.key.hex(),
                        "value_size": len(record.value),
                        "value_sha256": sha256_bytes(record.value),
                        "occurrences": [],
                    },
                )
                entry["occurrences"].append(
                    {
                        "role": inventory.role,
                        "bucket_path": bucket.path_text,
                        "page_pgid": record.evidence["page_pgid"],
                        "page_offset": record.evidence["page_offset"],
                        "key_offset": record.evidence["key_offset"],
                        "value_offset": record.evidence["value_offset"],
                    }
                )
    return sorted(index.values(), key=lambda item: (item["key"] or "", item["identity"]))


def _headline(confirmed_moves: list[dict], independent_same_name: list[dict]) -> str:
    parts = []
    for move in confirmed_moves:
        parts.append(
            f"已确认整桶挪动：{move['previous_path']} -> {move['current_path']} "
            f"({move['records_linked']} 条记录可回溯到原页证据, {move['relation_id']})"
        )
    for item in independent_same_name:
        if not item["current_is_confirmed_move_target"]:
            parts.append(
                f"同名桶保持独立：{item['current_path']} 与 {item['previous_path']} "
                f"仅同名/部分重叠，列为未决关系 {item['relation_id']}"
            )
    return "；".join(parts)
