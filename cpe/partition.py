#! /usr/bin/env python
# -*- coding: utf-8 -*-

"""
Finite partition inference for CPE-based asset records.

This module separates three kinds of information that are often mixed up when
asset records are grouped for compliance decisions:

* must-link constraints (for example, a manual adjudication says two records
  are the same device);
* cannot-link constraints (for example, the hardware ledger says two records
  are different devices);
* CPE name-match evidence (two records look alike according to CPE matching).

CPE match evidence is deliberately *not* turned into a transitive closure.
If A matches B and B matches C, but the ledger forbids A and C from being the
same device, both ``{A, B} | {C}`` and ``{A} | {B, C}`` remain feasible; the
partition ``{A, B, C}`` does not.

Advisory coverage is then evaluated per feasible partition.  Inside a block,
an advisory is *common* when it covers every record in the block, and
*disputed* when it covers at least one but not all records.  At partition
level, an advisory is common when it has no partially-covered block and
disputed when it partially covers at least one block.
"""

from __future__ import absolute_import, unicode_literals

from collections import OrderedDict

from .cpe import CPE
from .cpe2_3_wfn import CPE2_3_WFN
from .cpeset2_3 import CPESet2_3


class PartitionError(ValueError):
    """Base class for partition inference errors."""


class ConstraintConflictError(PartitionError):
    """Raised when must-link and cannot-link constraints are inconsistent."""


class PartitionLimitError(PartitionError):
    """Raised when the number of feasible partitions exceeds ``limit``."""


def _normalise_records(records):
    """
    Normalise records to an OrderedDict of ``record_id -> CPE value``.

    Accepted inputs are a mapping, an iterable of ``(record_id, cpe)`` pairs,
    or an iterable of CPE names/objects.  In the last case the CPE string is
    used as the record identifier.
    """

    if hasattr(records, "items"):
        items = list(records.items())
    else:
        items = []
        for item in records:
            if (isinstance(item, (tuple, list)) and len(item) == 2 and
                    not isinstance(item[0], CPE)):
                items.append((item[0], item[1]))
            else:
                items.append((str(item), item))

    normalised = OrderedDict()
    for record_id, cpe in items:
        if record_id in normalised:
            raise PartitionError(
                "duplicate record id: {0}".format(record_id))
        normalised[record_id] = cpe
    return normalised


def _normalise_edges(edges):
    """Normalise an edge iterable to a list of two-element frozensets."""

    result = []
    seen = set()
    for edge in edges or ():
        if len(edge) != 2:
            raise PartitionError(
                "constraint edges must contain exactly two records: {0}".format(
                    edge))
        left, right = edge
        if left == right:
            raise PartitionError(
                "a record cannot be constrained against itself: {0}".format(
                    left))
        key = frozenset((left, right))
        if key not in seen:
            seen.add(key)
            result.append(key)
    return result


def _as_wfn(value):
    """Convert a CPE name or CPE object to a CPE 2.3 WFN."""

    if isinstance(value, CPE2_3_WFN):
        return value
    if isinstance(value, CPE):
        if value.VERSION != "2.3":
            raise PartitionError(
                "CPE matching evidence requires CPE 2.3, got {0}".format(
                    value.VERSION))
        return CPE2_3_WFN(value.as_wfn())

    parsed = CPE(value)
    if parsed.VERSION != "2.3":
        raise PartitionError(
            "CPE matching evidence requires CPE 2.3, got {0}".format(
                parsed.VERSION))
    return CPE2_3_WFN(parsed.as_wfn())


def cpe_match_evidence(left, right):
    """
    Default CPE match evidence predicate.

    Two records provide evidence for being the same abstract CPE when their
    WFNs are equal or one is a non-proper superset of the other.  This covers
    ordinary equality as well as wildcard/ANY refinement without pretending
    that the relation is transitive in the presence of cannot-link data.
    """

    try:
        left_wfn = _as_wfn(left)
        right_wfn = _as_wfn(right)
    except Exception:
        # Callers may use plain record ids when supplying their own evidence.
        # Without parseable CPEs, only exact equality is defensible evidence.
        return left == right

    if left_wfn.as_wfn() == right_wfn.as_wfn():
        return True
    if CPESet2_3.cpe_equal(left_wfn, right_wfn):
        return True
    return (CPESet2_3.cpe_superset(left_wfn, right_wfn) or
            CPESet2_3.cpe_superset(right_wfn, left_wfn))


def cpe_covers(criterion, record):
    """
    Default advisory coverage predicate.

    An advisory CPE criterion covers a record when the criterion is a
    non-proper superset of the record's WFN.
    """

    criterion_wfn = _as_wfn(criterion)
    record_wfn = _as_wfn(record)
    if criterion_wfn.as_wfn() == record_wfn.as_wfn():
        return True
    return CPESet2_3.cpe_superset(criterion_wfn, record_wfn)


class _UnionFind(object):
    """Small union-find implementation used to contract must-link edges."""

    def __init__(self, items):
        self.parent = dict((item, item) for item in items)

    def find(self, item):
        root = item
        while self.parent[root] != root:
            root = self.parent[root]
        while self.parent[item] != item:
            parent = self.parent[item]
            self.parent[item] = root
            item = parent
        return root

    def union(self, left, right):
        left_root = self.find(left)
        right_root = self.find(right)
        if left_root != right_root:
            self.parent[right_root] = left_root


def _components(record_ids, must_edges):
    """Contract must-link edges into ordered components."""

    union_find = _UnionFind(record_ids)
    for edge in must_edges:
        left, right = tuple(edge)
        union_find.union(left, right)

    groups = OrderedDict()
    for record_id in record_ids:
        groups.setdefault(union_find.find(record_id), []).append(record_id)
    return [tuple(group) for group in groups.values()]


def _restricted_growth_partitions(components, cannot_pairs):
    """
    Enumerate set partitions of *components* while pruning cannot-link pairs.

    This is the finite partition enumeration.  Components are already
    must-link closures, so manual must-merge information is never lost.
    """

    blocks = []

    def emit():
        return [tuple(sorted(block)) for block in blocks]

    def compatible(component, block_index):
        candidate = set(component)
        for other in blocks[block_index]:
            candidate.add(other)

        for left, right in cannot_pairs:
            if left in candidate and right in candidate:
                return False
        return True

    def visit(index):
        if index == len(components):
            yield emit()
            return

        component = components[index]

        for block_index in range(len(blocks)):
            if not compatible(component, block_index):
                continue
            blocks[block_index] = tuple(
                sorted(blocks[block_index] + tuple(component)))
            for partition in visit(index + 1):
                yield partition
            blocks[block_index] = tuple(
                sorted(set(blocks[block_index]) - set(component)))

        blocks.append(tuple(sorted(component)))
        for partition in visit(index + 1):
            yield partition
        blocks.pop()

    for partition in visit(0):
        yield partition


def _block_is_evidence_connected(block, evidence_edges, must_edges):
    """Return True when a block is connected by evidence or manual must-links."""

    block_set = set(block)
    if len(block_set) <= 1:
        return True

    graph = dict((record_id, set()) for record_id in block_set)
    for edge in list(evidence_edges) + list(must_edges):
        left, right = tuple(edge)
        if left in block_set and right in block_set:
            graph[left].add(right)
            graph[right].add(left)

    start = block[0]
    seen = set([start])
    pending = [start]
    while pending:
        current = pending.pop()
        for neighbour in graph[current]:
            if neighbour not in seen:
                seen.add(neighbour)
                pending.append(neighbour)
    return seen == block_set


def _block_can_merge(left_block, right_block, evidence_edges, must_edges,
                     cannot_pairs):
    """Return True if merging two blocks is allowed and evidence-supported."""

    merged = set(left_block) | set(right_block)
    for left, right in cannot_pairs:
        if left in merged and right in merged:
            return False

    has_bridge = False
    left_set = set(left_block)
    right_set = set(right_block)
    for edge in evidence_edges:
        if ((edge & left_set) and (edge & right_set)):
            has_bridge = True
            break
    if not has_bridge:
        return False

    return _block_is_evidence_connected(
        tuple(sorted(merged)), evidence_edges, must_edges)


def _is_maximal(partition, evidence_edges, must_edges, cannot_pairs):
    """Return True when no evidence-supported block merge is still possible."""

    for left_index in range(len(partition)):
        for right_index in range(left_index + 1, len(partition)):
            if _block_can_merge(partition[left_index], partition[right_index],
                                evidence_edges, must_edges, cannot_pairs):
                return False
    return True


def _partition_sort_key(partition):
    """Stable ordering for partitions and their blocks."""

    ordered = sorted((tuple(sorted(block)) for block in partition))
    return tuple(ordered)


def feasible_partitions(records, must_merge=(), cannot_merge=(),
                        match_evidence=None, require_evidence=True,
                        maximal=False, limit=None):
    """
    Enumerate finite partitions consistent with must/cannot-link constraints.

    :param records: mapping ``record_id -> CPE``, iterable of pairs, or
        iterable of CPE names (the CPE string becomes the record id).
    :param must_merge: iterable of record-id pairs that must share a block.
    :param cannot_merge: iterable of record-id pairs that must not share a
        block.
    :param match_evidence: optional predicate ``(left_cpe, right_cpe) -> bool``;
        defaults to :func:`cpe_match_evidence`.
    :param require_evidence: when True (the default), every non-singleton block
        must be connected by CPE evidence or a manual must-link.  Set it to
        False only when the caller deliberately wants purely constraint-based
        partitions.
    :param maximal: when True, discard partitions where two blocks could still
        be merged without violating cannot-link constraints and with CPE
        evidence bridging them.  This is useful for "largest defensible
        grouping" but it is not a transitive closure.
    :param limit: optional maximum number of feasible partitions.  Exceeding
        it raises :class:`PartitionLimitError` instead of silently truncating.
    :returns: list of partitions; each partition is a list of blocks and each
        block is a frozenset of record ids.
    :rtype: list
    """

    record_map = _normalise_records(records)
    record_ids = list(record_map.keys())
    record_set = set(record_ids)
    must_edges = _normalise_edges(must_merge)
    cannot_edges = _normalise_edges(cannot_merge)
    matcher = match_evidence or cpe_match_evidence

    for edge in must_edges + cannot_edges:
        for record_id in edge:
            if record_id not in record_set:
                raise PartitionError(
                    "constraint references unknown record: {0}".format(
                        record_id))

    must_set = set(must_edges)
    for edge in cannot_edges:
        if edge in must_set:
            raise ConstraintConflictError(
                "records are both must-merge and cannot-merge: {0}".format(
                    sorted(edge)))

    components = _components(record_ids, must_edges)
    component_of = {}
    for component in components:
        for record_id in component:
            component_of[record_id] = component

    for edge in cannot_edges:
        left, right = tuple(edge)
        if component_of[left] is component_of[right]:
            raise ConstraintConflictError(
                "must-merge closure merges a cannot-merge pair: {0}".format(
                    sorted(edge)))

    evidence_edges = set()
    if require_evidence or maximal or match_evidence is not None:
        for left_index, left in enumerate(record_ids):
            for right in record_ids[left_index + 1:]:
                try:
                    matches = bool(matcher(record_map[left], record_map[right]))
                except Exception as error:
                    raise PartitionError(
                        "CPE match evidence failed for {0} and {1}: {2}".format(
                            left, right, error))
                if matches:
                    evidence_edges.add(frozenset((left, right)))

    if limit is not None and limit < 0:
        raise PartitionError("limit must be non-negative")

    partitions = []
    for raw_partition in _restricted_growth_partitions(
            components, cannot_edges):
        partition = [frozenset(block) for block in raw_partition]
        partition.sort(key=lambda block: tuple(sorted(block)))

        if require_evidence:
            if not all(_block_is_evidence_connected(
                    tuple(sorted(block)), evidence_edges, must_edges)
                    for block in partition):
                continue

        if maximal and not _is_maximal(
                partition, evidence_edges, must_edges, cannot_edges):
            continue

        partitions.append(partition)
        if limit is not None and len(partitions) > limit:
            raise PartitionLimitError(
                "more than {0} feasible partitions".format(limit))

    partitions.sort(key=_partition_sort_key)
    return partitions


def _normalise_advisories(advisories):
    """Return advisory definitions as an ordered list of pairs."""

    if advisories is None:
        return []
    if hasattr(advisories, "items"):
        return list(advisories.items())
    return list(advisories)


def _advisory_match_map(advisories, records):
    """
    Build ``advisory_id -> set(record_id)``.

    An advisory definition can be a CPE criterion (string or CPE object), a
    callable taking a record CPE, or an explicit iterable of record ids.
    """

    record_ids = list(records.keys())
    result = OrderedDict()

    for advisory_id, definition in _normalise_advisories(advisories):
        covered = set()

        if callable(definition):
            for record_id in record_ids:
                if definition(records[record_id]):
                    covered.add(record_id)
        elif isinstance(definition, (str, bytes, CPE)):
            for record_id in record_ids:
                if cpe_covers(definition, records[record_id]):
                    covered.add(record_id)
        else:
            unknown = set(definition) - set(record_ids)
            if unknown:
                raise PartitionError(
                    "advisory {0} references unknown records: {1}".format(
                        advisory_id, sorted(unknown)))
            covered.update(definition)

        result[advisory_id] = covered

    return result


def _ordered(values):
    """Return a deterministic list for a set of advisory ids."""

    return sorted(values, key=lambda value: str(value))


def advisory_coverage(partitions, advisories, records):
    """
    Evaluate common and disputed advisory coverage for each feasible partition.

    :param partitions: result of :func:`feasible_partitions`.
    :param advisories: mapping ``advisory_id -> criterion``.  A criterion may
        be a CPE name/object, a predicate ``record_cpe -> bool``, or an
        explicit iterable of covered record ids.
    :param records: the same record mapping used for partition inference.
    :returns: one dictionary per partition with keys ``partition``, ``common``,
        ``disputed``, ``covered`` and ``blocks``.  At partition level an
        advisory is common when it has no partially-covered block (covering a
        whole block or no record in a block is fine), and disputed when it
        covers at least one but not all records in some block.  Each block
        entry has ``records``, ``common``, ``disputed`` and ``covered``.
    :rtype: list
    """

    record_map = _normalise_records(records)
    coverage = _advisory_match_map(advisories, record_map)
    results = []

    for partition in partitions:
        union = set()
        block_results = []
        advisory_state = dict(
            (advisory_id, {"covered": False, "partial": False})
            for advisory_id in coverage)

        for block in partition:
            block_set = set(block)
            for advisory_id, covered in coverage.items():
                block_covered = covered & block_set
                if block_covered:
                    advisory_state[advisory_id]["covered"] = True
                if block_covered and len(block_covered) != len(block_set):
                    advisory_state[advisory_id]["partial"] = True

            per_record = []
            for record_id in block_set:
                per_record.append(set(
                    advisory_id for advisory_id, covered in coverage.items()
                    if record_id in covered))

            if per_record:
                block_common = set.intersection(*per_record)
                block_union = set.union(*per_record)
            else:
                block_common = set()
                block_union = set()

            union.update(block_union)
            block_results.append({
                "records": sorted(block_set),
                "common": _ordered(block_common),
                "disputed": _ordered(block_union - block_common),
                "covered": _ordered(block_union),
            })

        common = set(
            advisory_id for advisory_id, state in advisory_state.items()
            if state["covered"] and not state["partial"])
        disputed = set(
            advisory_id for advisory_id, state in advisory_state.items()
            if state["partial"])

        results.append({
            "partition": [sorted(block) for block in partition],
            "common": _ordered(common),
            "disputed": _ordered(disputed),
            "covered": _ordered(union),
            "blocks": block_results,
        })

    return results


def coverage_consensus(coverage_results):
    """
    Summarise coverage common to every feasible partition.

    ``common`` contains advisories that are common in every partition.
    ``disputed`` contains advisories whose status depends on the partition
    (common in some but not all, or disputed in at least one).  Advisories
    that cover no record in any partition are omitted.
    """

    if not coverage_results:
        return {"common": [], "disputed": []}

    common = set(coverage_results[0]["common"])
    covered = set()
    for result in coverage_results:
        common.intersection_update(result["common"])
        covered.update(result["covered"])

    return {
        "common": _ordered(common),
        "disputed": _ordered(covered - common),
    }


def partition_analysis(records, advisories, must_merge=(), cannot_merge=(),
                       match_evidence=None, require_evidence=True,
                       maximal=False, limit=None):
    """Run partition inference and advisory coverage in one call."""

    partitions = feasible_partitions(
        records, must_merge=must_merge, cannot_merge=cannot_merge,
        match_evidence=match_evidence, require_evidence=require_evidence,
        maximal=maximal, limit=limit)
    coverage_results = advisory_coverage(partitions, advisories, records)
    return {
        "partitions": partitions,
        "coverage": coverage_results,
        "consensus": coverage_consensus(coverage_results),
    }


# Descriptive aliases for callers that use record-linkage terminology.
infer_partitions = feasible_partitions
partition_records = feasible_partitions
common_and_disputed_coverage = advisory_coverage
common_and_disputed_items = coverage_consensus


__all__ = [
    "ConstraintConflictError",
    "PartitionError",
    "PartitionLimitError",
    "advisory_coverage",
    "common_and_disputed_coverage",
    "common_and_disputed_items",
    "coverage_consensus",
    "cpe_covers",
    "cpe_match_evidence",
    "feasible_partitions",
    "infer_partitions",
    "partition_analysis",
    "partition_records",
]
