"""
Pairwise CVSS priority across approved deployment contexts.

The safe relation is Pareto dominance over all contexts: ``A`` precedes ``B`` only when A's
environmental score is at least B's in every context and is strictly higher in at least one.
Context-local ties and reversals are retained as witnesses.  A separate majority graph is emitted
for diagnostics; it can contain cycles, while the all-context partial order cannot.

CVSS scores from different vector versions are never compared numerically.  A pair is marked
``version_incomparable`` as soon as one context contains different versions for the two alerts.
"""

from __future__ import print_function
from __future__ import unicode_literals

import argparse
import io
import json
import os
import sys

try:
    from collections import OrderedDict
except ImportError:  # pragma: no cover - Python 2 compatibility
    from ordereddict import OrderedDict

from .constants2 import ENVIRONMENTAL_METRICS as ENVIRONMENTAL_METRICS_2
from .constants3 import ENVIRONMENTAL_METRICS as ENVIRONMENTAL_METRICS_3
from .cvss2 import CVSS2
from .cvss3 import CVSS3
from .cvss4 import CVSS4
from .exceptions import CVSSError, PriorityMatrixError

ENVIRONMENTAL_METRICS_4 = [
    "CR",
    "IR",
    "AR",
    "MAV",
    "MAC",
    "MAT",
    "MPR",
    "MUI",
    "MVC",
    "MVI",
    "MVA",
    "MSC",
    "MSI",
    "MSA",
]

SCORE_NAMES = ("base", "temporal", "environmental")

__all__ = [
    "PriorityMatrixError",
    "PriorityResult",
    "load_priority_matrix",
    "main",
    "pairwise_partial_order",
    "pairwise_priority",
]


class _Cell(object):
    def __init__(self, alert, context, raw):
        self.alert = alert
        self.context = context
        self.raw = raw
        self.cvss = None
        self.vector = None
        self.environmental_vector = None
        self.version = None
        self.score = None
        self.metrics = {}
        self.error = None

        try:
            self.cvss = _coerce_cvss(raw)
            self.vector = self.cvss.vector
            self.version = _cvss_version(self.cvss)
            self.metrics = dict(self.cvss.metrics)
            self.environmental_vector = _environmental_vector(self.cvss)
        except (CVSSError, KeyError, TypeError, ValueError) as exc:
            self.raw = raw
            self.error = str(exc) or exc.__class__.__name__


class PriorityResult(object):
    """Result of :func:`pairwise_priority`, with JSON and Markdown renderers."""

    def __init__(self, data):
        self.data = data

    def to_dict(self):
        return self.data

    def to_json(self, indent=2, sort_keys=False):
        return json.dumps(self.data, indent=indent, sort_keys=sort_keys)

    def render_markdown(self):
        return _render_markdown(self.data)

    def __getitem__(self, key):
        return self.data[key]

    def __iter__(self):
        return iter(self.data)

    def __len__(self):
        return len(self.data)

    def get(self, key, default=None):
        return self.data.get(key, default)

    def keys(self):
        return self.data.keys()

    def items(self):
        return self.data.items()

    def values(self):
        return self.data.values()

    def __repr__(self):
        order = self.data["partial_order"]
        return "PriorityResult(edges={0}, ties={1}, reversals={2}, cycles={3})".format(
            len(order["edges"]),
            len(order["ties"]),
            len(order["reversals"]),
            len(self.data["majority"]["cycles"]),
        )


def pairwise_priority(matrix, alerts=None, contexts=None, score="environmental"):
    """
    Compute the pairwise priority relation for a CVSS matrix.

    Args:
        matrix (dict or str): A matrix mapping context names to ``{alert: vector}`` mappings,
            a mapping with a ``contexts`` key, or a path to such a JSON document.
        alerts (list): Optional alert order/selection.  Alerts are inferred from the matrix when
            omitted.
        contexts (list): Optional context order/selection.  All matrix contexts are used when
            omitted.
        score (str): ``environmental`` (default), ``temporal``, or ``base``.  For CVSS4 all three
            names select the single CVSS4 score, which already incorporates environmental metrics.

    Returns:
        PriorityResult: Pairwise decisions, safe partial-order edges, tie/reversal witnesses,
        version-incomparable pairs, and majority-graph cycle witnesses.

    Raises:
        PriorityMatrixError: if the matrix is malformed or a requested context is missing.
        ValueError: if score is unknown.
    """
    if score not in SCORE_NAMES:
        raise ValueError('Unknown score "{0}"; expected one of {1}'.format(score, SCORE_NAMES))

    document = _load_matrix(matrix)
    context_map, declared_alerts = _extract_contexts(document)
    context_names = _select_contexts(context_map, contexts)
    alert_names = _select_alerts(context_map, context_names, alerts, declared_alerts)

    cells = {}
    for context in context_names:
        for alert in alert_names:
            if alert in context_map[context]:
                cells[(context, alert)] = _Cell(alert, context, context_map[context][alert])

    for cell in cells.values():
        if cell.error is None:
            cell.score = _score_of(cell.cvss, score)

    pair_list = []
    for left_index, left in enumerate(alert_names):
        for right in alert_names[left_index + 1 :]:
            pair_list.append(_compare_pair(left, right, cells, context_names))

    partial_order = _partial_order(pair_list)
    majority = _majority_graph(pair_list, alert_names)
    context_rankings = _context_rankings(cells, alert_names, context_names)

    data = OrderedDict()
    data["schema_version"] = 1
    data["score"] = score
    data["contexts"] = list(context_names)
    data["alerts"] = list(alert_names)
    data["scores"] = _scores_by_alert(cells, alert_names, context_names)
    data["context_rankings"] = context_rankings
    data["pairs"] = pair_list
    data["partial_order"] = partial_order
    data["majority"] = majority
    data["explanation"] = _overall_explanation(partial_order, majority)
    return PriorityResult(data)


pairwise_partial_order = pairwise_priority


def load_priority_matrix(source):
    """Load a priority matrix from a JSON file path or return an already-loaded mapping."""
    if not isinstance(source, (str, bytes, os.PathLike)):
        return source
    if source == "-":
        return json.load(sys.stdin)
    with io.open(source, encoding="utf-8") as handle:
        return json.load(handle)


def _coerce_cvss(raw):
    if isinstance(raw, (CVSS2, CVSS3, CVSS4)):
        return raw
    if isinstance(raw, dict):
        if "vector" not in raw:
            raise PriorityMatrixError("Vector object must contain a 'vector' key")
        raw = raw["vector"]
    if not isinstance(raw, str):
        raise PriorityMatrixError("CVSS vector must be a string or CVSS object")
    if raw.startswith("CVSS:4."):
        return CVSS4(raw)
    if raw.startswith("CVSS:3."):
        return CVSS3(raw)
    return CVSS2(raw)


def _cvss_version(cvss):
    if isinstance(cvss, CVSS4):
        return "4.0"
    if isinstance(cvss, CVSS3):
        return "3.{0}".format(cvss.minor_version)
    return "2.0"


def _environmental_vector(cvss):
    if isinstance(cvss, CVSS4):
        return cvss.clean_vector()
    return cvss.environmental_vector()


def _score_of(cvss, score_name):
    if isinstance(cvss, CVSS4):
        value = cvss.base_score
    else:
        index = SCORE_NAMES.index(score_name)
        value = cvss.scores()[index]
    return float(value) if value is not None else None


def _load_matrix(matrix):
    document = load_priority_matrix(matrix)
    if not isinstance(document, dict):
        raise PriorityMatrixError("Priority matrix must be a JSON object")
    return document


def _extract_contexts(document):
    if "contexts" in document:
        raw_contexts = document["contexts"]
        declared_alerts = document.get("alerts")
    else:
        raw_contexts = document
        declared_alerts = None

    if isinstance(raw_contexts, list):
        context_map = OrderedDict()
        for item in raw_contexts:
            if not isinstance(item, dict) or "name" not in item:
                raise PriorityMatrixError("Each context entry must contain a name")
            name = str(item["name"])
            values = item.get("vectors", item.get("alerts", item.get("cases")))
            if not isinstance(values, dict):
                raise PriorityMatrixError(
                    'Context "{0}" must contain a vectors mapping'.format(name)
                )
            if name in context_map:
                raise PriorityMatrixError('Duplicate context "{0}"'.format(name))
            context_map[name] = _normalize_alerts(values)
    elif isinstance(raw_contexts, dict):
        context_map = OrderedDict()
        for name, values in raw_contexts.items():
            if not isinstance(values, dict):
                raise PriorityMatrixError(
                    'Context "{0}" must map alert names to vectors'.format(name)
                )
            context_map[str(name)] = _normalize_alerts(values)
    else:
        raise PriorityMatrixError("Priority matrix contexts must be an object or a list")

    if not context_map:
        raise PriorityMatrixError("Priority matrix must contain at least one context")
    return context_map, declared_alerts


def _normalize_alerts(values):
    normalized = OrderedDict()
    for alert, vector in values.items():
        alert = str(alert)
        if alert in normalized:
            raise PriorityMatrixError('Duplicate alert "{0}"'.format(alert))
        normalized[alert] = vector
    return normalized


def _select_contexts(context_map, requested):
    if requested is None:
        return list(context_map.keys())
    requested = [str(context) for context in requested]
    missing = [context for context in requested if context not in context_map]
    if missing:
        raise PriorityMatrixError("Unknown contexts: {0}".format(", ".join(missing)))
    if len(set(requested)) != len(requested):
        raise PriorityMatrixError("Duplicate contexts in selection")
    return requested


def _select_alerts(context_map, context_names, requested, declared):
    discovered = []
    for context in context_names:
        for alert in context_map[context].keys():
            alert = str(alert)
            if alert not in discovered:
                discovered.append(alert)

    if requested is not None:
        requested = [str(alert) for alert in requested]
        missing = [alert for alert in requested if alert not in discovered]
        if missing:
            raise PriorityMatrixError("Unknown alerts: {0}".format(", ".join(missing)))
        if len(set(requested)) != len(requested):
            raise PriorityMatrixError("Duplicate alerts in selection")
        return requested
    if declared is not None:
        ordered = [str(alert) for alert in declared]
        for alert in discovered:
            if alert not in ordered:
                ordered.append(alert)
        return ordered
    return discovered


def _compare_pair(left, right, cells, context_names):
    left_wins = []
    right_wins = []
    ties = []
    version_conflicts = []
    missing = []
    invalid = []
    no_score = []
    context_rows = []

    for context in context_names:
        left_cell = cells.get((context, left))
        right_cell = cells.get((context, right))
        row = OrderedDict()
        row["context"] = context

        if left_cell is None or right_cell is None:
            absent = []
            if left_cell is None:
                absent.append(left)
            if right_cell is None:
                absent.append(right)
            row["outcome"] = "missing"
            row["missing"] = absent
            missing.append(context)
            context_rows.append(row)
            continue

        row["left_vector"] = left_cell.vector
        row["right_vector"] = right_cell.vector
        if left_cell.error is not None or right_cell.error is not None:
            row["outcome"] = "invalid"
            row["left_error"] = left_cell.error
            row["right_error"] = right_cell.error
            invalid.append(context)
            context_rows.append(row)
            continue

        row["left_version"] = left_cell.version
        row["right_version"] = right_cell.version
        row["left_score"] = left_cell.score
        row["right_score"] = right_cell.score
        row["left_environmental_vector"] = left_cell.environmental_vector
        row["right_environmental_vector"] = right_cell.environmental_vector

        if left_cell.version != right_cell.version:
            row["outcome"] = "version_incomparable"
            version_conflicts.append(context)
            context_rows.append(row)
            continue

        shared, different = _environmental_overlap(left_cell, right_cell)
        row["shared_environmental_metrics"] = shared
        row["different_environmental_metrics"] = different

        if left_cell.score is None or right_cell.score is None:
            row["outcome"] = "no_environmental_score"
            no_score.append(context)
            context_rows.append(row)
            continue

        if left_cell.score > right_cell.score:
            row["outcome"] = "left_before"
            left_wins.append(context)
        elif left_cell.score < right_cell.score:
            row["outcome"] = "right_before"
            right_wins.append(context)
        else:
            row["outcome"] = "tie"
            ties.append(context)
        context_rows.append(row)

    if invalid:
        relation = "invalid"
    elif missing:
        relation = "incomplete"
    elif version_conflicts:
        relation = "version_incomparable"
    elif no_score:
        relation = "no_environmental_score"
    elif left_wins and right_wins:
        relation = "direction_reversal"
    elif left_wins:
        relation = "left_before"
    elif right_wins:
        relation = "right_before"
    else:
        relation = "tie"

    result = OrderedDict()
    result["left"] = left
    result["right"] = right
    result["relation"] = relation
    result["reason"] = _pair_reason(
        left,
        right,
        relation,
        len(context_names),
        left_wins,
        right_wins,
        version_conflicts,
        missing,
        invalid,
        no_score,
    )
    witnesses = OrderedDict()
    witnesses["left_before"] = left_wins
    witnesses["right_before"] = right_wins
    witnesses["ties"] = ties
    witnesses["version_conflicts"] = version_conflicts
    witnesses["missing"] = missing
    witnesses["invalid"] = invalid
    witnesses["no_environmental_score"] = no_score
    result["witnesses"] = witnesses
    result["contexts"] = context_rows
    return result


def _environmental_overlap(left_cell, right_cell):
    if left_cell.version == "2.0":
        keys = ENVIRONMENTAL_METRICS_2
    elif left_cell.version == "4.0":
        keys = ENVIRONMENTAL_METRICS_4
    else:
        keys = ENVIRONMENTAL_METRICS_3

    left_defined = _explicit_metrics(left_cell, keys)
    right_defined = _explicit_metrics(right_cell, keys)
    shared = []
    different = []
    for metric in keys:
        if metric in left_defined and metric in right_defined:
            if left_defined[metric] == right_defined[metric]:
                shared.append(metric)
            else:
                different.append(metric)
        elif metric in left_defined or metric in right_defined:
            different.append(metric)
    return shared, different


def _explicit_metrics(cell, keys):
    metrics = getattr(cell.cvss, "original_metrics", None)
    if metrics is None:
        metrics = cell.metrics
    return {metric: metrics.get(metric) for metric in keys if metric in metrics}


def _context_list(contexts):
    return ", ".join(contexts) if contexts else "none"


def _pair_reason(
    left,
    right,
    relation,
    context_count,
    left_wins,
    right_wins,
    version_conflicts,
    missing,
    invalid,
    no_score,
):
    if relation == "left_before":
        return "{0} is at least as high in all {1} contexts and higher in {2}.".format(
            left, context_count, _context_list(left_wins)
        )
    if relation == "right_before":
        return "{0} is at least as high in all {1} contexts and higher in {2}.".format(
            right, context_count, _context_list(right_wins)
        )
    if relation == "tie":
        return "{0} and {1} have equal scores in all {2} contexts.".format(
            left, right, context_count
        )
    if relation == "direction_reversal":
        return "No safe winner: {0} leads in {1}, while {2} leads in {3}.".format(
            left,
            _context_list(left_wins),
            right,
            _context_list(right_wins),
        )
    if relation == "version_incomparable":
        return "No numeric comparison: CVSS versions differ in {0}.".format(
            _context_list(version_conflicts)
        )
    if relation == "incomplete":
        return "No safe winner: one or both alerts are missing in {0}.".format(
            _context_list(missing)
        )
    if relation == "no_environmental_score":
        return "No environmental score is defined in {0}.".format(_context_list(no_score))
    return "Invalid CVSS input in {0}.".format(_context_list(invalid))


def _partial_order(pair_list):
    edges = []
    ties = []
    reversals = []
    version_incomparable = []
    incomplete = []
    invalid = []
    no_score = []

    for pair in pair_list:
        relation = pair["relation"]
        if relation == "left_before":
            edges.append(
                _edge(
                    pair["left"],
                    pair["right"],
                    pair["witnesses"]["left_before"],
                    pair["witnesses"]["ties"],
                )
            )
        elif relation == "right_before":
            edges.append(
                _edge(
                    pair["right"],
                    pair["left"],
                    pair["witnesses"]["right_before"],
                    pair["witnesses"]["ties"],
                )
            )
        elif relation == "tie":
            ties.append(_tie(pair["left"], pair["right"], pair["witnesses"]["ties"]))
        elif relation == "direction_reversal":
            reversals.append(
                OrderedDict(
                    [
                        ("left", pair["left"]),
                        ("right", pair["right"]),
                        ("left_before", pair["witnesses"]["left_before"]),
                        ("right_before", pair["witnesses"]["right_before"]),
                        ("ties", pair["witnesses"]["ties"]),
                    ]
                )
            )
        elif relation == "version_incomparable":
            version_incomparable.append(_pair_ref(pair, pair["witnesses"]["version_conflicts"]))
        elif relation == "incomplete":
            incomplete.append(_pair_ref(pair, pair["witnesses"]["missing"]))
        elif relation == "no_environmental_score":
            no_score.append(_pair_ref(pair, pair["witnesses"]["no_environmental_score"]))
        else:
            invalid.append(_pair_ref(pair, pair["witnesses"]["invalid"]))

    result = OrderedDict()
    result["edges"] = edges
    result["covering_edges"] = _transitive_reduction(edges)
    result["ties"] = ties
    result["reversals"] = reversals
    result["version_incomparable"] = version_incomparable
    result["incomplete"] = incomplete
    result["invalid"] = invalid
    result["no_environmental_score"] = no_score
    result["acyclic"] = not _find_cycles(_nodes_from_edges(edges), edges)
    return result


def _edge(source, target, winning_contexts, tie_contexts):
    return OrderedDict(
        [
            ("from", source),
            ("to", target),
            ("winning_contexts", winning_contexts),
            ("tie_contexts", tie_contexts),
        ]
    )


def _tie(left, right, contexts):
    return OrderedDict([("left", left), ("right", right), ("contexts", contexts)])


def _pair_ref(pair, contexts):
    return OrderedDict(
        [
            ("left", pair["left"]),
            ("right", pair["right"]),
            ("contexts", contexts),
        ]
    )


def _nodes_from_edges(edges):
    nodes = []
    for edge in edges:
        if edge["from"] not in nodes:
            nodes.append(edge["from"])
        if edge["to"] not in nodes:
            nodes.append(edge["to"])
    return nodes


def _transitive_reduction(edges):
    adjacency = {}
    for edge in edges:
        adjacency.setdefault(edge["from"], []).append(edge["to"])

    covering = []
    for edge in edges:
        if not _has_indirect_path(edge["from"], edge["to"], adjacency):
            covering.append(edge)
    return covering


def _has_indirect_path(start, target, adjacency):
    stack = [node for node in adjacency.get(start, []) if node != target]
    seen = set()
    while stack:
        node = stack.pop()
        if node == target:
            return True
        if node in seen:
            continue
        seen.add(node)
        stack.extend(adjacency.get(node, []))
    return False


def _majority_graph(pair_list, alert_names):
    edges = []
    for pair in pair_list:
        relation = pair["relation"]
        if relation in ("version_incomparable", "incomplete", "invalid", "no_environmental_score"):
            continue
        left_wins = pair["witnesses"]["left_before"]
        right_wins = pair["witnesses"]["right_before"]
        ties = pair["witnesses"]["ties"]
        if len(left_wins) > len(right_wins):
            winner, loser = pair["left"], pair["right"]
            wins, losses = left_wins, right_wins
        elif len(right_wins) > len(left_wins):
            winner, loser = pair["right"], pair["left"]
            wins, losses = right_wins, left_wins
        else:
            continue
        edges.append(
            OrderedDict(
                [
                    ("from", winner),
                    ("to", loser),
                    ("wins", len(wins)),
                    ("losses", len(losses)),
                    ("winning_contexts", wins),
                    ("losing_contexts", losses),
                    ("tie_contexts", ties),
                ]
            )
        )

    cycles = _find_cycles(alert_names, edges)
    result = OrderedDict()
    result["edges"] = edges
    result["cycles"] = cycles
    result["explanation"] = (
        "Majority edges are diagnostic only. A cycle means the contexts cannot be collapsed "
        "into one context-independent priority; no majority edge is promoted to the safe "
        "all-context partial order."
        if cycles
        else "The context-majority graph has no cycles."
    )
    return result


def _find_cycles(nodes, edges, limit=20):
    adjacency = {}
    edge_map = {}
    for edge in edges:
        adjacency.setdefault(edge["from"], []).append(edge["to"])
        edge_map[(edge["from"], edge["to"])] = edge

    node_index = {node: index for index, node in enumerate(nodes)}
    found = OrderedDict()

    def visit(start, current, path):
        for target in adjacency.get(current, []):
            if target == start and len(path) >= 2:
                cycle = _canonical_cycle(path, node_index)
                key = tuple(cycle)
                if key not in found and len(found) < limit:
                    found[key] = _cycle_witness(cycle, edge_map)
            elif target not in path and len(found) < limit:
                visit(start, target, path + [target])

    for node in nodes:
        visit(node, node, [node])
    return list(found.values())


def _canonical_cycle(path, node_index):
    indices = [node_index[node] for node in path]
    offset = indices.index(min(indices))
    return path[offset:] + path[:offset]


def _cycle_witness(cycle, edge_map):
    path = cycle + [cycle[0]]
    cycle_edges = []
    for index in range(len(path) - 1):
        edge = edge_map[(path[index], path[index + 1])]
        cycle_edges.append(
            OrderedDict(
                [
                    ("from", edge["from"]),
                    ("to", edge["to"]),
                    ("wins", edge["wins"]),
                    ("losses", edge["losses"]),
                    ("winning_contexts", edge["winning_contexts"]),
                    ("losing_contexts", edge["losing_contexts"]),
                ]
            )
        )
    return OrderedDict(
        [
            ("path", path),
            (
                "reason",
                "Majority cycle: each edge wins in more contexts than it loses; "
                "no alert is unambiguously first.",
            ),
            ("edges", cycle_edges),
        ]
    )


def _scores_by_alert(cells, alert_names, context_names):
    scores = OrderedDict()
    for alert in alert_names:
        scores[alert] = OrderedDict()
        for context in context_names:
            cell = cells.get((context, alert))
            if cell is None:
                scores[alert][context] = None
                continue
            scores[alert][context] = OrderedDict(
                [
                    ("score", cell.score),
                    ("version", cell.version),
                    ("vector", cell.vector),
                    ("environmental_vector", cell.environmental_vector),
                    ("error", cell.error),
                ]
            )
    return scores


def _context_rankings(cells, alert_names, context_names):
    rankings = OrderedDict()
    for context in context_names:
        by_version = OrderedDict()
        for alert in alert_names:
            cell = cells.get((context, alert))
            if cell is None or cell.error is not None or cell.score is None:
                continue
            by_version.setdefault(cell.version, []).append((alert, cell.score))

        version_groups = OrderedDict()
        for version in sorted(by_version):
            entries = sorted(by_version[version], key=lambda item: (-item[1], item[0]))
            ranked = []
            previous_score = None
            previous_rank = 0
            for index, entry in enumerate(entries, 1):
                alert, score = entry
                if score != previous_score:
                    previous_rank = index
                ranked.append(
                    OrderedDict([("alert", alert), ("score", score), ("rank", previous_rank)])
                )
                previous_score = score
            version_groups[version] = ranked
        rankings[context] = version_groups
    return rankings


def _overall_explanation(partial_order, majority):
    reversal_count = len(partial_order["reversals"])
    version_count = len(partial_order["version_incomparable"])
    cycle_count = len(majority["cycles"])
    return (
        "Safe edges require dominance in every usable context. "
        "Found {0} {1}, {2} {3}, {4} {5}, {6} {7}, and {8} {9}."
    ).format(
        len(partial_order["edges"]),
        _plural(len(partial_order["edges"]), "safe edge"),
        len(partial_order["ties"]),
        _plural(len(partial_order["ties"]), "all-context tie"),
        reversal_count,
        _plural(reversal_count, "direction reversal"),
        version_count,
        _plural(version_count, "version-incomparable pair"),
        cycle_count,
        _plural(cycle_count, "majority cycle"),
    )


def _plural(count, singular):
    return singular if count == 1 else singular + "s"


def _md(value):
    return str(value).replace("|", "\\|")


def _md_contexts(contexts):
    return ", ".join("`{0}`".format(context) for context in contexts) if contexts else "-"


def _render_markdown(data):
    pair_lookup = {(pair["left"], pair["right"]): pair for pair in data["pairs"]}
    lines = []
    lines.append("# CVSS pairwise priority")
    lines.append("")
    lines.append(
        "Score: `{0}`. Contexts: {1}.".format(data["score"], _md_contexts(data["contexts"]))
    )
    lines.append("")
    lines.append(data["explanation"])
    lines.append("")

    lines.append("## Pairwise decisions")
    lines.append("")
    lines.append("| Left | Right | Decision | Left leads | Right leads | Tied | Notes |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    for pair in data["pairs"]:
        witnesses = pair["witnesses"]
        notes = []
        if witnesses["version_conflicts"]:
            notes.append("version: " + _md_contexts(witnesses["version_conflicts"]))
        if witnesses["missing"]:
            notes.append("missing: " + _md_contexts(witnesses["missing"]))
        if witnesses["invalid"]:
            notes.append("invalid: " + _md_contexts(witnesses["invalid"]))
        if witnesses["no_environmental_score"]:
            notes.append("no score: " + _md_contexts(witnesses["no_environmental_score"]))
        lines.append(
            "| {0} | {1} | `{2}` | {3} | {4} | {5} | {6} |".format(
                _md(pair["left"]),
                _md(pair["right"]),
                pair["relation"],
                _md_contexts(witnesses["left_before"]),
                _md_contexts(witnesses["right_before"]),
                _md_contexts(witnesses["ties"]),
                "; ".join(notes) if notes else "-",
            )
        )
    lines.append("")

    lines.append("## Safe partial order")
    lines.append("")
    order = data["partial_order"]
    if not order["covering_edges"] and not order["ties"]:
        lines.append("No stable strict or tied edges.")
    for edge in order["covering_edges"]:
        lines.append(
            "- `{0}` before `{1}` (strict in {2})".format(
                edge["from"], edge["to"], _md_contexts(edge["winning_contexts"])
            )
        )
    for tie in order["ties"]:
        pair = pair_lookup.get((tie["left"], tie["right"]))
        lines.append(
            "- `{0}` = `{1}` (all contexts: {2})".format(
                tie["left"], tie["right"], _md_contexts(tie["contexts"])
            )
        )
        if pair is not None:
            for row in pair["contexts"]:
                if row.get("outcome") != "tie":
                    continue
                lines.append(
                    "  - `{0}`: {1} = {2}; shared: {3}; different: {4}".format(
                        row["context"],
                        row["left_score"],
                        row["right_score"],
                        _md_contexts(row.get("shared_environmental_metrics", [])).replace("`", ""),
                        _md_contexts(row.get("different_environmental_metrics", [])).replace(
                            "`", ""
                        ),
                    )
                )
    lines.append("")

    lines.append("## Conflict witnesses")
    lines.append("")
    if not order["reversals"] and not order["version_incomparable"] and not order["incomplete"]:
        lines.append("No direction reversals or version conflicts.")
    for item in order["reversals"]:
        pair = pair_lookup[(item["left"], item["right"])]
        outcomes = {row["context"]: row for row in pair["contexts"]}
        lines.append(
            "- Reversal `{0}` vs `{1}`: left leads in {2}; right leads in {3}; tied in {4}.".format(
                item["left"],
                item["right"],
                _scored_contexts(item["left_before"], outcomes, "left"),
                _scored_contexts(item["right_before"], outcomes, "right"),
                _scored_contexts(item["ties"], outcomes, "tie"),
            )
        )
    for item in order["version_incomparable"]:
        lines.append(
            "- Version-incomparable `{0}` vs `{1}` in {2}.".format(
                item["left"], item["right"], _md_contexts(item["contexts"])
            )
        )
    for item in order["incomplete"]:
        lines.append(
            "- Incomplete `{0}` vs `{1}` in {2}.".format(
                item["left"], item["right"], _md_contexts(item["contexts"])
            )
        )
    lines.append("")

    lines.append("## Context-majority diagnostic")
    lines.append("")
    lines.append(data["majority"]["explanation"])
    lines.append("")
    for edge in data["majority"]["edges"]:
        lines.append(
            "- `{0}` -> `{1}` ({2} wins, {3} losses)".format(
                edge["from"], edge["to"], edge["wins"], edge["losses"]
            )
        )
    for cycle in data["majority"]["cycles"]:
        lines.append("")
        lines.append("**Cycle witness:** " + " -> ".join("`{0}`".format(n) for n in cycle["path"]))
        for edge in cycle["edges"]:
            lines.append(
                "- `{0}` -> `{1}` wins {2}, loses {3}".format(
                    edge["from"], edge["to"], edge["wins"], edge["losses"]
                )
            )
    lines.append("")

    lines.append("## Context rankings")
    lines.append("")
    for context in data["contexts"]:
        lines.append("### `{0}`".format(context))
        lines.append("")
        groups = data["context_rankings"].get(context, {})
        if not groups:
            lines.append("No usable scores.")
            lines.append("")
            continue
        for version, entries in groups.items():
            lines.append("CVSS {0}:".format(version))
            lines.append("")
            for entry in entries:
                lines.append(
                    "- #{0} `{1}` = {2}".format(entry["rank"], entry["alert"], entry["score"])
                )
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _scored_contexts(contexts, outcomes, side):
    rendered = []
    for context in contexts:
        row = outcomes[context]
        if side == "left":
            rendered.append(
                "`{0}` ({1} > {2})".format(context, row["left_score"], row["right_score"])
            )
        elif side == "right":
            rendered.append(
                "`{0}` ({1} < {2})".format(context, row["left_score"], row["right_score"])
            )
        else:
            rendered.append(
                "`{0}` ({1} = {2})".format(context, row["left_score"], row["right_score"])
            )
    return ", ".join(rendered) if rendered else "-"


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Compute pairwise CVSS priority across deployment contexts."
    )
    parser.add_argument("matrix", help="JSON priority matrix, or - for stdin")
    parser.add_argument(
        "--alerts", nargs="+", help="Optional alert order/selection (default: matrix order)"
    )
    parser.add_argument(
        "--contexts", nargs="+", help="Optional context order/selection (default: all)"
    )
    parser.add_argument(
        "--score",
        choices=SCORE_NAMES,
        default="environmental",
        help="Score to compare (default: environmental)",
    )
    parser.add_argument("--json", action="store_true", help="Emit full JSON instead of Markdown")
    parser.add_argument("--output", help="Write output to a file instead of stdout")
    args = parser.parse_args(argv)

    try:
        result = pairwise_priority(
            args.matrix,
            alerts=args.alerts,
            contexts=args.contexts,
            score=args.score,
        )
    except (CVSSError, ValueError, IOError) as exc:
        parser.error(str(exc))
        return 2

    output = result.to_json() if args.json else result.render_markdown()
    if args.output:
        with io.open(args.output, "w", encoding="utf-8") as handle:
            handle.write(output)
            if not output.endswith("\n"):
                handle.write("\n")
    else:
        print(output, end="" if output.endswith("\n") else "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
