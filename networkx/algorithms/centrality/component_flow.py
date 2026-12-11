"""Component-aware current-flow betweenness centrality.

Current-flow betweenness is only defined inside a connected electrical
component.  These helpers keep each component's internal scale independent of
newly added disconnected devices while also exposing an explicit graph-wide
ranking coordinate.
"""

from time import perf_counter

import networkx as nx
from networkx.utils import not_implemented_for

__all__ = [
    "ComponentFlowCentralityCache",
    "ComponentFlowCentralityResult",
    "CurrentFlowBetweennessGroups",
    "component_current_flow_betweenness_centrality",
    "current_flow_betweenness_centrality_components",
]


def _node_sort_key(node):
    if isinstance(node, bool):
        return ("bool", 0, int(node))
    if isinstance(node, (int, float)):
        return ("number", 0, node)
    if isinstance(node, str):
        return ("str", 0, node)
    return (type(node).__name__, 1, repr(node))


def _component_sort_key(component):
    return min(_node_sort_key(node) for node in component)


def _group_signature(G, nodes, weight):
    """Return a hashable description of the electrical model in ``nodes``."""
    records = []
    for u, v, data in G.edges(nodes, data=True):
        conductance = 1.0 if weight is None else data.get(weight, 1.0)
        endpoint_key = tuple(sorted((_node_sort_key(u), _node_sort_key(v))))
        records.append((endpoint_key, repr(conductance)))
    return tuple(sorted(records))


def _evaluate_component(G, nodes, weight, dtype, solver):
    """Compute one component's raw and locally normalized contributions."""
    nodes = frozenset(nodes)
    ordered_nodes = tuple(sorted(nodes, key=_node_sort_key))
    signature = _group_signature(G, nodes, weight)
    size = len(ordered_nodes)

    if size == 1:
        raw = {ordered_nodes[0]: 0.0}
        return {
            "nodes": ordered_nodes,
            "signature": signature,
            "raw": raw,
            "local_scores": dict(raw),
            "status": "isolated",
            "denominator": 0,
            "pair_count_per_node": 0,
            "pair_count_total": 0,
        }

    if size == 2:
        raw = dict.fromkeys(ordered_nodes, 0.0)
        return {
            "nodes": ordered_nodes,
            "signature": signature,
            "raw": raw,
            "local_scores": dict(raw),
            "status": "pair_only",
            "denominator": 0,
            "pair_count_per_node": 0,
            "pair_count_total": 1,
        }

    component = G.subgraph(nodes)
    raw = nx.current_flow_betweenness_centrality(
        component,
        normalized=False,
        weight=weight,
        dtype=dtype,
        solver=solver,
    )
    denominator = (size - 1) * (size - 2)
    local_scores = {
        node: float(value) * 2.0 / denominator for node, value in raw.items()
    }
    return {
        "nodes": ordered_nodes,
        "signature": signature,
        "raw": {node: float(value) for node, value in raw.items()},
        "local_scores": local_scores,
        "status": "supported",
        "denominator": denominator,
        "pair_count_per_node": denominator // 2,
        "pair_count_total": size * (size - 1) // 2,
    }


class ComponentFlowCentralityResult(dict):
    """Mapping of nodes to component-local current-flow centrality values.

    The mapping itself uses component-local normalization when ``normalized``
    is true.  Metadata and ``global_scores`` describe the separate graph-wide
    comparison space.
    """

    def __init__(
        self,
        scores,
        *,
        groups,
        probability_space,
        global_scores=None,
        global_probability_space=None,
        raw_scores=None,
    ):
        super().__init__(scores)
        self.groups = tuple(groups)
        self.probability_space = dict(probability_space)
        self.global_scores = dict(global_scores or {})
        self.global_probability_space = dict(global_probability_space or {})
        self.raw_scores = dict(raw_scores or {})
        self.component_scores = {
            group["id"]: dict(group["scores"]) for group in self.groups
        }
        self.component_raw_scores = {
            group["id"]: dict(group.get("raw_scores", {})) for group in self.groups
        }
        self.component_of = {}
        self.component_status = {}
        for group in self.groups:
            for node in group["nodes"]:
                self.component_of[node] = group["id"]
                self.component_status[node] = group["status"]

    def ranked_nodes(self, scope="component", component=None):
        """Return ranked records for ``"component"`` or ``"global"`` scope.

        ``component`` optionally restricts component-scope ranking to one
        component id.  Ranks restart at one inside each component group.
        """
        if scope == "component":
            ranked = []
            for group in self.groups:
                if component is not None and group["id"] != component:
                    continue
                ordered = sorted(
                    group["scores"].items(),
                    key=lambda item: (-float(item[1]), _node_sort_key(item[0])),
                )
                ranked.extend(
                    {
                        "rank": rank,
                        "node": node,
                        "score": float(score),
                        "component_id": group["id"],
                        "status": group["status"],
                        "has_support": group["status"] == "supported",
                    }
                    for rank, (node, score) in enumerate(ordered, start=1)
                )
            return ranked

        if scope != "global":
            raise ValueError(f"Unknown ranking scope: {scope!r}")

        ordered = sorted(
            self.global_scores.items(),
            key=lambda item: (-float(item[1]), _node_sort_key(item[0])),
        )
        return [
            {
                "rank": rank,
                "node": node,
                "score": float(score),
                "component_id": self.component_of.get(node),
                "status": self.component_status.get(node),
                "has_support": self.component_status.get(node) == "supported",
            }
            for rank, (node, score) in enumerate(ordered, start=1)
        ]

    def as_report(self):
        """Return a JSON-friendly copy of scores and comparison metadata."""
        return {
            "scores": dict(self),
            "raw_scores": dict(self.raw_scores),
            "global_scores": dict(self.global_scores),
            "probability_space": dict(self.probability_space),
            "global_probability_space": dict(self.global_probability_space),
            "groups": [dict(group) for group in self.groups],
        }


def _build_result(G, evaluations, *, normalized, weight, solver):
    total_nodes = G.number_of_nodes()
    groups = []
    scores = {}
    raw_scores = {}

    for index, evaluation in enumerate(evaluations):
        component_id = f"component-{index}"
        raw = evaluation["raw"]
        selected = evaluation["local_scores"] if normalized else raw
        if normalized and evaluation["status"] != "supported":
            score_space = "no_betweenness_pair_space"
        elif normalized:
            score_space = "component_local_normalized"
        else:
            score_space = "component_raw"
        group = {
            "id": component_id,
            "nodes": list(evaluation["nodes"]),
            "size": len(evaluation["nodes"]),
            "status": evaluation["status"],
            "score_space": score_space,
            "weight": weight,
            "solver": solver,
            "denominator": evaluation["denominator"],
            "pair_count_per_node": evaluation["pair_count_per_node"],
            "pair_count_total": evaluation["pair_count_total"],
            "scores": {node: float(value) for node, value in selected.items()},
            "raw_scores": {node: float(value) for node, value in raw.items()},
        }
        groups.append(group)
        scores.update(group["scores"])
        raw_scores.update(group["raw_scores"])

    if normalized:
        probability_space = {
            "kind": "component_local_normalized",
            "comparable_scope": "connected_component",
            "cross_component_comparable": False,
            "normalization": "2 / ((component_size - 1) * (component_size - 2))",
            "components": [
                {
                    "id": group["id"],
                    "size": group["size"],
                    "status": group["status"],
                    "denominator": group["denominator"],
                    "pair_count_per_node": group["pair_count_per_node"],
                }
                for group in groups
            ],
        }
    else:
        probability_space = {
            "kind": "component_raw_current_flow",
            "comparable_scope": "connected_component",
            "cross_component_comparable": False,
            "components": [
                {
                    "id": group["id"],
                    "size": group["size"],
                    "status": group["status"],
                }
                for group in groups
            ],
        }

    if total_nodes >= 3:
        denominator = (total_nodes - 1) * (total_nodes - 2)
        global_factor = 2.0 / denominator
        global_scores = {
            node: float(value) * global_factor for node, value in raw_scores.items()
        }
        global_probability_space = {
            "kind": "graph_wide_nominal_normalized",
            "comparable_scope": "whole_graph",
            "cross_component_comparable": True,
            "node_count": total_nodes,
            "normalization": "2 / ((graph_size - 1) * (graph_size - 2))",
            "denominator": denominator,
            "pair_count_per_node": denominator // 2,
            "actual_pair_count": sum(
                group["pair_count_total"] for group in groups
            ),
            "nominal_pair_count": total_nodes * (total_nodes - 1) // 2,
            "support_note": (
                "Pairs in different components have no electrical path and "
                "contribute zero; this coordinate includes those nominal pairs."
            ),
        }
    else:
        global_scores = {node: 0.0 for node in G}
        global_probability_space = {
            "kind": "undefined",
            "reason": (
                "A current-flow betweenness probability space requires at "
                "least three nodes."
            ),
            "node_count": total_nodes,
            "denominator": 0,
            "pair_count_per_node": 0,
        }

    return ComponentFlowCentralityResult(
        scores,
        groups=groups,
        probability_space=probability_space,
        global_scores=global_scores,
        global_probability_space=global_probability_space,
        raw_scores=raw_scores,
    )


@not_implemented_for("directed")
@nx._dispatchable(edge_attrs="weight")
def component_current_flow_betweenness_centrality(
    G, normalized=True, weight=None, dtype=float, solver="lu"
):
    """Compute current-flow betweenness separately for every component.

    The returned mapping contains component-local normalized values.  Adding
    another disconnected component therefore does not change values already
    computed for an existing component.  The result also contains a graph-wide
    normalized coordinate in ``global_scores`` and metadata identifying the
    actual probability space used by each ranking.

    Nodes in one-node components are reported as ``isolated``.  Two-node
    components have an electrical pair but no pair of other nodes for node
    betweenness and are reported as ``pair_only``; both receive zero scores.

    Parameters
    ----------
    G : Graph
        An undirected graph.

    normalized : bool, optional (default=True)
        If True, use each component's own ``(n-1)(n-2)`` normalization.  If
        False, return the unnormalized current-flow contributions.

    weight : string or None, optional (default=None)
        Edge attribute used as conductance.  ``None`` uses unit conductance.

    dtype : data type, optional (default=float)
        Numerical dtype passed to the sparse Laplacian solver.

    solver : {"lu", "full", "cg"}, optional (default="lu")
        Solver used by the current-flow matrix helper.

    Returns
    -------
    ComponentFlowCentralityResult
        A dict mapping every node to its component-local score.  Metadata and
        ``global_scores`` describe the comparison spaces.  ``groups`` records
        each component's size, support status and pair-count coverage.

    See Also
    --------
    current_flow_betweenness_centrality
    ComponentFlowCentralityCache
    """
    components = sorted(
        (frozenset(component) for component in nx.connected_components(G)),
        key=_component_sort_key,
    )
    evaluations = [
        _evaluate_component(G, component, weight, dtype, solver)
        for component in components
    ]
    return _build_result(
        G,
        evaluations,
        normalized=normalized,
        weight=weight,
        solver=solver,
    )


current_flow_betweenness_centrality_components = (
    component_current_flow_betweenness_centrality
)


class ComponentFlowCentralityCache:
    """Cache component results and recompute only changed component groups.

    The cache keeps a reference to ``G`` and observes mutations through
    :meth:`update` (or the convenience ``add_*`` methods).  Unchanged
    components retain their previous values and solver work.  A bridge or
    weight change in one component therefore only invalidates that component
    group.
    """

    def __init__(
        self, G, *, weight=None, dtype=float, solver="lu", normalized=True
    ):
        if G.is_directed():
            raise nx.NetworkXNotImplemented(
                "Component current-flow centrality is not implemented for "
                "directed graphs."
            )
        self._G = G
        self._weight = weight
        self._dtype = dtype
        self._solver = solver
        self._normalized = normalized
        self._states = {}
        self._result = None
        self.last_update_info = {}

    @property
    def graph(self):
        return self._G

    @property
    def result(self):
        if self._result is None:
            self.compute()
        return self._result

    def compute(self):
        """Clear cached component states and compute the complete graph."""
        self._states.clear()
        return self._update(force=True)

    def update(self):
        """Recompute component groups whose topology or weight changed."""
        return self._update(force=False)

    def refresh(self):
        """Alias for :meth:`update`."""
        return self.update()

    def update_groups(self, groups):
        """Force recomputation of the components intersecting ``groups``."""
        forced_groups = {frozenset(group) for group in groups}
        return self._update(force=False, forced_groups=forced_groups)

    def invalidate(self):
        """Drop all cached component results and recompute."""
        self._states.clear()
        return self.compute()

    def add_nodes(self, nodes):
        """Add nodes to the graph and update the result."""
        self._G.add_nodes_from(nodes)
        return self.update()

    def add_edges(self, edges):
        """Add edges to the graph and update the result."""
        self._G.add_edges_from(edges)
        return self.update()

    def _update(self, *, force, forced_groups=None):
        started = perf_counter()
        components = sorted(
            (frozenset(component) for component in nx.connected_components(self._G)),
            key=_component_sort_key,
        )
        current_components = set(components)

        for key in list(self._states):
            if key not in current_components:
                del self._states[key]

        forced_groups = forced_groups or set()
        recomputed_nodes = 0
        skipped_nodes = 0
        recomputed_components = []
        skipped_components = []

        for component in components:
            signature = _group_signature(self._G, component, self._weight)
            state = self._states.get(component)
            forced = any(component & group for group in forced_groups)
            changed = (
                force
                or forced
                or state is None
                or state["signature"] != signature
            )
            if changed:
                evaluation = _evaluate_component(
                    self._G,
                    component,
                    self._weight,
                    self._dtype,
                    self._solver,
                )
                self._states[component] = {
                    "signature": signature,
                    "evaluation": evaluation,
                }
                recomputed_nodes += len(component)
                recomputed_components.append(len(component))
            else:
                skipped_nodes += len(component)
                skipped_components.append(len(component))

        evaluations = [
            self._states[component]["evaluation"] for component in components
        ]
        self._result = _build_result(
            self._G,
            evaluations,
            normalized=self._normalized,
            weight=self._weight,
            solver=self._solver,
        )
        self.last_update_info = {
            "elapsed_seconds": perf_counter() - started,
            "recomputed_component_sizes": recomputed_components,
            "skipped_component_sizes": skipped_components,
            "recomputed_node_count": recomputed_nodes,
            "skipped_node_count": skipped_nodes,
        }
        return self._result


CurrentFlowBetweennessGroups = ComponentFlowCentralityCache
