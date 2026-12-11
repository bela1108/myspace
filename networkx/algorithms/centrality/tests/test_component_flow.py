import pytest

import networkx as nx

np = pytest.importorskip("numpy")
pytest.importorskip("scipy")

from networkx.algorithms.centrality.component_flow import (
    ComponentFlowCentralityCache,
)


@pytest.fixture
def multi_component_graph():
    G = nx.disjoint_union(nx.cycle_graph(11), nx.path_graph(31))
    G.add_node(42)
    return G


def test_component_scores_match_independent_recomputation(
    multi_component_graph,
):
    result = nx.component_current_flow_betweenness_centrality(
        multi_component_graph, solver="lu"
    )

    ring = multi_component_graph.subgraph(range(11))
    chain = multi_component_graph.subgraph(range(11, 42))
    expected_ring = nx.current_flow_betweenness_centrality(ring, solver="lu")
    expected_chain = nx.current_flow_betweenness_centrality(chain, solver="lu")

    assert len(result) == 43
    for node in ring:
        assert result[node] == pytest.approx(expected_ring[node], abs=1e-12)
    for node in chain:
        assert result[node] == pytest.approx(expected_chain[node], abs=1e-12)

    assert result[42] == 0.0
    assert result.component_of[42] == "component-2"

    groups = {group["id"]: group for group in result.groups}
    assert groups["component-0"]["status"] == "supported"
    assert groups["component-0"]["size"] == 11
    assert groups["component-0"]["denominator"] == 90
    assert groups["component-0"]["pair_count_per_node"] == 45
    assert groups["component-1"]["denominator"] == 870
    assert groups["component-1"]["pair_count_per_node"] == 435
    assert groups["component-2"]["status"] == "isolated"

    space = result.probability_space
    assert space["kind"] == "component_local_normalized"
    assert space["cross_component_comparable"] is False
    assert result.global_probability_space["denominator"] == 42 * 41
    assert result.global_scores[0] == pytest.approx(2 * 15.0 / (42 * 41))


def test_raw_component_values_match_unnormalized_reference(
    multi_component_graph,
):
    result = nx.component_current_flow_betweenness_centrality(
        multi_component_graph, normalized=False, solver="lu"
    )
    chain = multi_component_graph.subgraph(range(11, 42))
    expected = nx.current_flow_betweenness_centrality(
        chain, normalized=False, solver="lu"
    )
    for node, value in expected.items():
        assert result[node] == pytest.approx(value, abs=1e-10)
    assert result.probability_space["kind"] == "component_raw_current_flow"


def test_adding_independent_component_preserves_old_values():
    G = nx.disjoint_union(nx.cycle_graph(5), nx.path_graph(4))
    first = nx.component_current_flow_betweenness_centrality(G, solver="lu")
    old_values = dict(first)
    old_global = dict(first.global_scores)

    G.add_edges_from([(100, 101), (101, 102)])
    G.add_node(200)
    second = nx.component_current_flow_betweenness_centrality(G, solver="lu")

    for node, value in old_values.items():
        assert second[node] == pytest.approx(value, abs=1e-14)

    assert len(second.groups) == 4
    assert second.groups[-1]["status"] == "isolated"
    assert any(
        group["status"] == "supported" and group["size"] == 3
        for group in second.groups
    )
    assert second.global_scores[0] != pytest.approx(old_global[0])


def test_global_ranking_uses_explicit_common_space():
    G = nx.disjoint_union(nx.path_graph(3), nx.path_graph(4))
    result = nx.component_current_flow_betweenness_centrality(G, solver="lu")

    assert result[1] == pytest.approx(1.0)
    assert result[4] == pytest.approx(2.0 / 3.0)

    assert result.global_scores[1] == pytest.approx(1.0 / 15.0)
    assert result.global_scores[4] == pytest.approx(2.0 / 15.0)
    assert result.global_probability_space["node_count"] == 7
    assert result.global_probability_space["denominator"] == 6 * 5

    global_ranking = result.ranked_nodes("global")
    assert global_ranking[0]["node"] in {4, 5}
    assert global_ranking[0]["score"] == pytest.approx(2.0 / 15.0)

    component_ranking = result.ranked_nodes("component")
    first_group = [
        row
        for row in component_ranking
        if row["component_id"] == "component-0"
    ]
    assert [row["node"] for row in first_group] == [1, 0, 2]
    assert [row["rank"] for row in first_group] == [1, 2, 3]


def test_isolated_and_pair_only_components_are_separated():
    G = nx.Graph([(0, 1), (2, 3)])
    G.add_node(4)

    result = nx.component_current_flow_betweenness_centrality(G, solver="lu")
    assert all(value == 0.0 for value in result.values())

    statuses = [group["status"] for group in result.groups]
    assert statuses.count("pair_only") == 2
    assert statuses.count("isolated") == 1

    with pytest.raises(nx.NetworkXError, match="Graph not connected"):
        nx.current_flow_betweenness_centrality(G, solver="lu")


def test_legacy_entry_point_delegates_when_a_component_has_support():
    G = nx.path_graph(3)
    G.add_node(10)

    result = nx.current_flow_betweenness_centrality(G, solver="lu")
    expected = nx.current_flow_betweenness_centrality(
        G.subgraph(range(3)), solver="lu"
    )

    assert isinstance(result, nx.ComponentFlowCentralityResult)
    for node, value in expected.items():
        assert result[node] == pytest.approx(value, abs=1e-12)
    assert result[10] == 0.0


def test_cache_recomputes_only_changed_component_group():
    G = nx.disjoint_union(nx.cycle_graph(170), nx.path_graph(31))
    for _, _, data in G.edges(data=True):
        data["w"] = 1.0

    cache = ComponentFlowCentralityCache(G, weight="w", solver="lu")
    first = cache.compute()
    ring_before = {node: first[node] for node in range(170)}

    assert cache.last_update_info["recomputed_component_sizes"] == [170, 31]

    G[185][186]["w"] = 2.0
    updated = cache.update()
    info = cache.last_update_info

    assert info["recomputed_component_sizes"] == [31]
    assert info["skipped_component_sizes"] == [170]
    assert info["recomputed_node_count"] == 31
    assert info["skipped_node_count"] == 170
    for node, value in ring_before.items():
        assert updated[node] == pytest.approx(value, abs=1e-14)

    chain = G.subgraph(range(170, 201))
    expected_chain = nx.current_flow_betweenness_centrality(
        chain, weight="w", solver="lu"
    )
    ring = G.subgraph(range(170))
    expected_ring = nx.current_flow_betweenness_centrality(
        ring, weight="w", solver="lu"
    )
    for node, value in expected_chain.items():
        assert updated[node] == pytest.approx(value, abs=1e-10)
    for node, value in expected_ring.items():
        assert updated[node] == pytest.approx(value, abs=1e-10)

    G.add_node(500)
    after_new_isolate = cache.update()
    assert after_new_isolate[500] == 0.0
    assert cache.last_update_info["recomputed_node_count"] == 1
    for node in range(201):
        assert after_new_isolate[node] == pytest.approx(updated[node], abs=1e-14)


def test_public_aliases_are_exported():
    assert (
        nx.component_current_flow_betweenness_centrality
        is nx.current_flow_betweenness_centrality_components
    )
    assert nx.ComponentFlowCentralityCache is nx.CurrentFlowBetweennessGroups
    assert hasattr(nx, "ComponentFlowCentralityResult")


def test_cache_rejects_directed_graph():
    with pytest.raises(nx.NetworkXNotImplemented):
        ComponentFlowCentralityCache(nx.DiGraph([(0, 1)]))
