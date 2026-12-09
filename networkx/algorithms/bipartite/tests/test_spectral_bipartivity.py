import math
import tracemalloc

import pytest

pytest.importorskip("scipy")

import numpy as np

import networkx as nx
from networkx.algorithms.bipartite import spectral_bipartivity as sb

# Examples from Figure 1
# E. Estrada and J. A. Rodríguez-Velázquez, "Spectral measures of
# bipartivity in complex networks", PhysRev E 72, 046105 (2005)


class TestSpectralBipartivity:
    @staticmethod
    def _reference(G):
        A = nx.to_numpy_array(G, weight="weight", dtype=float)
        eigenvalues, eigenvectors = np.linalg.eigh(A)
        squared_vectors = eigenvectors * eigenvectors
        log_terms = np.full_like(squared_vectors, -np.inf, dtype=float)
        nonzero = squared_vectors > 0
        log_terms[nonzero] = np.log(squared_vectors[nonzero])
        log_plus = log_terms + eigenvalues
        log_minus = log_terms - eigenvalues
        node_log_ratios = np.array(
            [
                np.logaddexp.reduce(log_minus[i])
                - np.logaddexp.reduce(log_plus[i])
                for i in range(A.shape[0])
            ]
        )
        node_ratios = np.exp(np.minimum(node_log_ratios, 0.0))
        global_log_ratio = np.logaddexp.reduce(
            log_minus.ravel()
        ) - np.logaddexp.reduce(log_plus.ravel())
        global_ratio = np.exp(min(global_log_ratio, 0.0))
        node_values = {
            node: float((1.0 + ratio) / 2.0)
            for node, ratio in zip(G.nodes, node_ratios, strict=True)
        }
        return float((1.0 + global_ratio) / 2.0), node_values

    def test_large_weight_with_isolated_node(self):
        G = nx.Graph()
        G.add_weighted_edges_from(
            [(0, 1, 550), (1, 2, 550), (2, 0, 550)]
        )
        G.add_node(3)

        global_value = sb(G)
        node_values = sb(G, nodes=G.nodes)

        assert global_value == pytest.approx(0.5)
        assert node_values[0] == pytest.approx(0.5)
        assert node_values[1] == pytest.approx(0.5)
        assert node_values[2] == pytest.approx(0.5)
        assert node_values[3] == pytest.approx(1.0)
        assert math.isfinite(global_value)
        assert all(math.isfinite(value) for value in node_values.values())

    def test_matches_stable_reference_for_small_graphs(self):
        rng = np.random.default_rng(123)
        graphs = []

        triangle = nx.Graph()
        triangle.add_weighted_edges_from(
            [(0, 1, 550), (1, 2, 550), (2, 0, 550)]
        )
        triangle.add_node(3)
        graphs.append(triangle)

        random_graph = nx.gnp_random_graph(25, 0.25, seed=7)
        for _, _, data in random_graph.edges(data=True):
            data["weight"] = rng.uniform(0.1, 20.0)
        graphs.append(random_graph)

        for graph in graphs:
            expected_global, expected_nodes = self._reference(graph)
            actual_global = sb(graph)
            actual_nodes = sb(graph, nodes=graph.nodes)

            assert actual_global == pytest.approx(expected_global, abs=1e-10)
            for node in graph.nodes:
                assert actual_nodes[node] == pytest.approx(
                    expected_nodes[node], abs=1e-10
                )

    def test_weighted_bipartite_and_non_bipartite_components(self):
        G = nx.disjoint_union(nx.path_graph(4), nx.cycle_graph(5))
        weights = [2.5, 0.75, 4.0, 5.5, 1.25, 3.0, 4.75, 2.0]
        for edge, weight in zip(G.edges, weights, strict=True):
            G.edges[edge]["weight"] = weight

        expected_global, expected_nodes = self._reference(G)
        actual_global = sb(G)
        actual_nodes = sb(G, nodes=G.nodes)

        assert actual_global == pytest.approx(expected_global, abs=1e-10)
        for node in G.nodes:
            assert actual_nodes[node] == pytest.approx(
                expected_nodes[node], abs=1e-10
            )

    def test_sparse_graph_memory_and_finite_values(self):
        rng = np.random.default_rng(456)
        G = nx.gnm_random_graph(850, 1200, seed=789)
        for _, _, data in G.edges(data=True):
            data["weight"] = rng.uniform(0.1, 10.0)

        sb(G)
        sb(G, nodes=G.nodes)
        tracemalloc.start()
        global_value = sb(G)
        node_values = sb(G, nodes=G.nodes)
        _, peak_memory = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        assert math.isfinite(global_value)
        assert len(node_values) == G.number_of_nodes()
        assert all(math.isfinite(value) for value in node_values.values())
        assert peak_memory < 8 * 2**20

    def test_star_like(self):
        # star-like

        G = nx.star_graph(2)
        G.add_edge(1, 2)
        assert sb(G) == pytest.approx(0.843, abs=1e-3)

        G = nx.star_graph(3)
        G.add_edge(1, 2)
        assert sb(G) == pytest.approx(0.871, abs=1e-3)

        G = nx.star_graph(4)
        G.add_edge(1, 2)
        assert sb(G) == pytest.approx(0.890, abs=1e-3)

    def test_k23_like(self):
        # K2,3-like
        G = nx.complete_bipartite_graph(2, 3)
        G.add_edge(0, 1)
        assert sb(G) == pytest.approx(0.769, abs=1e-3)

        G = nx.complete_bipartite_graph(2, 3)
        G.add_edge(2, 4)
        assert sb(G) == pytest.approx(0.829, abs=1e-3)

        G = nx.complete_bipartite_graph(2, 3)
        G.add_edge(2, 4)
        G.add_edge(3, 4)
        assert sb(G) == pytest.approx(0.731, abs=1e-3)

        G = nx.complete_bipartite_graph(2, 3)
        G.add_edge(0, 1)
        G.add_edge(2, 4)
        assert sb(G) == pytest.approx(0.692, abs=1e-3)

        G = nx.complete_bipartite_graph(2, 3)
        G.add_edge(2, 4)
        G.add_edge(3, 4)
        G.add_edge(0, 1)
        assert sb(G) == pytest.approx(0.645, abs=1e-3)

        G = nx.complete_bipartite_graph(2, 3)
        G.add_edge(2, 4)
        G.add_edge(3, 4)
        G.add_edge(2, 3)
        assert sb(G) == pytest.approx(0.645, abs=1e-3)

        G = nx.complete_bipartite_graph(2, 3)
        G.add_edge(2, 4)
        G.add_edge(3, 4)
        G.add_edge(2, 3)
        G.add_edge(0, 1)
        assert sb(G) == pytest.approx(0.597, abs=1e-3)

    def test_single_nodes(self):
        # single nodes
        G = nx.complete_bipartite_graph(2, 3)
        G.add_edge(2, 4)
        sbn = sb(G, nodes=[1, 2])
        assert sbn[1] == pytest.approx(0.85, abs=1e-2)
        assert sbn[2] == pytest.approx(0.77, abs=1e-2)

        G = nx.complete_bipartite_graph(2, 3)
        G.add_edge(0, 1)
        sbn = sb(G, nodes=[1, 2])
        assert sbn[1] == pytest.approx(0.73, abs=1e-2)
        assert sbn[2] == pytest.approx(0.82, abs=1e-2)
