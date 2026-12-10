import random
import time

import pytest

import networkx as nx
from networkx.algorithms.link_analysis.pagerank_alg import (
    _pagerank_numpy,
    _pagerank_python,
    _pagerank_scipy,
)
from networkx.classes.tests import dispatch_interface

np = pytest.importorskip("numpy")
pytest.importorskip("scipy")

# Example from
# A. Langville and C. Meyer, "A survey of eigenvector methods of web
# information retrieval."  http://citeseer.ist.psu.edu/713792.html


class TestPageRank:
    @classmethod
    def setup_class(cls):
        G = nx.DiGraph()
        edges = [
            (1, 2),
            (1, 3),
            # 2 is a dangling node
            (3, 1),
            (3, 2),
            (3, 5),
            (4, 5),
            (4, 6),
            (5, 4),
            (5, 6),
            (6, 4),
        ]
        G.add_edges_from(edges)
        cls.G = G
        cls.G.pagerank = dict(
            zip(
                sorted(G),
                [
                    0.03721197,
                    0.05395735,
                    0.04150565,
                    0.37508082,
                    0.20599833,
                    0.28624589,
                ],
            )
        )
        cls.dangling_node_index = 1
        cls.dangling_edges = {1: 2, 2: 3, 3: 0, 4: 0, 5: 0, 6: 0}
        cls.G.dangling_pagerank = dict(
            zip(
                sorted(G),
                [0.10844518, 0.18618601, 0.0710892, 0.2683668, 0.15919783, 0.20671497],
            )
        )

    @pytest.mark.parametrize("alg", (nx.pagerank, _pagerank_python))
    def test_pagerank(self, alg):
        G = self.G
        p = alg(G, alpha=0.9, tol=1.0e-08)
        for n in G:
            assert p[n] == pytest.approx(G.pagerank[n], abs=1e-4)

        nstart = {n: random.random() for n in G}
        p = alg(G, alpha=0.9, tol=1.0e-08, nstart=nstart)
        for n in G:
            assert p[n] == pytest.approx(G.pagerank[n], abs=1e-4)

    @pytest.mark.parametrize("alg", (nx.pagerank, _pagerank_python))
    def test_pagerank_max_iter(self, alg):
        with pytest.raises(nx.PowerIterationFailedConvergence):
            alg(self.G, max_iter=0)

    def test_numpy_pagerank(self):
        G = self.G
        p = _pagerank_numpy(G, alpha=0.9)
        for n in G:
            assert p[n] == pytest.approx(G.pagerank[n], abs=1e-4)

    def test_google_matrix(self):
        G = self.G
        M = nx.google_matrix(G, alpha=0.9, nodelist=sorted(G))
        _, ev = np.linalg.eig(M.T)
        p = ev[:, 0] / ev[:, 0].sum()
        for a, b in zip(p, self.G.pagerank.values()):
            assert a == pytest.approx(b, abs=1e-7)

    @pytest.mark.parametrize("alg", (nx.pagerank, _pagerank_python, _pagerank_numpy))
    def test_personalization(self, alg):
        G = nx.complete_graph(4)
        personalize = {0: 1, 1: 1, 2: 4, 3: 4}
        answer = {
            0: 0.23246732615667579,
            1: 0.23246732615667579,
            2: 0.267532673843324,
            3: 0.2675326738433241,
        }
        p = alg(G, alpha=0.85, personalization=personalize)
        for n in G:
            assert p[n] == pytest.approx(answer[n], abs=1e-4)

    @pytest.mark.parametrize("alg", (nx.pagerank, _pagerank_python, nx.google_matrix))
    def test_zero_personalization_vector(self, alg):
        G = nx.complete_graph(4)
        personalize = {0: 0, 1: 0, 2: 0, 3: 0}
        pytest.raises(ZeroDivisionError, alg, G, personalization=personalize)

    @pytest.mark.parametrize("alg", (nx.pagerank, _pagerank_python))
    def test_one_nonzero_personalization_value(self, alg):
        G = nx.complete_graph(4)
        personalize = {0: 0, 1: 0, 2: 0, 3: 1}
        answer = {
            0: 0.22077931820379187,
            1: 0.22077931820379187,
            2: 0.22077931820379187,
            3: 0.3376620453886241,
        }
        p = alg(G, alpha=0.85, personalization=personalize)
        for n in G:
            assert p[n] == pytest.approx(answer[n], abs=1e-4)

    @pytest.mark.parametrize("alg", (nx.pagerank, _pagerank_python))
    def test_incomplete_personalization(self, alg):
        G = nx.complete_graph(4)
        personalize = {3: 1}
        answer = {
            0: 0.22077931820379187,
            1: 0.22077931820379187,
            2: 0.22077931820379187,
            3: 0.3376620453886241,
        }
        p = alg(G, alpha=0.85, personalization=personalize)
        for n in G:
            assert p[n] == pytest.approx(answer[n], abs=1e-4)

    def test_dangling_matrix(self):
        """
        Tests that the google_matrix doesn't change except for the dangling
        nodes.
        """
        G = self.G
        dangling = self.dangling_edges
        dangling_sum = sum(dangling.values())
        M1 = nx.google_matrix(G, personalization=dangling)
        M2 = nx.google_matrix(G, personalization=dangling, dangling=dangling)
        for i in range(len(G)):
            for j in range(len(G)):
                if i == self.dangling_node_index and (j + 1) in dangling:
                    assert M2[i, j] == pytest.approx(
                        dangling[j + 1] / dangling_sum, abs=1e-4
                    )
                else:
                    assert M2[i, j] == pytest.approx(M1[i, j], abs=1e-4)

    @pytest.mark.parametrize("alg", (nx.pagerank, _pagerank_python, _pagerank_numpy))
    def test_dangling_pagerank(self, alg):
        pr = alg(self.G, dangling=self.dangling_edges)
        for n in self.G:
            assert pr[n] == pytest.approx(self.G.dangling_pagerank[n], abs=1e-4)

    def test_empty(self):
        G = nx.Graph()
        assert nx.pagerank(G) == {}
        assert _pagerank_python(G) == {}
        assert _pagerank_numpy(G) == {}
        assert nx.google_matrix(G).shape == (0, 0)

    @pytest.mark.parametrize("alg", (nx.pagerank, _pagerank_python))
    def test_multigraph(self, alg):
        G = nx.MultiGraph()
        G.add_edges_from([(1, 2), (1, 2), (1, 2), (2, 3), (2, 3), ("3", 3), ("3", 3)])
        answer = {
            1: 0.21066048614468322,
            2: 0.3395308825985378,
            3: 0.28933951385531687,
            "3": 0.16046911740146227,
        }
        p = alg(G)
        for n in G:
            assert p[n] == pytest.approx(answer[n], abs=1e-4)


class TestPageRankScipy(TestPageRank):
    def test_scipy_pagerank(self):
        G = self.G
        p = _pagerank_scipy(G, alpha=0.9, tol=1.0e-08)
        for n in G:
            assert p[n] == pytest.approx(G.pagerank[n], abs=1e-4)
        personalize = {n: random.random() for n in G}
        p = _pagerank_scipy(G, alpha=0.9, tol=1.0e-08, personalization=personalize)

        nstart = {n: random.random() for n in G}
        p = _pagerank_scipy(G, alpha=0.9, tol=1.0e-08, nstart=nstart)
        for n in G:
            assert p[n] == pytest.approx(G.pagerank[n], abs=1e-4)

    def test_scipy_pagerank_max_iter(self):
        with pytest.raises(nx.PowerIterationFailedConvergence):
            _pagerank_scipy(self.G, max_iter=0)

    def test_dangling_scipy_pagerank(self):
        pr = _pagerank_scipy(self.G, dangling=self.dangling_edges)
        for n in self.G:
            assert pr[n] == pytest.approx(self.G.dangling_pagerank[n], abs=1e-4)

    def test_empty_scipy(self):
        G = nx.Graph()
        assert _pagerank_scipy(G) == {}


class TestPersonalizedPageRank:
    @classmethod
    def setup_class(cls):
        # Same graph as TestPageRank: node 2 is dangling.
        G = nx.DiGraph()
        edges = [
            (1, 2),
            (1, 3),
            (3, 1),
            (3, 2),
            (3, 5),
            (4, 5),
            (4, 6),
            (5, 4),
            (5, 6),
            (6, 4),
        ]
        G.add_edges_from(edges)
        cls.G = G
        cls.dangling_edges = {1: 2, 2: 3, 3: 0, 4: 0, 5: 0, 6: 0}

    @staticmethod
    def fixed_point_residual(G, pr, alpha, personalization=None, dangling=None):
        nodelist = list(G)
        M = nx.google_matrix(
            G,
            alpha=alpha,
            personalization=personalization,
            nodelist=nodelist,
            dangling=dangling,
        )
        x = np.array([pr[n] for n in nodelist])
        return np.abs(x - M.T @ x).sum()

    @pytest.mark.parametrize("alpha", (0.85, 0.9, 0.9997))
    def test_matches_pagerank(self, alpha):
        G = self.G
        solver = nx.PersonalizedPageRank(G, alpha=alpha)
        ref = nx.pagerank(G, alpha=alpha, tol=1e-12, max_iter=10**6)
        pr = solver.solve()
        for n in G:
            assert pr[n] == pytest.approx(ref[n], abs=1e-8)

        personalize = {1: 3.0, 4: 1.0}
        ref = nx.pagerank(
            G, alpha=alpha, personalization=personalize, tol=1e-12, max_iter=10**6
        )
        pr = solver.solve(personalize)
        for n in G:
            assert pr[n] == pytest.approx(ref[n], abs=1e-8)

    @pytest.mark.parametrize("alpha", (0.85, 0.9997))
    def test_custom_dangling(self, alpha):
        G = self.G
        dangling = self.dangling_edges
        solver = nx.PersonalizedPageRank(G, alpha=alpha, dangling=dangling)
        pr = solver.solve()
        ref = nx.pagerank(G, alpha=alpha, dangling=dangling, tol=1e-12, max_iter=10**6)
        for n in G:
            assert pr[n] == pytest.approx(ref[n], abs=1e-8)
        # The custom dangling distribution must change the result.
        default = nx.PersonalizedPageRank(G, alpha=alpha).solve()
        assert any(abs(pr[n] - default[n]) > 1e-6 for n in G)

    @pytest.mark.parametrize("alpha", (0.85, 0.9997))
    def test_fixed_point_residual(self, alpha):
        G = self.G
        solver = nx.PersonalizedPageRank(G, alpha=alpha)
        priors = [None, {1: 1.0}, {n: 1.0 for n in G}, {1: 3.0, 4: 1.0}]
        for pr, pers in zip(solver.solve_many(priors), priors):
            assert self.fixed_point_residual(G, pr, alpha, pers) <= 1e-10
        solver = nx.PersonalizedPageRank(G, alpha=alpha, dangling=self.dangling_edges)
        pr = solver.solve({1: 1.0})
        residual = self.fixed_point_residual(
            G, pr, alpha, {1: 1.0}, dangling=self.dangling_edges
        )
        assert residual <= 1e-10

    def test_dangling_and_disconnected_nodes(self):
        G = self.G.copy()
        G.add_nodes_from(["iso1", "iso2"])  # isolated nodes
        G.add_edge("x", "y")  # separate weakly connected component
        alpha = 0.9997
        solver = nx.PersonalizedPageRank(G, alpha=alpha)
        for pr in solver.solve_many([None, {1: 1.0}, {"x": 1.0}]):
            assert set(pr) == set(G)
            assert all(v >= 0 for v in pr.values())
            assert sum(pr.values()) == pytest.approx(1.0, abs=1e-9)

    def test_empty_support_personalization(self):
        solver = nx.PersonalizedPageRank(self.G, alpha=0.9)
        uniform = solver.solve()
        for empty in ({}, {n: 0 for n in self.G}, {"missing": 1.0}):
            pr = solver.solve(empty)
            for n in self.G:
                assert pr[n] == pytest.approx(uniform[n], abs=1e-12)

    def test_node_order_independence(self):
        edges = list(self.G.edges)
        rng = random.Random(42)
        rng.shuffle(edges)
        H = nx.DiGraph()
        H.add_nodes_from(reversed(list(self.G)))
        H.add_edges_from(edges)
        alpha = 0.9997
        personalize = {1: 3.0, 4: 1.0}
        pr = nx.PersonalizedPageRank(self.G, alpha=alpha).solve(personalize)
        pr_h = nx.PersonalizedPageRank(H, alpha=alpha).solve(personalize)
        for n in self.G:
            assert pr_h[n] == pytest.approx(pr[n], abs=1e-10)

    def test_solve_many_matches_solve(self):
        solver = nx.PersonalizedPageRank(self.G, alpha=0.9997)
        priors = [None, {1: 1.0}, {4: 2.0, 6: 1.0}]
        batch = solver.solve_many(priors)
        assert len(batch) == len(priors)
        for pr, pers in zip(batch, priors):
            assert pr == solver.solve(pers)
            assert set(pr) == set(self.G)

    def test_empty_graph(self):
        solver = nx.PersonalizedPageRank(nx.Graph())
        assert solver.solve() == {}
        assert solver.solve_many([None, {1: 1.0}]) == [{}, {}]

    def test_edgeless_graph(self):
        # All nodes are dangling; every node still gets a probability.
        G = nx.DiGraph()
        G.add_nodes_from([1, 2, 3])
        solver = nx.PersonalizedPageRank(G, alpha=0.9997)
        pr = solver.solve()
        assert pr == pytest.approx({1: 1 / 3, 2: 1 / 3, 3: 1 / 3}, abs=1e-12)
        pr = solver.solve({1: 1.0})
        assert pr[1] == pytest.approx(1.0, abs=1e-12)
        assert sum(pr.values()) == pytest.approx(1.0, abs=1e-12)

    def test_zero_dangling_vector(self):
        with pytest.raises(ZeroDivisionError):
            nx.PersonalizedPageRank(self.G, dangling={1: 0, 2: 0})

    def test_invalid_alpha(self):
        for alpha in (0, 1, 1.5, -0.5):
            with pytest.raises(ValueError):
                nx.PersonalizedPageRank(self.G, alpha=alpha)

    def test_multigraph(self):
        G = nx.MultiGraph()
        G.add_edges_from([(1, 2), (1, 2), (1, 2), (2, 3), (2, 3), ("3", 3), ("3", 3)])
        solver = nx.PersonalizedPageRank(G)
        ref = nx.pagerank(G, tol=1e-12, max_iter=10**6)
        pr = solver.solve()
        for n in G:
            assert pr[n] == pytest.approx(ref[n], abs=1e-8)

    @pytest.mark.slow
    def test_warm_batch_speedup_and_memory(self):
        import tracemalloc

        alpha = 0.9997
        n_chains, chain_len = 24, 500
        rng = random.Random(7)
        G = nx.DiGraph()
        for c in range(n_chains):
            base = c * chain_len
            G.add_edges_from((base + i, base + i + 1) for i in range(chain_len - 1))
        nodes = list(G)
        G.add_edges_from((rng.choice(nodes), rng.choice(nodes)) for _ in range(60))
        G.add_nodes_from(["iso1", "iso2", "iso3"])
        G.add_edge("x1", "x2")
        nodelist = list(G)
        priors = [{nodelist[i]: 1.0} for i in (10, 6010, 11010)]

        # Warm up lazy scipy/SuperLU imports before measuring.
        nx.PersonalizedPageRank(nx.path_graph(5, create_using=nx.DiGraph)).solve()

        tracemalloc.start()
        t0 = time.perf_counter()
        solver = nx.PersonalizedPageRank(G, alpha=alpha)
        t1 = time.perf_counter()
        results = solver.solve_many(priors)
        t2 = time.perf_counter()
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        solver_time = t2 - t0
        warm_time = t2 - t1

        # Existing successive runs at the same precision (residual <= 1e-10).
        tol = 1e-10 / (alpha * len(G))
        t0 = time.perf_counter()
        refs = [
            nx.pagerank(G, alpha=alpha, personalization=p, tol=tol, max_iter=5_000_000)
            for p in priors
        ]
        baseline_time = time.perf_counter() - t0

        assert peak <= 8 * 2**20
        assert baseline_time >= 4 * solver_time
        assert baseline_time >= 4 * warm_time
        for pr, ref in zip(results, refs):
            assert all(v >= 0 for v in pr.values())
            assert sum(pr.values()) == pytest.approx(1.0, abs=1e-9)
            for n in nodelist:
                assert pr[n] == pytest.approx(ref[n], abs=1e-8)
