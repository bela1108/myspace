import unittest
import warnings

import numpy as np
import pytest

from datasketch.hnsw import HNSW
from datasketch.minhash import MinHash


def l2_distance(x, y):
    return np.linalg.norm(x - y)


def jaccard_distance(x, y):
    return 1.0 - float(len(np.intersect1d(x, y, assume_unique=False))) / float(len(np.union1d(x, y)))


@pytest.mark.parametrize("reversed_edges", [False, True])
@pytest.mark.parametrize("initial_state", ["empty", "populated", "cleared"])
def test_copy_preserves_reversed_edges_when_inserting(reversed_edges, initial_state):
    original = HNSW(l2_distance, reversed_edges=reversed_edges, seed=42)
    if initial_state != "empty":
        original.insert(0, np.array([0.0, 0.0]), level=0)
    if initial_state == "cleared":
        original.clear()
    copied = original.copy()
    assert original == copied

    for index in (original, copied):
        index.insert(1, np.array([1.0, 0.0]), level=1)
        index.insert(2, np.array([2.0, 0.0]), level=2)
    assert original == copied
    assert original.query(np.array([1.0, 0.0]), k=2) == copied.query(np.array([1.0, 0.0]), k=2)

    for index in (original, copied):
        index.remove(1, hard=True)
    assert original == copied
    assert 1 not in copied

    for index in (original, copied):
        index.clear()
        index.insert(3, np.array([3.0, 0.0]), level=0)
    assert original == copied


@pytest.mark.parametrize("reversed_edges", [False, True])
def test_merge_preserves_reversed_edges(reversed_edges):
    original = HNSW(l2_distance, seed=42, reversed_edges=reversed_edges)
    other = HNSW(l2_distance, seed=42, reversed_edges=not reversed_edges)
    assert original != other
    other.insert(1, np.array([1.0]))
    merged = original.merge(other)
    original.insert(1, np.array([1.0]))
    assert merged == original


@pytest.mark.parametrize("reversed_edges", [False, True])
def test_query_across_deleted_neighbor_before_and_after_clean(reversed_edges):
    index = HNSW(l2_distance, m=2, m0=2, reversed_edges=reversed_edges)
    # At level zero these collinear points form the chain 0 -- 1 -- 2.
    for key in range(3):
        index.insert(key, np.array([float(key)]), level=0)

    index.remove(1)
    expected = [(0, 0.0), (2, 2.0)]
    assert index.query(index[0], k=2, ef=2) == expected

    index.clean()
    assert index.query(index[0], k=2, ef=2) == expected


@pytest.fixture(params=["mixed", "opaque", "integer"])
def hashable_keys(request):
    if request.param == "mixed":
        return ["first", 1, ("third",)]
    if request.param == "opaque":
        return [object(), object(), object()]
    return [0, 1, 2]


@pytest.mark.parametrize("reversed_edges", [False, True])
def test_hnsw_hashable_keys_with_duplicate_points(hashable_keys, reversed_edges):
    index = HNSW(l2_distance, m=4, seed=12, reversed_edges=reversed_edges)
    point = np.zeros(2)
    for key in hashable_keys:
        index.insert(key, point, level=1)
    assert {key for key, _ in index.query(point, k=3)} == set(hashable_keys)
    assert all(distance == 0 for _, distance in index.query(point, k=None))
    index.insert(hashable_keys[1], point)
    index.remove(hashable_keys[0], hard=True)
    assert {key for key, _ in index.query(point, k=None)} == set(hashable_keys[1:])
    index.remove(hashable_keys[1])
    assert index.query(point, k=1) == [(hashable_keys[2], 0)]


@pytest.mark.parametrize("reversed_edges", [False, True])
def test_hnsw_hashable_keys_with_equal_query_distances(hashable_keys, reversed_edges):
    index = HNSW(l2_distance, m=4, seed=12, reversed_edges=reversed_edges)
    for key, coordinate in zip(hashable_keys, [-2.0, 2.0, 5.0]):
        index.insert(key, np.array([coordinate]), level=0)
    for k in [2, None]:
        results = index.query(np.zeros(1), k=k)
        expected_keys = hashable_keys[:2] if k == 2 else hashable_keys
        assert {key for key, _ in results} == set(expected_keys)
        for key, distance in results:
            assert distance == float(np.linalg.norm(index[key]))


@pytest.mark.parametrize("reversed_edges", [False, True])
def test_hnsw_hashable_keys_with_soft_deleted_ties(hashable_keys, reversed_edges):
    index = HNSW(l2_distance, m=4, seed=12, reversed_edges=reversed_edges)
    for key, coordinate in zip(hashable_keys, [-2.0, 2.0, 5.0]):
        index.insert(key, np.array([coordinate]), level=1)
    index.remove(hashable_keys[0])
    index.remove(hashable_keys[1])
    assert index.query(np.zeros(1), k=1) == [(hashable_keys[2], 5.0)]


@pytest.mark.parametrize("reversed_edges", [False, True])
def test_hnsw_pruning_hashable_keys_at_equal_distance(hashable_keys, reversed_edges):
    index = HNSW(l2_distance, m=4, seed=12, reversed_edges=reversed_edges)
    for key, coordinate in zip(hashable_keys, [-2.0, 2.0, 5.0]):
        index.insert(key, np.array([coordinate]), level=0)
    candidates = [(2.0, key) for key in hashable_keys[:2]]
    selected = index._heuristic_prune(candidates, max_size=2)
    assert {key for _, key in selected} == set(hashable_keys[:2])
    assert [distance for distance, _ in selected] == [2.0, 2.0]


@pytest.mark.parametrize("reversed_edges", [False, True])
def test_hnsw_batch_mutations_keep_committed_snapshots(reversed_edges):
    rng = np.random.RandomState(20261212)
    data = rng.random_sample((512, 32))
    original_vectors = data.copy()
    index = HNSW(l2_distance, m=8, m0=8, seed=17, reversed_edges=reversed_edges)

    for batch_start in range(0, len(data), 64):
        batch = data[batch_start : batch_start + 64]
        for offset, vector in enumerate(batch):
            index.insert(batch_start + offset, vector, level=0)
        batch.fill(0.0)

    snapshot_index = index.copy()
    query_indices = list(range(0, 512, 64))
    expected_results = [
        snapshot_index.query(original_vectors[query_index], k=8, ef=512) for query_index in query_indices
    ]

    for query_number, query_index in enumerate(query_indices):
        replica = index.copy()
        query = data[query_index].copy()
        query[:] = original_vectors[query_index]
        assert index.query(query, k=8, ef=512) == expected_results[query_number]
        assert replica.query(query, k=8, ef=512) == expected_results[query_number]
        query.fill(99.0)
        assert index.query(original_vectors[query_index], k=8, ef=512) == expected_results[query_number]
        assert replica.query(original_vectors[query_index], k=8, ef=512) == expected_results[query_number]

    sliced = original_vectors[:16].copy()
    slice_index = HNSW(l2_distance, m=8, m0=8, seed=17, reversed_edges=reversed_edges)
    for key, vector in enumerate(sliced):
        slice_index.insert(key, vector[::2], level=0)
    sliced.fill(0.0)
    for key in range(16):
        assert np.array_equal(slice_index[key], original_vectors[key, ::2])

    source_index = HNSW(l2_distance, m=8, m0=8, seed=17, reversed_edges=reversed_edges)
    for key in range(16):
        source_index.insert(key, original_vectors[key], level=0)
    target_index = HNSW(l2_distance, m=8, m0=8, seed=17, reversed_edges=reversed_edges)
    target_index.update(source_index)
    read_back = source_index[0]
    read_back.fill(0.0)
    source_index[0].fill(0.0)
    assert np.array_equal(target_index[0], original_vectors[0])
    assert np.array_equal(source_index[0], original_vectors[0])

    removed_vector = original_vectors[7].copy()
    expected_after_remove = snapshot_index.query(removed_vector, k=8, ef=512)
    index.remove(7)
    results_after_remove = index.query(removed_vector, k=8, ef=512)
    assert 7 not in dict(results_after_remove)
    assert results_after_remove[:7] == expected_after_remove[1:]
    index.insert(7, removed_vector, level=0)
    removed_vector.fill(0.0)
    assert np.array_equal(index[7], original_vectors[7])
    results_after_readd = index.query(original_vectors[7], k=8, ef=512)
    assert results_after_readd[0] == (7, 0.0)


def test_hnsw_copy_allocates_storage_only_for_changed_vectors():
    rng = np.random.RandomState(20261212)
    data = rng.random_sample((512, 32))
    index = HNSW(l2_distance, m=8, m0=8, seed=17)
    for key, vector in enumerate(data):
        index.insert(key, vector, level=0)

    original_bytes = index._vector_store.storage_bytes()
    assert original_bytes == data.nbytes
    replicas = [index.copy() for _ in range(8)]
    added_bytes = sum(replica._vector_store.allocated_bytes() - original_bytes for replica in replicas)
    assert added_bytes <= data.nbytes
    assert all(replica._nodes[key].point is index._nodes[key].point for replica in replicas for key in range(512))

    changed_bytes = index._vector_store.storage_bytes()
    allocated_bytes = index._vector_store.allocated_bytes()
    changed_vector = rng.random_sample(32)
    index.insert(0, changed_vector, level=0)
    assert index._vector_store.storage_bytes() == changed_bytes
    assert index._vector_store.allocated_bytes() - allocated_bytes == changed_vector.nbytes
    index.remove(1, hard=True)
    replacement_vector = rng.random_sample(32)
    index.insert(512, replacement_vector, level=0)
    assert index._vector_store.storage_bytes() == changed_bytes

    replicas[0].insert(512, data[0], level=0)
    assert replicas[0]._vector_store.storage_bytes() == original_bytes + data[0].nbytes
    replicas[1].update(index)
    assert replicas[1]._nodes[0].point is index._nodes[0].point


def test_hnsw_distance_callback_uses_one_committed_snapshot():
    rng = np.random.RandomState(20261212)
    data = rng.random_sample((32, 4))
    index = HNSW(l2_distance, m=4, m0=4, seed=17)
    for key, vector in enumerate(data):
        index.insert(key, vector, level=0)

    observed = []
    point_keys = {id(node.point): key for key, node in index._nodes.items()}

    def recording_distance(x, y):
        observed.append((x.copy(), id(y), y.copy()))
        return l2_distance(x, y)

    recording_index = index.copy()
    recording_index._distance_func = recording_distance
    query = data[0].copy()
    expected = recording_index.query(query, k=4, ef=32)
    query.fill(99.0)

    for first_vector, second_id, second_vector in observed:
        assert np.array_equal(first_vector, data[0])
        key = point_keys[second_id]
        assert np.array_equal(second_vector, data[key])
    expected_keys = [key for key, _ in expected]
    actual_keys = [key for key, _ in recording_index.query(data[0], k=4, ef=32)]
    assert expected_keys == actual_keys


class TestHNSW(unittest.TestCase):
    def assertPointEqual(self, first, second):
        if isinstance(first, np.ndarray):
            self.assertTrue(np.array_equal(first, second))
        else:
            self.assertEqual(first, second)

    def test_pop_explicit_defaults_for_absent_points(self):
        points = self._create_random_points(n=3)
        index = self._create_index(points)
        index.remove(1)
        keys = list(index)
        results = index.query(points[0], k=2)
        for hard in [False, True]:
            for key in [99, 1]:
                for default in [None, points[0], object()]:
                    self.assertIs(index.pop(key, default, hard=hard), default)
                    self.assertEqual(list(index), keys)
                    self.assertEqual(index.query(points[0], k=2), results)
        self.assertTrue(index._nodes[1].is_deleted)

    def test_pop_without_default_raises_for_absent_points(self):
        points = self._create_random_points(n=3)
        index = self._create_index(points)
        index.remove(1)
        for hard in [False, True]:
            for key in [99, 1]:
                with self.assertRaises(KeyError) as error:
                    index.pop(key, hard=hard)
                self.assertEqual(error.exception.args, (key,))
        self.assertEqual(len(index), 2)

    def test_pop_existing_point_with_none_default(self):
        points = self._create_random_points(n=3)
        for hard in [False, True]:
            index = self._create_index(points)
            stored = index[0]
            returned = index.pop(0, None, hard=hard)
            self.assertIsNot(returned, stored)
            self.assertPointEqual(returned, stored)
            self.assertNotIn(0, index)
            self.assertEqual(len(index), 2)
            self.assertEqual(len(index.query(points[1], k=2)), 2)

    def test_setdefault_returns_the_stored_point(self):
        point, other = self._create_random_points(n=2)
        index = self._create_index([point])

        self.assertPointEqual(index.setdefault(0, other), index[0])
        self.assertTrue(np.array_equal(index[0], point))
        self.assertIsNot(index.setdefault(1, other), index[1])
        self.assertPointEqual(index[1], other)

        index.remove(1)
        self.assertIsNot(index.setdefault(1, point), index[1])
        self.assertPointEqual(index[1], point)

    def _create_random_points(self, n=100, dim=10):
        return np.random.rand(n, dim)

    def _create_index(self, vecs, keys=None):
        hnsw = HNSW(
            distance_func=l2_distance,
            m=16,
            ef_construction=100,
        )
        self._insert_points(hnsw, vecs, keys)
        return hnsw

    def _search_index(self, index, queries, k=10):
        return self._search_index_dist(index, queries, l2_distance, k)

    def _insert_points(self, index, points, keys=None):
        original_length = len(index)

        if keys is None:
            keys = list(range(len(points)))

        for i, (key, point) in enumerate(zip(keys, points)):
            # Test insert.
            if i % 2 == 0:
                index.insert(key, point)
            else:
                index[key] = point
            # Make sure the entry point is set.
            self.assertTrue(index._entry_point is not None)
            # Test contains.
            self.assertIn(key, index)
            if original_length == 0:
                self.assertNotIn(key + 1, index)
            # Test get.
            self.assertTrue(np.array_equal(index.get(key), point))
            self.assertTrue(np.array_equal(index[key], point))

        if original_length == 0:
            # Test length.
            self.assertEqual(len(index), len(points))

            # Test order.
            for key_indexed, key in zip(index, keys):
                self.assertEqual(key_indexed, key)
            for key_indexed, key in zip(index.keys(), keys):
                self.assertEqual(key_indexed, key)
            for vec_indexed, vec in zip(index.values(), points):
                self.assertTrue(np.array_equal(vec_indexed, vec))
            for (key_indexed, vec_indexed), key, vec in zip(index.items(), keys, points):
                self.assertEqual(key_indexed, key)
                self.assertTrue(np.array_equal(vec_indexed, vec))

    def _search_index_dist(self, index, queries, distance_func, k=10):
        for i in range(len(queries)):
            results = index.query(queries[i], 10)
            # Check graph connectivity.
            self.assertEqual(len(results), 10)
            for j in range(len(results) - 1):
                self.assertLessEqual(
                    distance_func(index[results[j][0]], queries[i]),
                    distance_func(index[results[j + 1][0]], queries[i]),
                )

    def test_search(self):
        data = self._create_random_points()
        hnsw = self._create_index(data)
        self._search_index(hnsw, data)

    def test_upsert(self):
        data = self._create_random_points()
        hnsw = self._create_index(data)
        new_data = self._create_random_points(n=10, dim=10)
        self._insert_points(hnsw, new_data)
        self._search_index(hnsw, new_data)

    def test_update(self):
        data = self._create_random_points()
        hnsw = self._create_index(data)
        new_data = self._create_random_points(n=10, dim=10)
        hnsw.update({i: new_data[i] for i in range(len(new_data))})
        self._search_index(hnsw, new_data)

    def test_merge(self):
        data1 = self._create_random_points()
        data2 = self._create_random_points()
        hnsw1 = self._create_index(data1, keys=list(range(len(data1))))
        hnsw2 = self._create_index(data2, keys=list(range(len(data1), len(data1) + len(data2))))
        new_index = hnsw1.merge(hnsw2)
        self._search_index(new_index, data1)
        self._search_index(new_index, data2)
        for i in range(len(data1)):
            self.assertIn(i, new_index)
            self.assertTrue(np.array_equal(new_index[i], data1[i]))
        for i in range(len(data2)):
            self.assertIn(i + len(data1), new_index)
            self.assertTrue(np.array_equal(new_index[i + len(data1)], data2[i]))

    def test_pickle(self):
        data = self._create_random_points()
        hnsw = self._create_index(data)
        import pickle

        hnsw2 = pickle.loads(pickle.dumps(hnsw))
        self.assertEqual(hnsw, hnsw2)

    def test_copy(self):
        data = self._create_random_points()
        hnsw = self._create_index(data)
        hnsw2 = hnsw.copy()
        self.assertEqual(hnsw, hnsw2)

        hnsw.remove(0)
        self.assertTrue(0 not in hnsw)
        self.assertTrue(0 in hnsw2)

    def test_soft_remove_and_pop_and_clean(self):
        data = self._create_random_points()
        hnsw = self._create_index(data)
        # Remove all points except the last one.
        for i in range(len(data) - 1):
            if i % 2 == 0:
                hnsw.remove(i)
            else:
                point = hnsw.pop(i)
                self.assertTrue(np.array_equal(point, data[i]))
            self.assertNotIn(i, hnsw)
            self.assertEqual(len(hnsw), len(data) - i - 1)
            self.assertRaises(KeyError, hnsw.pop, i)
            # Test idempotency.
            hnsw.remove(i)
            hnsw.remove(i)
            hnsw.remove(i)
            results = hnsw.query(data[i], 10)
            # Check graph connectivity.
            expected_result_size = min(10, len(data) - i - 1)
            if len(results) != expected_result_size:
                warnings.warn(
                    f"Issue encountered at i={i} during soft remove unit test: "
                    f"expected {expected_result_size} results, "
                    f"got {len(results)} results. "
                    "Potential graph connectivity issue.",
                    stacklevel=2,
                )
                # NOTE: we are not getting the expected number of results.
                # Try hard remove all previous soft removed points.
                hnsw.clean()
                results = hnsw.query(data[i], 10)
                self.assertEqual(len(results), min(10, len(data) - i - 1))
        # Remove last point.
        hnsw.remove(len(data) - 1)
        self.assertNotIn(len(data) - 1, hnsw)
        self.assertEqual(len(hnsw), 0)
        self.assertRaises(KeyError, hnsw.pop, len(data) - 1)
        self.assertRaises(KeyError, hnsw.remove, len(data) - 1)
        # Test search on empty index.
        self.assertRaises(ValueError, hnsw.query, data[0])
        # Test clean.
        hnsw.clean()
        self.assertEqual(len(hnsw), 0)
        self.assertRaises(KeyError, hnsw.remove, 0)
        self.assertRaises(ValueError, hnsw.query, data[0])

    @pytest.mark.flaky(reruns=3)
    def test_hard_remove_and_pop_and_clean(self):
        data = self._create_random_points()
        hnsw = self._create_index(data)
        # Remove all points except the last one.
        for i in range(len(data) - 1):
            if i % 2 == 0:
                hnsw.remove(i, hard=True)
            else:
                point = hnsw.pop(i, hard=True)
                self.assertTrue(np.array_equal(point, data[i]))
            self.assertNotIn(i, hnsw)
            self.assertEqual(len(hnsw), len(data) - i - 1)
            self.assertRaises(KeyError, hnsw.pop, i)
            self.assertRaises(KeyError, hnsw.remove, i)
            results = hnsw.query(data[i], 10)
            # Check graph connectivity.
            self.assertEqual(len(results), min(10, len(data) - i - 1))
        # Remove last point.
        hnsw.remove(len(data) - 1, hard=True)
        self.assertNotIn(len(data) - 1, hnsw)
        self.assertEqual(len(hnsw), 0)
        self.assertRaises(KeyError, hnsw.pop, len(data) - 1)
        self.assertRaises(KeyError, hnsw.remove, len(data) - 1)
        # Test search on empty index.
        self.assertRaises(ValueError, hnsw.query, data[0])
        # Test clean.
        hnsw.clean()
        self.assertEqual(len(hnsw), 0)
        self.assertRaises(KeyError, hnsw.remove, 0)
        self.assertRaises(ValueError, hnsw.query, data[0])

    def test_popitem_last(self):
        data = self._create_random_points()
        for hard in [True, False]:
            hnsw = self._create_index(data)
            for i in range(len(data)):
                key, point = hnsw.popitem(hard=hard)
                self.assertTrue(np.array_equal(point, data[key]))
                self.assertEqual(key, len(data) - i - 1)
                self.assertTrue(np.array_equal(point, data[len(data) - i - 1]))
                self.assertNotIn(key, hnsw)
                self.assertEqual(len(hnsw), len(data) - i - 1)
            self.assertRaises(KeyError, hnsw.popitem)

    def test_popitem_first(self):
        data = self._create_random_points()
        for hard in [True, False]:
            hnsw = self._create_index(data)
            for i in range(len(data)):
                key, point = hnsw.popitem(last=False, hard=hard)
                self.assertTrue(np.array_equal(point, data[key]))
                self.assertEqual(key, i)
                self.assertTrue(np.array_equal(point, data[i]))
                self.assertNotIn(key, hnsw)
                self.assertEqual(len(hnsw), len(data) - i - 1)
            self.assertRaises(KeyError, hnsw.popitem)

    def test_clear(self):
        data = self._create_random_points()
        hnsw = self._create_index(data)
        hnsw.clear()
        self.assertEqual(len(hnsw), 0)
        self.assertRaises(StopIteration, next, iter(hnsw))
        self.assertRaises(StopIteration, next, iter(hnsw.keys()))
        self.assertRaises(StopIteration, next, iter(hnsw.values()))
        self.assertRaises(KeyError, hnsw.pop, 0)
        self.assertRaises(KeyError, hnsw.__getitem__, 0)
        self.assertRaises(KeyError, hnsw.popitem)
        self.assertRaises(ValueError, hnsw.query, data[0])


class TestHNSWLayerWithReversedEdges(TestHNSW):
    def _create_index(self, vecs, keys=None):
        hnsw = HNSW(
            distance_func=l2_distance,
            m=16,
            ef_construction=100,
            reversed_edges=True,
        )
        self._insert_points(hnsw, vecs, keys)
        return hnsw


class TestHNSWJaccard(TestHNSW):
    def _create_random_points(self, high=50, n=100, dim=10):
        return np.random.randint(0, high, (n, dim))

    def _create_index(self, sets, keys=None):
        hnsw = HNSW(
            distance_func=jaccard_distance,
            m=16,
            ef_construction=100,
        )
        self._insert_points(hnsw, sets, keys)
        return hnsw

    def _search_index(self, index, queries, k=10):
        return super()._search_index_dist(index, queries, jaccard_distance, k)


def minhash_jaccard_distance(x, y) -> float:
    return 1.0 - x.jaccard(y)


class TestHNSWMinHashJaccard(TestHNSW):
    def _create_random_points(self, high=50, n=100, dim=10):
        sets = np.random.randint(0, high, (n, dim))
        return MinHash.bulk(sets, num_perm=128)

    def _create_index(self, minhashes, keys=None):
        hnsw = HNSW(
            distance_func=minhash_jaccard_distance,
            m=16,
            ef_construction=100,
        )
        self._insert_points(hnsw, minhashes, keys)
        return hnsw

    def _search_index(self, index, queries, k=10):
        return super()._search_index_dist(index, queries, minhash_jaccard_distance, k)
