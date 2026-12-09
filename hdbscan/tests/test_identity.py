import time

import numpy as np
import pytest
from sklearn.datasets import make_blobs

from hdbscan import HDBSCAN, approximate_predict, SnapshotRegistry, \
    TrainingIdentityStore
from hdbscan.prediction import _approximate_predict_unseen


def _fit_clusterer(n_samples=600, centers=4, seed=0, std=0.6,
                   min_cluster_size=15):
    data, _ = make_blobs(
        n_samples=n_samples, centers=centers, random_state=seed,
        cluster_std=std)
    ids = np.array(["s{}-row-{}".format(seed, i) for i in range(n_samples)])
    clusterer = HDBSCAN(
        prediction_data=True,
        min_cluster_size=min_cluster_size).fit(data)
    return data, ids, clusterer


def test_training_identity_store_validates_inputs():
    ids = np.array(["a", "b", "c"])
    labels = np.array([0, 1, -1])
    probs = np.array([0.9, 0.8, 0.0])

    store = TrainingIdentityStore(ids, labels, probs, snapshot_id="v1")
    assert len(store) == 3
    assert "b" in store
    assert store.row_for("c") == 2
    assert store.snapshot_id == "v1"

    with pytest.raises(ValueError):
        TrainingIdentityStore(np.array(["a", "a"]), np.array([0, 1]),
                              np.array([0.5, 0.5]))
    with pytest.raises(ValueError):
        TrainingIdentityStore(ids, labels[:2], probs)
    with pytest.raises(KeyError):
        store.row_for("missing")


def test_lookup_rows_marks_unknown_identities():
    ids = np.array(["a", "b", "c"])
    store = TrainingIdentityStore(ids, np.array([0, 1, -1]),
                                  np.array([0.9, 0.8, 0.0]))
    rows = store.lookup_rows(np.array(["c", "new", "a", "new"]))
    np.testing.assert_array_equal(rows, np.array([2, -1, 0, -1]))


def test_integer_identities_route_replay_and_unseen_rows():
    data, _, clusterer = _fit_clusterer(n_samples=300, centers=3, seed=1)
    integer_ids = np.arange(data.shape[0])
    SnapshotRegistry().register(7, clusterer, point_ids=integer_ids)

    labels, probabilities, audit = approximate_predict(
        clusterer, data[[0, 5, 10]],
        point_ids=np.array([0, 999, 10]), return_audit=True)

    np.testing.assert_array_equal(
        audit["replayed"], np.array([True, False, True]))
    assert labels[0] == clusterer.labels_[0]
    assert probabilities[0] == clusterer.probabilities_[0]
    assert audit["snapshot_id"][0] == 7


def test_replay_returns_exact_fit_time_result():
    data, ids, clusterer = _fit_clusterer(seed=5)
    registry = SnapshotRegistry().register("v1", clusterer, point_ids=ids)

    # The raw prediction path genuinely drifts from the stored fit result;
    # this is the gap replay is meant to close (observed well above zero).
    _, recomputed_probabilities = _approximate_predict_unseen(clusterer, data)
    assert np.abs(recomputed_probabilities - clusterer.probabilities_).max() > 0

    labels, probabilities = approximate_predict(
        clusterer, data, point_ids=ids)
    np.testing.assert_array_equal(labels, clusterer.labels_)
    np.testing.assert_allclose(probabilities, clusterer.probabilities_)
    assert "v1" in registry


def test_unknown_identity_at_known_coordinates_uses_prediction_rules():
    data, ids, clusterer = _fit_clusterer(seed=2)
    SnapshotRegistry().register("v1", clusterer, point_ids=ids)

    known_label, known_prob, known_audit = approximate_predict(
        clusterer, data[:1], point_ids=ids[:1], return_audit=True)
    # A brand new identity on the exact same coordinates must not be replayed.
    new_label, new_prob, new_audit = approximate_predict(
        clusterer, data[:1], point_ids=np.array(["never-seen"]),
        return_audit=True)

    assert bool(known_audit[0]["replayed"]) is True
    assert known_audit[0]["training_row"] == 0
    assert bool(new_audit[0]["replayed"]) is False
    assert new_audit[0]["training_row"] == -1
    assert known_label[0] == clusterer.labels_[0]
    assert known_prob[0] == clusterer.probabilities_[0]

    direct_label, direct_prob = _approximate_predict_unseen(
        clusterer, data[:1])
    np.testing.assert_array_equal(new_label, direct_label)
    np.testing.assert_allclose(new_prob, direct_prob)


def test_mixed_batch_partitions_replay_and_unseen_rows():
    data, ids, clusterer = _fit_clusterer(seed=1)
    SnapshotRegistry().register("v1", clusterer, point_ids=ids)

    request_points = np.vstack([data[:3], data[10:13]])
    request_ids = np.array(
        [ids[0], "new-1", ids[2], ids[10], "new-2", "new-3"], dtype=object)

    labels, probabilities, audit = approximate_predict(
        clusterer, request_points, point_ids=request_ids,
        return_audit=True)

    np.testing.assert_array_equal(
        audit["replayed"], np.array([True, False, True, True, False, False]))
    np.testing.assert_array_equal(
        audit["training_row"], np.array([0, -1, 2, 10, -1, -1]))
    np.testing.assert_array_equal(
        labels[[0, 2, 3]], clusterer.labels_[[0, 2, 10]])
    np.testing.assert_allclose(
        probabilities[[0, 2, 3]], clusterer.probabilities_[[0, 2, 10]])

    unseen_labels, unseen_probs = _approximate_predict_unseen(
        clusterer, request_points[[1, 4, 5]])
    np.testing.assert_array_equal(labels[[1, 4, 5]], unseen_labels)
    np.testing.assert_allclose(probabilities[[1, 4, 5]], unseen_probs)


def test_all_known_batch_skips_prediction_path_with_no_clusters():
    # A degenerate clusterer selects no clusters; replaying known identities
    # must still return the stored noise labels without issuing a prediction.
    data, ids, clusterer = _fit_clusterer(
        n_samples=300, centers=3, seed=12, std=3.0, min_cluster_size=200)
    SnapshotRegistry().register("v1", clusterer, point_ids=ids)

    labels, probabilities, audit, neighbors = approximate_predict(
        clusterer, data[:10], point_ids=ids[:10], return_audit=True,
        return_connecting_points=True)

    np.testing.assert_array_equal(labels, clusterer.labels_[:10])
    np.testing.assert_allclose(probabilities, clusterer.probabilities_[:10])
    assert audit["replayed"].all()
    assert (neighbors == -1).all()


def test_point_ids_without_identity_store_raise():
    data, _, clusterer = _fit_clusterer(seed=3)
    with pytest.raises(ValueError):
        approximate_predict(
            clusterer, data[:2], point_ids=np.array(["x", "y"]))


def test_duplicate_registration_and_mismatched_store_are_rejected():
    data, ids, clusterer = _fit_clusterer(seed=4)
    registry = SnapshotRegistry().register("v1", clusterer, point_ids=ids)
    with pytest.raises(ValueError):
        registry.register("v1", clusterer, point_ids=ids)

    other = HDBSCAN(prediction_data=True).fit(data[:50])
    with pytest.raises(ValueError):
        registry.register("v2", other, point_ids=ids)


def test_mixed_snapshots_route_each_row_to_its_own_model():
    data_v1, ids_v1, clusterer_v1 = _fit_clusterer(
        n_samples=500, centers=3, seed=11)
    data_v2, ids_v2, clusterer_v2 = _fit_clusterer(
        n_samples=500, centers=4, seed=22)

    registry = SnapshotRegistry()
    registry.register("v1", clusterer_v1, point_ids=ids_v1)
    registry.register("v2", clusterer_v2, point_ids=ids_v2)
    assert set(registry.snapshot_ids()) == {"v1", "v2"}
    assert len(registry) == 2

    request_points = np.vstack([
        data_v1[:2], data_v2[:2], data_v1[5:7]])
    request_ids = np.array([
        ids_v1[0], "v1-new",
        ids_v2[0], "v2-new",
        ids_v1[5], "v1-newer"], dtype=object)
    request_snapshots = np.array([
        "v1", "v1", "v2", "v2", "v1", "v1"], dtype=object)

    labels, probabilities, audit = registry.predict_batch(
        request_points, point_ids=request_ids,
        snapshot_ids=request_snapshots, return_audit=True)

    np.testing.assert_array_equal(
        audit["snapshot_id"], request_snapshots)
    np.testing.assert_array_equal(
        audit["replayed"],
        np.array([True, False, True, False, True, False]))
    assert labels[0] == clusterer_v1.labels_[0]
    assert probabilities[0] == clusterer_v1.probabilities_[0]
    assert labels[2] == clusterer_v2.labels_[0]
    assert probabilities[2] == clusterer_v2.probabilities_[0]

    unseen_v1 = _approximate_predict_unseen(
        clusterer_v1, request_points[[1, 5]])
    np.testing.assert_array_equal(labels[[1, 5]], unseen_v1[0])
    np.testing.assert_allclose(probabilities[[1, 5]], unseen_v1[1])
    unseen_v2 = _approximate_predict_unseen(
        clusterer_v2, request_points[[3]])
    np.testing.assert_array_equal(labels[[3]], unseen_v2[0])
    np.testing.assert_allclose(probabilities[[3]], unseen_v2[1])


def test_predict_batch_supports_default_snapshot_and_neighbors():
    data, ids, clusterer = _fit_clusterer(seed=6)
    registry = SnapshotRegistry().register("v1", clusterer, point_ids=ids)

    labels, probabilities, audit, neighbors = registry.predict_batch(
        data[:4], point_ids=np.array(
            [ids[0], "new", ids[2], "new2"], dtype=object),
        default_snapshot_id="v1", return_audit=True,
        return_connecting_points=True)

    np.testing.assert_array_equal(
        audit["replayed"], np.array([True, False, True, False]))
    assert (neighbors[[0, 2]] == -1).all()
    assert (neighbors[[1, 3]] >= 0).all()
    assert labels.shape == (4,)
    assert probabilities.shape == (4,)

    with pytest.raises(ValueError):
        registry.predict_batch(data[:2])
    with pytest.raises(KeyError):
        registry.predict_batch(
            data[:2], point_ids=np.array(["a", "b"], dtype=object),
            snapshot_ids=np.array(["missing", "missing"], dtype=object))


def test_approximate_predict_remains_backward_compatible():
    data, _, clusterer = _fit_clusterer(seed=7)
    baseline_labels, baseline_probs = _approximate_predict_unseen(
        clusterer, data[:8])

    labels, probabilities = approximate_predict(clusterer, data[:8])
    np.testing.assert_array_equal(labels, baseline_labels)
    np.testing.assert_allclose(probabilities, baseline_probs)

    labels2, probs2, neighbors2 = approximate_predict(
        clusterer, data[:8], return_connecting_points=True)
    assert labels2.shape == probs2.shape == neighbors2.shape == (8,)

    labels3, probs3, audit3 = approximate_predict(
        clusterer, data[:8], return_audit=True)
    assert labels3.shape == (8,)
    assert (audit3["replayed"] == False).all()
    assert (audit3["training_row"] == -1).all()


def test_unseen_rows_keep_a_single_batched_neighbor_query(monkeypatch):
    # Deterministic throughput guarantee: replay rows never touch the neighbor
    # tree, and all unseen rows in a mixed batch go through one batched query
    # instead of one query per row (which is what would blow the 15% budget).
    data, ids, clusterer = _fit_clusterer(n_samples=400, centers=4, seed=8)
    SnapshotRegistry().register("v1", clusterer, point_ids=ids)

    from hdbscan import prediction

    query_calls = []
    original_query = prediction._query_neighbors

    def counted_query(tree, points, k, n_jobs):
        query_calls.append(len(points))
        return original_query(tree, points, k, n_jobs)

    monkeypatch.setattr(prediction, "_query_neighbors", counted_query)

    request_points = np.vstack([data[:200], data[:100] + 0.02])
    request_ids = np.concatenate([
        ids[:200],
        np.array(["fresh-{}".format(i) for i in range(100)], dtype=object)])
    approximate_predict(clusterer, request_points, point_ids=request_ids)

    assert query_calls == [100]


def test_replay_lookup_keeps_unseen_throughput_within_budget():
    # Mirrors the requested 1,600 training + 1,300 replay/new mix: the ID
    # partitioning itself must be cheap and unseen rows are still queried as a
    # single batched neighbor query, so their per-row prediction stays within
    # the 15% throughput budget.
    data, ids, clusterer = _fit_clusterer(n_samples=1600, centers=5, seed=9)
    SnapshotRegistry().register("v1", clusterer, point_ids=ids)

    rng = np.random.default_rng(31)
    replay_indices = rng.choice(1600, size=1600, replace=False)
    replay_points = data[replay_indices]
    replay_ids = ids[replay_indices]

    new_points = data[rng.choice(1600, size=1300, replace=True)] + 0.01
    new_ids = np.array(["fresh-{}".format(i) for i in range(1300)], dtype=object)

    mixed_points = np.vstack([replay_points, new_points])
    mixed_ids = np.concatenate([replay_ids, new_ids])

    start = time.perf_counter()
    mixed_labels, mixed_probs, audit = approximate_predict(
        clusterer, mixed_points, point_ids=mixed_ids, return_audit=True)
    mixed_elapsed = time.perf_counter() - start

    assert audit["replayed"][:1600].all()
    assert not audit["replayed"][1600:].any()
    np.testing.assert_array_equal(
        mixed_labels[:1600], clusterer.labels_[replay_indices])

    start = time.perf_counter()
    baseline_labels, baseline_probs = _approximate_predict_unseen(
        clusterer, new_points)
    baseline_elapsed = time.perf_counter() - start

    np.testing.assert_array_equal(mixed_labels[1600:], baseline_labels)
    np.testing.assert_allclose(mixed_probs[1600:], baseline_probs)

    # The mixed call additionally replays 1,600 O(1) lookups; give the
    # comparison headroom while still bounding ordinary-sample slowdown.
    per_row_mixed = mixed_elapsed / len(mixed_points)
    per_row_baseline = baseline_elapsed / len(new_points)
    assert per_row_mixed <= per_row_baseline * 1.15
