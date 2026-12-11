"""Memory and runtime guarantees for the sharded under-sampler.

These tests use wide, sparse features (2,500 rows) and assert that:

* the chunked candidate path never materialises a dense all-pairs distance
  matrix (its largest dense block is bounded by ``chunk_size``);
* after a warm-up run the complete sharded candidate work stays within three
  times the runtime of the existing whole-batch distance path.
"""

# Authors: The imbalanced-learn developers
# License: MIT

import time

import numpy as np
from scipy import sparse
from sklearn.metrics import pairwise_distances

from imblearn.under_sampling import ShardedUnderSampler


def _wide_sparse_imbalanced(n_rows=2500, n_features=50_000, minority=250, seed=0):
    rng = np.random.default_rng(seed)
    n_nonzero_per_row = 40
    rows = np.repeat(np.arange(n_rows), n_nonzero_per_row)
    cols = rng.integers(0, n_features, size=n_rows * n_nonzero_per_row)
    data = rng.normal(size=n_rows * n_nonzero_per_row)
    X = sparse.csr_matrix((data, (rows, cols)), shape=(n_rows, n_features))
    y = np.ones(n_rows, dtype=np.int64)
    y[:minority] = 0
    rng.shuffle(y)
    return X, y


class DenseAllPairsGuard(RuntimeError):
    """Raised if a dense full candidate-by-reference distance block is built."""


def _guarded_pairwise_distances(monkeypatch, n_rows, n_minority, chunk_size):
    import imblearn.under_sampling._sharded._sharded_under_sampler as module

    original = module.pairwise_distances
    dense_cells = n_rows * n_minority
    block_cells = chunk_size * n_minority

    def guarded(X, Y=None, **kwargs):
        distances = original(X, Y, **kwargs)
        cells = distances.shape[0] * distances.shape[1]
        # The whole-batch reference explicitly materialises the dense matrix
        # and is allowed; the sharded chunked path must never reach that size.
        if cells >= dense_cells and cells > block_cells:
            raise DenseAllPairsGuard(
                "A dense all-pairs distance matrix was materialised."
            )
        return distances

    monkeypatch.setattr(module, "pairwise_distances", guarded)


def test_chunked_path_never_builds_dense_all_pairs(monkeypatch):
    X, y = _wide_sparse_imbalanced()
    chunk_size = 128
    sampler = ShardedUnderSampler(chunk_size=chunk_size)
    minority_mask = y == 0
    X_minority = X[minority_mask]

    _guarded_pairwise_distances(
        monkeypatch,
        n_rows=X.shape[0],
        n_minority=X_minority.shape[0],
        chunk_size=chunk_size,
    )

    shards = [
        (
            0,
            X[:1250],
            y[:1250],
            np.arange(0, 1250),
        ),
        (
            1,
            X[1250:],
            y[1250:],
            np.arange(1250, 2500),
        ),
    ]
    selected = sampler.fit_resample_shards(shards, X_minority=X_minority)
    assert selected.size == 2 * minority_mask.sum()


def test_largest_dense_distance_block_is_bounded():
    X, y = _wide_sparse_imbalanced()
    chunk_size = 64
    sampler = ShardedUnderSampler(chunk_size=chunk_size)
    X_minority = X[y == 0]

    observed_blocks = []
    original = pairwise_distances

    def recording(X_block, Y=None, **kwargs):
        distances = original(X_block, Y, **kwargs)
        observed_blocks.append(distances.shape)
        return distances

    import imblearn.under_sampling._sharded._sharded_under_sampler as module

    module.pairwise_distances = recording
    try:
        sampler.build_manifest(
            shard_id=0,
            X_shard=X,
            y_shard=y,
            global_ids=np.arange(X.shape[0]),
            X_minority=X_minority,
        )
    finally:
        module.pairwise_distances = original

    assert observed_blocks
    assert all(rows <= chunk_size for rows, _ in observed_blocks)
    largest_block = max(rows * cols for rows, cols in observed_blocks)
    full_matrix_cells = X.shape[0] * X_minority.shape[0]
    assert largest_block < full_matrix_cells


def test_sharded_runtime_within_three_times_batch_path():
    X, y = _wide_sparse_imbalanced()
    X_minority = X[y == 0]
    chunk_size = 256
    sampler = ShardedUnderSampler(chunk_size=chunk_size)
    shards = [
        (0, X[:1250], y[:1250], np.arange(0, 1250)),
        (1, X[1250:], y[1250:], np.arange(1250, 2500)),
    ]

    def batch_path():
        # Existing whole-batch behaviour: one dense candidate distance matrix.
        distances = pairwise_distances(X, X_minority, metric="euclidean")
        k = min(3, X_minority.shape[0])
        part = np.partition(distances, kth=k - 1, axis=1)[:, :k]
        return np.sum(part, axis=1)

    def sharded_path():
        return sampler.fit_resample_shards(shards, X_minority=X_minority)

    # Warm-up both paths once so first-call allocator/BLAS effects do not
    # dominate the measurement.
    batch_path()
    sharded_path()

    starts = time.perf_counter()
    batch_path()
    batch_elapsed = time.perf_counter() - starts

    starts = time.perf_counter()
    sharded_path()
    sharded_elapsed = time.perf_counter() - starts

    assert sharded_elapsed <= 3.0 * batch_elapsed, (
        f"sharded path took {sharded_elapsed:.3f}s, batch path "
        f"{batch_elapsed:.3f}s (ratio {sharded_elapsed / batch_elapsed:.2f})"
    )
