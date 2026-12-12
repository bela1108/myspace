import numpy as np
import numpy.testing as npt
import pytest

from stumpy import core, rng


def _make_shards(n_rows, k, n_shards, n_ids):
    shards = []
    for shard_idx in range(n_shards):
        P = np.full((n_rows, k), np.inf, dtype=np.float64)
        I = np.full((n_rows, k), -1, dtype=np.int64)
        G = np.full((n_rows, k), -1, dtype=np.int64)
        for row_idx in range(n_rows):
            if (row_idx + shard_idx) % 997 == 0:
                continue
            n_valid = rng.RNG.randint(0, k + 1)
            values = np.sort(rng.RNG.rand(n_valid))
            local_ids = np.arange(n_valid, dtype=np.int64)
            global_ids = rng.RNG.randint(0, n_ids, size=n_valid).astype(np.int64)
            if n_valid > 1 and row_idx % 5 == 0:
                global_ids[1] = global_ids[0]
            P[row_idx, :n_valid] = values
            I[row_idx, :n_valid] = local_ids
            G[row_idx, :n_valid] = global_ids
        shards.append({"P": P, "I": I, "G": G})
    return shards


def _offline_expected(shards, k):
    n_rows = max(shard["P"].shape[0] for shard in shards)
    P = np.full((n_rows, k), np.inf, dtype=np.float64)
    I = np.full((n_rows, k), -1, dtype=np.int64)
    counts = np.zeros(n_rows, dtype=np.int64)
    for row_idx in range(n_rows):
        best = {}
        for shard in shards:
            shard_k = shard["P"].shape[1]
            for col_idx in range(shard_k):
                distance = shard["P"][row_idx, col_idx]
                global_id = shard["G"][row_idx, col_idx]
                if np.isfinite(distance) and global_id >= 0:
                    best[global_id] = min(best.get(global_id, np.inf), distance)
        items = sorted(best.items(), key=lambda item: (item[1], item[0]))[:k]
        counts[row_idx] = len(items)
        for col_idx, (global_id, distance) in enumerate(items):
            P[row_idx, col_idx] = distance
            I[row_idx, col_idx] = global_id
    return P, I, counts


def _reduce_tree(shards, k):
    summaries = list(shards)
    while len(summaries) > 1:
        next_level = []
        for idx in range(0, len(summaries), 2):
            if idx + 1 < len(summaries):
                next_level.append(
                    core.merge_topk_summaries(summaries[idx], summaries[idx + 1], k=k)
                )
            else:
                next_level.append(summaries[idx])
        summaries = next_level
    return summaries[0]


def test_merge_topk_PI_global_identity_and_ties():
    PA = np.array([[5.0, 5.0, 7.0, np.inf]])
    PB = np.array([[5.0, 6.0, 6.0, np.inf]])
    IA = np.array([[9, 9, 3, -1]])
    IB = np.array([[9, 2, 1, -1]])

    counts = core._merge_topk_PI_global(PA, PB, IA, IB)

    npt.assert_array_equal(PA, np.array([[5.0, 6.0, 6.0, 7.0]]))
    npt.assert_array_equal(IA, np.array([[9, 1, 2, 3]]))
    npt.assert_array_equal(counts, np.array([4]))


def test_merge_topk_PI_global_local_ids_and_placeholders():
    PA = np.array([[1.0, np.inf], [np.inf, np.inf]])
    PB = np.array([[0.5, 2.0], [np.inf, np.inf]])
    IA = np.array([[0, -1], [-1, -1]])
    IB = np.array([[0, 1], [-1, -1]])
    GA = np.array([[100, -1], [-1, -1]])
    GB = np.array([[100, 200], [-1, -1]])

    counts = core._merge_topk_PI_global(PA, PB, IA, IB, GA, GB)

    npt.assert_array_equal(PA, np.array([[0.5, 2.0], [np.inf, np.inf]]))
    npt.assert_array_equal(IA, np.array([[100, 200], [-1, -1]]))
    npt.assert_array_equal(counts, np.array([2, 0]))


def test_merge_topk_global_truncates_duplicate_ids_before_other_ids():
    shard = {
        "P": np.array([[5.0, 5.0, 6.0, 7.0]]),
        "I": np.array([[0, 0, 1, 2]]),
        "G": np.array([[9, 9, 2, 1]]),
    }
    other = {
        "P": np.array([[0.5, 10.0]]),
        "I": np.array([[0, 1]]),
        "G": np.array([[9, 8]]),
    }

    P, I, counts = core.merge_topk_shards([shard, other], k=2)

    npt.assert_array_equal(P, np.array([[0.5, 6.0]]))
    npt.assert_array_equal(I, np.array([[9, 2]]))
    npt.assert_array_equal(counts, np.array([2]))

    P, I, counts = core.merge_topk_shards([shard], k=3)
    npt.assert_array_equal(P, np.array([[5.0, 6.0, np.inf]]))
    npt.assert_array_equal(I, np.array([[9, 2, -1]]))
    npt.assert_array_equal(counts, np.array([2]))


@pytest.mark.parametrize("k", [1, 2, 3, 4, 8, 16])
def test_merge_topk_global_direct_and_tree_match(k):
    n_rows = 137
    shards = _make_shards(n_rows, k, n_shards=5, n_ids=max(3, k))
    shards.insert(2, {"P": np.empty((n_rows, 0)), "I": np.empty((n_rows, 0))})

    expected_P, expected_I, expected_counts = _offline_expected(shards, k)
    P, I, counts = core.merge_topk_shards(shards, k=k)
    summary = _reduce_tree(shards, k)

    npt.assert_array_equal(P, expected_P)
    npt.assert_array_equal(I, expected_I)
    npt.assert_array_equal(counts, expected_counts)
    npt.assert_array_equal(summary["P"], expected_P)
    npt.assert_array_equal(summary["I"], expected_I)
    npt.assert_array_equal(summary["counts"], expected_counts)


def test_merge_topk_global_4500_rows_top3():
    n_rows = 4500
    k = 3
    shards = _make_shards(n_rows, k, n_shards=6, n_ids=11)

    expected_P, expected_I, expected_counts = _offline_expected(shards, k)
    P, I, counts = core.merge_topk_shards(shards, k=k)
    summary = _reduce_tree(shards, k)

    npt.assert_array_equal(P, expected_P)
    npt.assert_array_equal(I, expected_I)
    npt.assert_array_equal(counts, expected_counts)
    npt.assert_array_equal(summary["P"], expected_P)
    npt.assert_array_equal(summary["I"], expected_I)
    npt.assert_array_equal(summary["counts"], expected_counts)


def test_merge_topk_global_is_row_independent():
    shards = _make_shards(20, 3, n_shards=4, n_ids=6)
    P, I, counts = core.merge_topk_shards(shards, k=3)

    for shard in shards:
        shard["G"][1] = (shard["G"][1] + 1) % 6
    P_other, I_other, counts_other = core.merge_topk_shards(shards, k=3)

    npt.assert_array_equal(P[0], P_other[0])
    npt.assert_array_equal(I[0], I_other[0])
    npt.assert_array_equal(counts[0], counts_other[0])
    npt.assert_array_equal(P[2:], P_other[2:])
    npt.assert_array_equal(I[2:], I_other[2:])
    npt.assert_array_equal(counts[2:], counts_other[2:])


def test_merge_topk_PI_left_priority_still_reproducible():
    PA = np.array([[1.0, 2.0, 3.0], [0.5, 4.0, 5.0]])
    PB = np.array([[0.5, 3.5, 4.0], [0.5, 6.0, 7.0]])
    IA = np.array([[10, 11, 12], [20, 21, 22]])
    IB = np.array([[10, 13, 14], [20, 23, 24]])

    ref_P = PA.copy()
    ref_I = IA.copy()
    core._merge_topk_PI_impl(ref_P, PB.copy(), ref_I, IB.copy())

    cmp_P = PA.copy()
    cmp_I = IA.copy()
    core._merge_topk_PI(cmp_P, PB.copy(), cmp_I, IB.copy())

    npt.assert_array_equal(cmp_P, ref_P)
    npt.assert_array_equal(cmp_I, ref_I)
