import pytest

from dtaidistance import dtw, util_numpy


numpyonly = pytest.mark.skipif("util_numpy.test_without_numpy()")


BLOCKS = [
    None,
    ((0, 8), (0, 8)),                 # upper half of the full matrix
    ((1, 5), (3, 7)),                 # partial overlap, upper half
    ((1, 5), (3, 7), False),          # partial overlap, asymmetric
    ((2, 6), (2, 6)),                 # partial overlap on the diagonal
    ((4, 8), (0, 6)),
    ((0, 8), (2, 8)),
]


def _series():
    np = util_numpy.np
    rng = np.random.default_rng(7)
    return [rng.normal(size=length) for length in [12, 9, 15, 7, 11, 14, 10, 13]]


def _compact(series, block, use_c):
    return dtw.distance_matrix(series, block=block, compact=True, use_c=use_c)


def _reference(series, compact, block, use_c):
    if block is not None and len(block) > 2 and block[2] is False:
        return dtw.distances_array_to_matrix(compact, len(series), block=block)
    return dtw.distance_matrix(series, block=block, compact=False, use_c=use_c)


@numpyonly
@pytest.mark.parametrize('block', BLOCKS)
@pytest.mark.parametrize('use_c', [False, True])
def test_blocks_match_full_reference(block, use_c):
    np = util_numpy.np
    series = _series()
    compact = _compact(series, block, use_c)
    reference = _reference(series, compact, block, use_c)

    for block_rows in [1, 3, 8]:
        blocks = list(dtw.distance_matrix_blocks(
            dists=compact, nb_series=len(series), block=block,
            block_rows=block_rows, top_k=3, use_c=use_c))
        assert blocks
        for result in blocks:
            assert result.values.shape == (len(result.rows), len(result.cols))
            assert np.all(np.isinf(result.values[~result.mask]))
            rows, cols = np.meshgrid(result.rows, result.cols, indexing='ij')
            assert np.allclose(
                result.values[result.mask],
                reference[rows[result.mask], cols[result.mask]])


@numpyonly
@pytest.mark.parametrize('block', BLOCKS)
def test_topk_matches_bruteforce(block):
    np = util_numpy.np
    series = _series()
    compact = _compact(series, block, use_c=True)
    for result in dtw.distance_matrix_blocks(
            dists=compact, nb_series=len(series), block=block,
            block_rows=2, top_k=3, use_c=True):
        for i, row in enumerate(result.rows):
            visited = result.mask[i] & (result.cols != row)
            cols = result.cols[visited]
            values = result.values[i, visited]
            order = np.lexsort((cols, values))[:3]
            expected_cols = cols[order]
            expected_values = values[order]
            got_cols = result.topk_indices[i][result.topk_indices[i] >= 0]
            got_values = result.topk_distances[i][:len(got_cols)]
            assert np.array_equal(got_cols, expected_cols)
            assert np.allclose(got_values, expected_values)


@numpyonly
@pytest.mark.parametrize('block', BLOCKS)
def test_row_topk_stream(block):
    np = util_numpy.np
    series = _series()
    compact = _compact(series, block, use_c=True)
    expected_rows = list(dtw.distance_matrix_blocks(
        dists=compact, nb_series=len(series), block=block,
        block_rows=1, top_k=4, use_c=True))
    records = list(dtw.iter_distance_topk(
        dists=compact, nb_series=len(series), block=block, k=4, use_c=True))
    assert len(records) == len(expected_rows)
    for record, result in zip(records, expected_rows):
        assert record.row == result.rows[0]
        got_cols = record.indices
        expected_cols = result.topk_indices[0][result.topk_indices[0] >= 0]
        assert np.array_equal(got_cols, expected_cols)
        assert np.allclose(record.distances, result.topk_distances[0, :len(got_cols)])


@numpyonly
def test_accepts_compact_array_types():
    np = util_numpy.np
    series = _series()
    block = ((1, 5), (3, 7), False)
    compact = _compact(series, block, use_c=True)
    reference = _reference(series, compact, block, use_c=True)
    variants = [compact, np.asarray(compact), list(compact)]
    for dists in variants:
        for result in dtw.distance_matrix_blocks(
                dists=dists, nb_series=len(series), block=block, block_rows=3):
            rows, cols = np.meshgrid(result.rows, result.cols, indexing='ij')
            assert np.allclose(
                result.values[result.mask],
                reference[rows[result.mask], cols[result.mask]])


@numpyonly
def test_compact_length_is_validated():
    np = util_numpy.np
    series = _series()
    block = ((1, 5), (3, 7))
    compact = _compact(series, block, use_c=True)
    with pytest.raises(ValueError, match='expected'):
        list(dtw.distance_matrix_blocks(
            dists=np.asarray(compact)[:-1], nb_series=len(series), block=block))


@numpyonly
def test_empty_block_yields_nothing():
    np = util_numpy.np
    series = _series()
    block = ((4, 8), (0, 4))
    compact = _compact(series, block, use_c=True)
    assert len(compact) == 0
    assert list(dtw.distance_matrix_blocks(
        dists=compact, nb_series=len(series), block=block)) == []
