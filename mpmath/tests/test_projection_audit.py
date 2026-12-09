import pytest

import mpmath as mp
from mpmath import matrix


def _full_matrix():
    A = matrix([[4, 1, 0],
                [1, 5, 1],
                [0, 1, 6],
                [2, 3, 4]])
    x = matrix([1, -2, 3])
    return A, A * x


def test_rank_profile_is_invariant_to_permutation_and_units():
    A, _ = _full_matrix()
    profile = mp.rank_profile(A)
    assert profile['rank_status'] == 'full'
    assert profile['effective_rank'] == 3

    permutation = matrix([[0, 0, 1],
                         [1, 0, 0],
                         [0, 1, 0]])
    permuted = mp.rank_profile(A * permutation)
    assert permuted['rank_status'] == 'full'
    assert permuted['effective_rank'] == 3
    for left, right in zip(sorted(profile['relative_singular_values']),
                           sorted(permuted['relative_singular_values'])):
        assert abs(left - right) < mp.mpf('1e-12')

    units = mp.diag([mp.mpf('100'), mp.mpf('1'), mp.mpf('0.001')])
    scaled = mp.rank_profile(A * units)
    assert scaled['rank_status'] == 'full'
    assert scaled['effective_rank'] == 3
    for left, right in zip(sorted(profile['relative_singular_values']),
                           sorted(scaled['relative_singular_values'])):
        assert abs(left - right) < mp.mpf('1e-10')


def test_full_rank_audit_matches_high_precision_reference():
    A, b = _full_matrix()
    report = mp.projection_audit(A, b)
    fast_report = mp.projection_audit(A, b, fast=True)

    assert report['status'] == 'confirmed'
    assert fast_report['status'] == 'confirmed'
    assert report['fit_residual'] < mp.mpf('1e-12')
    assert fast_report['fit_residual'] < 1e-12

    with mp.workdps(60):
        reference_x, _ = mp.qr_solve(A, b)
        reference_residual = mp.norm(mp.residual(A, reference_x, b), 2)

    assert abs(float(report['fit_residual']) - float(reference_residual)) < 1e-8
    assert abs(fast_report['fit_residual'] - float(reference_residual)) < 1e-8


def test_rank_unidentified_is_pending_despite_small_residual():
    A = matrix([[1, 2, 1],
                [2, 3, 2],
                [4, 5, 4],
                [1, 1, 1]])
    b = A * matrix([1, 2, 3])

    report = mp.projection_audit(A, b)
    assert report['status'] == 'pending'
    assert report['decision'] == 'rank_unidentifiable'
    assert report['fit_residual'] is None

    fast_report = mp.projection_audit(A, b, fast=True)
    assert fast_report['status'] == 'pending'


def test_near_dependent_direction_stays_pending_after_reorder_and_scale():
    with mp.workdps(24):
        epsilon = mp.mpf('1e-25')
        A = matrix([[1, 1],
                    [1, 1 + epsilon],
                    [1, 1 - epsilon]])
        b = matrix([2, 2 + epsilon, 2 - epsilon])
        permutation = matrix([[0, 1], [1, 0]])
        scale = mp.diag([mp.mpf('1'), mp.mpf('100000')])

        reports = [
            mp.projection_audit(A, b),
            mp.projection_audit(A * permutation, b),
            mp.projection_audit(A * scale, b),
        ]

    assert all(report['status'] == 'pending' for report in reports)
    assert all(report['effective_rank'] < 2 for report in reports)


def test_batch_chunking_preserves_request_verdicts():
    full_A, full_b = _full_matrix()
    deficient_A = matrix([[1, 1], [2, 2], [3, 3]])
    deficient_b = matrix([2, 4, 6])
    requests = [
        {'id': 'full', 'A': full_A, 'b': full_b},
        {'id': 'duplicate', 'A': deficient_A, 'b': deficient_b},
        {'id': 'full-fast', 'A': full_A, 'b': full_b, 'options': {'fast': True}},
    ]

    direct = [mp.projection_audit(request['A'], request['b'],
                                 **request.get('options', {}))
              for request in requests]
    for chunk_size in (1, 2, 3):
        batch = mp.projection_audit_batch(requests, chunk_size=chunk_size)
        assert batch['count'] == 3
        assert [report['request_id'] for report in batch['reports']] == \
            ['full', 'duplicate', 'full-fast']
        assert [report['status'] for report in batch['reports']] == \
            [report['status'] for report in direct]


def test_residual_above_explicit_limit_is_rejected():
    A = matrix([[1, 0], [0, 1], [1, 1]])
    b = matrix([0, 0, 10])
    report = mp.projection_audit(A, b, residual_tol=mp.mpf('1e-6'))
    assert report['status'] == 'rejected'
    assert report['decision'] == 'residual_above_tolerance'
    assert report['fit_residual'] > mp.mpf('1')


def test_rank_relative_tolerance_supports_scaled_matrices():
    scaled_identity = mp.mpf('1e-30') * mp.eye(3)
    assert mp.rank(scaled_identity, rtol=mp.mpf('1e-12')) == 3
    assert mp.rank(matrix([[1, 0], [0, 0]]), rtol=mp.mpf('1e-12')) == 1


def test_invalid_shape_is_rejected():
    with pytest.raises(ValueError):
        mp.rank_profile(matrix(2, 3))
    with pytest.raises(ValueError):
        mp.projection_audit_batch([], chunk_size=0)
