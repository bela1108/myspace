"""Regression tests for version-aware, scope-isolated sharing caches."""

import pytest

import opt_einsum as oe
from opt_einsum.sharing import CacheScope, SharingCache, _key_scope

np = pytest.importorskip("numpy")


EQUATION = "ij,jk->ik"
MIB = 1024 * 1024


def test_in_place_buffer_refill_does_not_reuse_stale_result() -> None:
    left = np.eye(8)
    right = np.ones((8, 8))
    cache = SharingCache(max_bytes=None)

    with oe.shared_intermediates(cache):
        reviewed = oe.contract(EQUATION, left, right).copy()
        right[:] = 2.0
        refreshed = oe.contract(EQUATION, left, right)

    np.testing.assert_allclose(reviewed, np.ones((8, 8)))
    np.testing.assert_allclose(refreshed, np.full((8, 8), 2.0))
    np.testing.assert_allclose(refreshed, left @ right)
    assert cache.stats()["misses"] >= 4


def test_plain_dict_cache_also_detects_buffer_refill() -> None:
    left = np.eye(4)
    right = np.ones((4, 4))
    cache: dict = {}

    with oe.shared_intermediates(cache):
        first = oe.contract(EQUATION, left, right)
        right[:] = 3.0
        second = oe.contract(EQUATION, left, right)

    np.testing.assert_allclose(first, np.ones((4, 4)))
    np.testing.assert_allclose(second, np.full((4, 4), 3.0))


def test_repeated_legal_request_reuses_operations() -> None:
    left = np.eye(16)
    right = np.ones((16, 16))
    cache = SharingCache(max_bytes=None)

    with oe.shared_intermediates(cache):
        first = oe.contract(EQUATION, left, right)
        first_stats = cache.stats()
        second = oe.contract(EQUATION, left, right)
        second_stats = cache.stats()

    np.testing.assert_allclose(first, np.ones((16, 16)))
    np.testing.assert_allclose(second, first)
    assert second_stats["misses"] == first_stats["misses"]
    assert second_stats["hits"] > first_stats["hits"]


def test_scope_isolation_purge_and_closed_scope() -> None:
    cache = SharingCache(max_bytes=None)
    left = np.eye(8)
    right_v1 = np.ones((8, 8))
    right_v2 = np.full((8, 8), 2.0)

    scope_v1 = CacheScope("session-1", authorization_id="authorization-v1")
    scope_v2 = CacheScope("session-2", authorization_id="authorization-v2")

    with oe.shared_intermediates(cache, scope=scope_v1):
        result_v1 = oe.contract(EQUATION, left, right_v1)
    with oe.shared_intermediates(cache, scope=scope_v2):
        result_v2 = oe.contract(EQUATION, left, right_v2)

    np.testing.assert_allclose(result_v1, np.ones((8, 8)))
    np.testing.assert_allclose(result_v2, np.full((8, 8), 2.0))
    assert any(_key_scope(key) == scope_v1.namespace for key in cache)
    assert any(_key_scope(key) == scope_v2.namespace for key in cache)

    removed = scope_v1.close(cache)
    assert removed > 0
    assert not any(_key_scope(key) in scope_v1._namespaces for key in cache)

    new_session = CacheScope("session-3", authorization_id="authorization-v1")
    with oe.shared_intermediates(cache, scope=new_session):
        result_new_session = oe.contract(EQUATION, left, right_v1)
    np.testing.assert_allclose(result_new_session, np.ones((8, 8)))
    assert not any(_key_scope(key) == scope_v1.namespace for key in cache)

    with pytest.raises(PermissionError):
        with oe.shared_intermediates(cache, scope=scope_v1):
            pass


def test_authorization_reissue_with_buffer_refill() -> None:
    cache = SharingCache(max_bytes=None)
    coefficients = np.eye(64)
    query = np.ones((64, 64))
    scope = CacheScope("review-session", authorization_id="coefficient-v1")

    with oe.shared_intermediates(cache, scope=scope):
        reviewed = oe.contract(EQUATION, coefficients, query).copy()

    coefficients[:] = 2.0 * np.eye(64)
    scope.reissue(authorization_id="coefficient-v2", generation=2)

    with oe.shared_intermediates(cache, scope=scope):
        refreshed = oe.contract(EQUATION, coefficients, query)

    np.testing.assert_allclose(reviewed, np.ones((64, 64)))
    np.testing.assert_allclose(refreshed, 2.0 * np.eye(64) @ query)
    assert not np.allclose(refreshed, reviewed)

    removed = scope.close(cache)
    assert removed > 0
    assert cache.cache_bytes() == 0


def test_256_interleaved_64_by_64_queries_match_cold_and_bound_memory() -> None:
    rng = np.random.default_rng(20261209)
    parameters = {
        "A": (rng.normal(size=(64, 64)), rng.normal(size=(64, 64))),
        "B": (rng.normal(size=(64, 64)), rng.normal(size=(64, 64))),
    }
    references = {side: oe.contract(EQUATION, *operands) for side, operands in parameters.items()}

    cache = SharingCache(max_bytes=8 * MIB)
    scopes = {side: CacheScope("interleaved-review", authorization_id=f"parameters-{side}") for side in parameters}
    results = []

    for index in range(256):
        side = "A" if index % 2 == 0 else "B"
        with oe.shared_intermediates(cache, scope=scopes[side]):
            results.append(oe.contract(EQUATION, *parameters[side]))

    for index, (side, result) in enumerate(zip(range(256), results)):
        expected_side = "A" if index % 2 == 0 else "B"
        np.testing.assert_allclose(result, references[expected_side], rtol=1e-12, atol=1e-12)

    assert cache.cache_bytes() < 8 * MIB
    assert cache.stats()["hits"] >= 500


def test_sharing_cache_lru_enforces_byte_budget() -> None:
    cache = SharingCache(max_bytes=4096)

    for index in range(20):
        cache[("unit", "result", index)] = np.full((8, 8), float(index))

    assert cache.cache_bytes() <= 4096
    assert len(cache) <= 8
    assert ("unit", "result", 19) in cache
    assert ("unit", "result", 0) not in cache


def test_scoped_intermediates_purges_on_exit() -> None:
    cache = SharingCache(max_bytes=None)
    left = np.ones((4, 4))
    right = np.eye(4)

    with oe.scoped_intermediates("helper-session", cache) as (active_cache, scope):
        result = oe.contract(EQUATION, left, right)
        namespace = scope.namespace
        assert result.shape == (4, 4)
        assert any(_key_scope(key) == namespace for key in active_cache)

    assert scope.closed
    assert not any(_key_scope(key) == namespace for key in cache)
    assert cache.cache_bytes() == 0
