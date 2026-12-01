import pytest

from taxii2client.exceptions import InvalidArgumentsError, QuotaExceededError
from taxii2client.quota import (
    CONFIRMED, QuotaManager, RELEASED, SETTLED,
)


class FakeClock(object):
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def manager(clock):
    return QuotaManager(default_limit=10, default_window_seconds=60,
                        clock=clock)


def test_reserve_confirm_and_usage(manager):
    reservation = manager.reserve("collection-a", 4)

    assert manager.usage("collection-a") == 4
    assert manager.available("collection-a") == 6

    reservation.confirm()
    assert reservation.state == CONFIRMED
    assert manager.usage("collection-a") == 4


def test_release_restores_capacity(manager):
    reservation = manager.reserve("collection-a", 4)
    reservation.release(3)

    assert manager.usage("collection-a") == 1
    assert reservation.released == 3

    reservation.release()
    assert reservation.state == RELEASED
    assert manager.usage("collection-a") == 0
    assert manager.available("collection-a") == 10


def test_settle_partial_success(manager):
    reservation = manager.reserve("collection-a", 5)
    reservation.settle(accepted=3, rejected=2)

    assert reservation.state == SETTLED
    assert reservation.confirmed == 3
    assert reservation.released == 2
    assert manager.usage("collection-a") == 3
    assert manager.available("collection-a") == 7


def test_settle_requires_exact_counts(manager):
    reservation = manager.reserve("collection-a", 5)

    with pytest.raises(InvalidArgumentsError):
        reservation.settle(accepted=3, rejected=1)

    # Nothing was changed by the failed settlement.
    assert manager.usage("collection-a") == 5


def test_quota_exceeded_charges_nothing(manager):
    manager.reserve("collection-a", 8)

    with pytest.raises(QuotaExceededError):
        manager.reserve("collection-a", 3)

    assert manager.usage("collection-a") == 8
    assert manager.available("collection-a") == 2


def test_window_expiry_reclaims_capacity(manager, clock):
    manager.reserve("collection-a", 10)
    assert manager.available("collection-a") == 0

    clock.advance(61)

    assert manager.usage("collection-a") == 0
    assert manager.available("collection-a") == 10


def test_release_after_window_expiry_does_not_go_negative(manager, clock):
    reservation = manager.reserve("collection-a", 4)
    clock.advance(61)
    assert manager.usage("collection-a") == 0

    reservation.release()

    assert manager.usage("collection-a") == 0
    assert reservation.state == RELEASED


def test_shared_pool_is_reserved_atomically(manager):
    manager.create_shared_pool("shared", limit=5, window_seconds=60)
    manager.attach_to_shared_pool("collection-b", "shared")

    reservation = manager.reserve("collection-b", 3)

    assert manager.usage("collection-b") == 3
    assert manager.usage("shared") == 3
    assert reservation.bucket_names == ("collection-b", "shared")

    # Only two shared slots remain; the pool blocks the larger reservation
    # even though the collection's own bucket could hold it.
    with pytest.raises(QuotaExceededError):
        manager.reserve("collection-b", 3)

    # The failed reservation must not have touched either bucket.
    assert manager.usage("collection-b") == 3
    assert manager.usage("shared") == 3


def test_shared_pool_release_returns_every_share(manager):
    manager.create_shared_pool("shared", limit=5, window_seconds=60)
    manager.attach_to_shared_pool("collection-b", "shared")

    reservation = manager.reserve("collection-b", 4)
    reservation.settle(accepted=1, rejected=3)

    assert manager.usage("collection-b") == 1
    assert manager.usage("shared") == 1
    assert manager.available("shared") == 4


def test_concurrent_reservations_cannot_double_spend(manager):
    import threading

    manager.configure_collection("hot", limit=10, window_seconds=60)
    barrier = threading.Barrier(8)
    results = []

    def worker():
        barrier.wait()
        try:
            manager.reserve("hot", 2)
            results.append(True)
        except QuotaExceededError:
            results.append(False)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert sum(results) == 5
    assert manager.usage("hot") == 10


def test_unlimited_bucket(clock):
    manager = QuotaManager(default_limit=None, default_window_seconds=60,
                           clock=clock)
    reservation = manager.reserve("open", 1000)

    assert manager.available("open") == float("inf")
    reservation.confirm()
    assert manager.usage("open") == 1000


def test_invalid_configuration_and_arguments(manager):
    with pytest.raises(InvalidArgumentsError):
        manager.configure_collection("bad", limit=-1)

    with pytest.raises(InvalidArgumentsError):
        manager.create_shared_pool("bad-pool", limit=-1)

    with pytest.raises(InvalidArgumentsError):
        manager.attach_to_shared_pool("collection-a", "missing-pool")

    with pytest.raises(InvalidArgumentsError):
        manager.reserve("collection-a", 0)
