"""Test explicit one-time claims on Cache."""

import errno
import shutil
import threading
import time
from unittest import mock

import pytest

import diskcache as dc


@pytest.fixture
def cache(tmp_path):
    cache = dc.Cache(str(tmp_path), disk_min_file_size=0)
    yield cache
    cache.close()


def test_claim_confirm(cache):
    value = b'abcd' * 2**10
    assert cache.set('key', value, tag='secret', retry=True)

    claim = cache.claim('key', retry=True)
    assert isinstance(claim, dc.Claim)
    assert claim.key == 'key'
    assert claim.token
    assert claim.active
    assert bool(claim)
    assert claim.tag == 'secret'
    assert claim.expire_time is None
    assert claim.size == len(value)
    assert claim.claimed_at is not None
    assert repr(claim).startswith('<Claim')

    assert cache.get('key') is None
    assert 'key' not in cache
    assert cache.pop('key', 'missing') == 'missing'
    assert list(cache.iterkeys()) == []
    assert cache.check() == []

    assert claim.get() == value
    assert claim.read() == value
    assert claim.fetch() == value
    assert claim.body() == value
    assert claim.value == value
    assert claim.has_body

    assert claim.confirm()
    assert claim.confirm()
    assert claim.confirmed
    assert not claim.active
    assert not bool(claim)
    assert claim.abandon() is False
    assert cache.get('key') is None
    assert cache.check() == []


def test_claim_missing(cache):
    assert cache.claim('missing') is None
    assert cache.claim('missing', 'default') == 'default'
    assert cache.consume('missing') is None
    assert cache.consume('missing', 'default') == 'default'


def test_claim_second_handle(cache):
    cache.set('key', 'value')
    first = cache.claim('key')
    second = cache.claim('key')
    assert first is not None
    assert second is None
    assert first.read() == 'value'
    assert first.confirm()
    assert cache.claim('key') is None


def test_claim_abandon_unread(cache):
    value = 'body' * 2**10
    cache.set('key', value)
    first = cache.claim('key')
    assert first is not None
    assert first.abandon()
    assert first.abandon()
    assert first.confirm() is False
    assert first.abandoned

    second = cache.claim('key', retry=True)
    assert second is not None
    assert second.read() == value
    assert second.confirm()
    assert cache.get('key') is None
    assert cache.check() == []


def test_claim_abandon_after_read(cache):
    cache.set('key', b'body' * 2**10)
    claim = cache.claim('key')
    assert claim.read() == b'body' * 2**10
    assert claim.abandon()
    assert not claim.active
    assert cache.claim('key') is None
    assert cache.get('key') is None
    assert cache.check() == []


def test_claim_read_failure_releases(cache):
    cache.set('key', b'body' * 2**10, retry=True)
    claim = cache.claim('key', retry=True)
    error = IOError(errno.ENOENT, 'gone')

    with mock.patch.object(cache.disk, 'fetch', side_effect=error):
        assert claim.read('missing') == 'missing'

    assert claim.abandon()
    assert cache.claim('key', retry=True) is not None


def test_claim_expired_between_phases(cache):
    cache.set('key', 'value', expire=0.01, retry=True)
    claim = cache.claim('key', retry=True)
    time.sleep(0.02)
    assert claim.read('missing') == 'missing'
    assert not claim.active
    assert cache.get('key') is None
    assert cache.claim('key') is None


def test_claim_read_file(cache):
    cache.set('key', b'body' * 2**10, retry=True)
    claim = cache.claim('key', retry=True)

    with claim.read(read=True) as reader:
        assert reader.read() == b'body' * 2**10

    assert claim.confirm()


def test_claim_context_manager(cache):
    cache.set('key', 'value')

    with cache.claim('key') as claim:
        assert claim.read() == 'value'

    assert cache.claim('key') is None
    assert cache.check() == []

    cache.set('other', 'value')
    with cache.claim('other') as claim:
        assert claim.read() == 'value'
        assert claim.confirm()

    assert cache.claim('other') is None


def test_claim_context_manager_error(cache):
    cache.set('key', 'value')

    with pytest.raises(ValueError):
        with cache.claim('key') as claim:
            assert claim is not None
            raise ValueError

    assert cache.claim('key') is not None


def test_claim_retry(cache):
    cache.set('key', 'value')
    claim = cache.claim('key')
    assert claim.retry() is claim
    assert claim.abandon()
    other = claim.retry()
    assert other is not None
    assert other.read() == 'value'
    assert other.confirm()


def test_claim_set_replaces(cache):
    cache.set('key', 'old')
    claim = cache.claim('key')
    assert cache.set('key', 'new') == 1
    assert claim.read() == 'new' or claim.read() is None
    assert cache.get('key') == 'new'
    assert cache.claim('key') is not None


def test_cache_confirm_and_release(cache):
    cache.set('one', 'value')
    claim = cache.claim('one')
    assert cache.confirm(claim)
    assert cache.get('one') is None

    cache.set('two', 'value')
    claim = cache.claim('two')
    assert cache.release(claim)
    assert cache.get('two') == 'value'


def test_claim_confirm_replaced(cache):
    cache.set('key', 1)
    claim = cache.claim('key')
    assert claim.read() == 1
    assert cache.incr('key') == 2
    assert claim.confirm()
    assert cache.get('key') == 2
    assert cache.check() == []


def test_claim_abandon_replaced(cache):
    cache.set('key', 1)
    claim = cache.claim('key')
    assert claim.read() == 1
    assert cache.incr('key')
    assert claim.abandon()
    assert cache.get('key') == 2

    other = cache.claim('key', retry=True)
    assert other.read() == 2
    assert other.confirm()


def test_claim_delete(cache):
    cache.set('key', 'value')
    claim = cache.claim('key')
    assert cache.delete('key')
    assert claim.read() is None
    assert cache.claim('key') is None


def test_claim_clear(cache):
    cache.set('key', b'body' * 2**10, retry=True)
    claim = cache.claim('key', retry=True)
    assert cache.clear(retry=True) == 1
    assert claim.confirm() is False
    assert cache.check() == []


def test_claim_two_cache_handles(cache, tmp_path):
    cache.set('key', b'body' * 2**10, retry=True)
    other = dc.Cache(str(tmp_path), disk_min_file_size=0)
    barrier = threading.Barrier(2)
    results = []

    def run(candidate):
        barrier.wait()
        results.append(candidate.claim('key', retry=True))

    threads = [
        threading.Thread(target=run, args=(candidate,))
        for candidate in (cache, other)
    ]

    for thread in threads:
        thread.start()

    for thread in threads:
        thread.join()

    assert sum(result is not None for result in results) == 1
    other.close()


def test_consume(cache):
    cache.set('small', 'value')
    cache.set('large', b'body' * 2**10, retry=True)
    assert cache.consume('small') == 'value'
    assert cache.get('small') is None
    assert cache.consume('missing') is None

    with cache.consume('large', read=True) as reader:
        assert reader.read() == b'body' * 2**10

    assert cache.claim('large') is None


def test_fanout_claim(tmp_path):
    cache = dc.FanoutCache(str(tmp_path), shards=2, disk_min_file_size=0)
    cache.set('key', 'value', retry=True)
    claim = cache.claim('key', retry=True)
    assert claim is not None
    assert claim.read() == 'value'
    assert claim.confirm()
    assert cache.consume('missing') is None
    shutil.rmtree(cache.directory, ignore_errors=True)
