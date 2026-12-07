"""Test the retraction protocol and deferred value file reclamation."""

import os
import os.path as op
import pathlib
import subprocess as sp
import sys
import threading

import pytest

import diskcache as dc


def make_cache(directory, shards=4):
    return dc.FanoutCache(
        str(directory), shards=shards, disk_min_file_size=1024
    )


def test_retract_open_handle_and_reopen(tmp_path):
    directory = tmp_path / 'cache'
    cache = make_cache(directory)
    body = b'work-order-body-' * 4096
    other = b'other-work-order-' * 4096

    assert cache.set('work-1', body)
    assert cache.set('work-2', other)

    handle = cache.read('work-1')
    path = handle.name
    assert op.exists(path)
    assert handle.read(16) == body[:16]

    assert cache.retraction_generation('work-1') == 0
    assert cache.retract('work-1', retry=True)
    assert cache.retraction_generation('work-1') == 1

    assert cache.get('work-1') is None
    assert 'work-1' not in cache
    assert cache.get('work-2') == other

    with pytest.raises(KeyError):
        cache.read('work-1')

    pending = cache.pending_reclaims('work-1')
    assert len(pending) == 1
    record = pending[0]
    assert record.path == path
    assert record.filename in handle.name
    assert record == path
    assert record == record.filename
    assert record == pathlib.Path(path)
    assert os.path.exists(record)
    assert record.generation == 1
    assert record.in_use is True
    assert cache.pending_reclaims() == pending
    assert cache.volume() > 0
    assert cache.check() == []

    cache.close()
    reopened = make_cache(directory)

    assert reopened.get('work-1') is None
    assert 'work-1' not in reopened
    assert reopened.get('work-2') == other
    assert reopened.retraction_generation('work-1') == 1

    pending = reopened.pending_reclaims('work-1')
    assert len(pending) == 1
    assert pending[0].path == path
    assert pending[0].in_use is True

    assert reopened.reclaim(retry=True) == 0
    assert op.exists(path)
    assert len(reopened.pending_reclaims('work-1')) == 1

    handle.close()

    pending = reopened.pending_reclaims('work-1')
    assert len(pending) == 1
    assert pending[0].in_use is False

    assert reopened.reclaim(retry=True) == 1
    assert not op.exists(path)
    assert reopened.pending_reclaims('work-1') == []
    assert reopened.check() == []

    assert not reopened.set('work-1', body)
    assert not reopened.add('work-1', body)
    assert reopened.get('work-1') is None

    reopened.close()


def test_retract_survives_crash_reopen(tmp_path):
    directory = tmp_path / 'cache'

    script = '''
import os
import sys
from diskcache import FanoutCache

cache = FanoutCache(
    sys.argv[1], shards=4, disk_min_file_size=1024
)
body = b'crash-body-' * 4096
assert cache.set('work-1', body)
assert cache.set('work-2', b'other-' * 4096)
assert cache.retract('work-1', retry=True)
os._exit(0)
'''

    result = sp.run(
        [sys.executable, '-c', script, str(directory)],
        cwd=op.dirname(op.dirname(op.abspath(__file__))),
        check=False,
    )
    assert result.returncode == 0

    cache = make_cache(directory)
    assert cache.get('work-1') is None
    assert 'work-1' in cache.retracted_keys()
    assert cache.get('work-2') is not None
    assert cache.retraction_generation('work-1') == 1

    pending = cache.pending_reclaims('work-1')
    assert len(pending) == 1
    path = pending[0].path
    assert op.exists(path)

    assert cache.reclaim(retry=True) == 1
    assert not op.exists(path)
    assert cache.pending_reclaims('work-1') == []
    assert cache.check() == []
    cache.close()


def test_concurrent_set_cannot_cross_retraction(tmp_path):
    directory = tmp_path / 'cache'
    cache = make_cache(directory, shards=1)
    shard = cache._shards[0]

    assert cache.set('work-1', b'old-' * 4096)

    entered = threading.Event()
    release = threading.Event()
    results = []
    errors = []

    store = shard.disk.store

    def slow_store(value, read, key=None):
        result = store(value, read, key=key)
        entered.set()
        release.wait(5)
        return result

    def writer():
        try:
            results.append(shard.set('work-1', b'new-' * 4096, retry=True))
        except Exception as error:  # pragma: no cover - test diagnostics
            errors.append(error)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(shard.disk, 'store', slow_store)
        thread = threading.Thread(target=writer)
        thread.start()
        assert entered.wait(5)
        assert cache.retract('work-1', retry=True)
        release.set()
        thread.join(5)

    assert not thread.is_alive()
    assert errors == []
    assert results == [False]
    assert cache.get('work-1') is None
    assert cache.retraction_generation('work-1') == 1
    assert cache.check() == []
    cache.close()


def test_cache_retract_generation_and_reclaim(tmp_path):
    with dc.Cache(str(tmp_path / 'cache'), disk_min_file_size=1024) as cache:
        body = b'cache-body-' * 4096
        assert cache.set('work-1', body)
        handle = cache.read('work-1')
        path = handle.name

        assert cache.retract('work-1', retry=True)
        assert cache.is_retracted('work-1')
        assert cache.retract('work-1', retry=True)
        assert cache.generation('work-1') == 2

        assert cache.get('work-1') is None
        assert cache.pending_reclaims()[0].path == path
        assert cache.reclaim(retry=True) == 0

        handle.close()
        assert cache.reclaim(retry=True) == 1
        assert cache.pending_reclaims() == []
        assert cache.check() == []


def test_retract_missing_key_and_multiple_readers(tmp_path):
    with dc.Cache(str(tmp_path / 'cache'), disk_min_file_size=1024) as cache:
        assert cache.retract('missing', retry=True)
        assert cache.retracted_keys() == ['missing']
        assert cache.pending_reclaims() == []
        assert cache.pending_reclaim_details() == []

        assert not cache.set('missing', b'x')
        assert not cache.add('missing', b'x')
        assert not cache.touch('missing')
        assert cache.incr('missing') is None
        assert cache.pop('missing', 'default') == 'default'
        assert not cache.delete('missing')

        with pytest.raises(KeyError):
            cache.incr('missing', default=None)

        body = b'multi-reader-' * 4096
        assert cache.set('work-1', body)
        first = cache.read('work-1')
        second = cache.read('work-1')
        assert cache.retract('work-1', retry=True)

        details = cache.pending_reclaim_details('work-1')
        assert len(details) == 1
        assert details[0]['in_use'] is True
        assert details[0]['path'] == first.name
        assert os.path.exists(details[0]['path'])

        assert cache.reclaim(retry=True) == 0
        first.close()
        assert cache.reclaim(retry=True) == 0
        second.close()
        assert cache.reclaim(retry=True) == 1
        assert cache.check() == []
