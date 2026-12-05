"""Tests for case-scoped frozen cache copies."""

import os
import os.path as op
import sqlite3
from unittest import mock

import pytest

import diskcache as dc


class Clock:
    """Small controllable clock for deterministic expiry tests."""

    def __init__(self, now):
        self.now = now

    def time(self):
        return self.now


@pytest.fixture
def clock():
    value = Clock(1000.0)
    with mock.patch('diskcache.core.time.time', value.time):
        yield value


def test_freeze_survives_expire_and_reopen(tmp_path, clock):
    value = b'frozen-value' * 32
    directory = str(tmp_path)

    with dc.Cache(directory, disk_min_file_size=32) as cache:
        assert cache.set('frozen', value, expire=50, tag='case') is True
        assert cache.freeze('frozen', case='case-7') is True
        assert cache.frozen_count('case-7') == 1
        assert cache.get('frozen', frozen=True, case='case-7') == value

        info = cache.frozen_info('frozen', case='case-7')
        filename = info['filename']
        full_path = op.join(directory, filename)
        assert op.exists(full_path)

        clock.now = 1051.0
        assert cache.expire() == 1
        assert cache.get('frozen') is None
        assert cache.get_frozen('frozen', case='case-7') == value
        assert op.exists(full_path)

    with dc.Cache(directory, disk_min_file_size=32) as cache:
        assert cache.get_frozen('frozen', case='case-7') == value
        assert cache.frozen_info('frozen', case='case-7') == info
        assert cache.is_frozen('frozen', case='case-7') is True


def test_thaw_restores_remaining_ttl_and_file(tmp_path, clock):
    directory = str(tmp_path)
    value = b'blob-data' * 128

    with dc.Cache(directory, disk_min_file_size=32) as cache:
        assert cache.set('key', value, expire=40)
        assert cache.freeze('key', case='case-1')
        filename = cache.frozen_info('key', case='case-1')['filename']
        full_path = op.join(directory, filename)

        clock.now = 1100.0
        assert cache.expire() == 1
        assert cache.thaw('key', case='case-1') == 1

        restored, expire_time = cache.get('key', expire_time=True)
        assert restored == value
        assert expire_time == 1140.0
        assert op.exists(full_path)

        clock.now = 1200.0
        assert cache.expire() == 1
        assert cache.get('key') is None
        assert not op.exists(full_path)


def test_frozen_copy_is_read_only(tmp_path, clock):
    directory = str(tmp_path)
    original = b'original' * 64
    replacement = b'replacement' * 64

    with dc.Cache(directory, disk_min_file_size=32) as cache:
        cache.set('key', original, expire=100)
        cache.freeze('key', case='case-a')
        cache.set('key', replacement, expire=100)

        assert cache.get('key') == replacement
        assert cache.get_frozen('key', case='case-a') == original

        clock.now = 1050.0
        cache.thaw('key', case='case-a')
        assert cache.get('key') == replacement


def test_shared_file_kept_until_all_cases_thawed(tmp_path, clock):
    directory = str(tmp_path)
    value = b'shared' * 128

    with dc.Cache(directory, disk_min_file_size=32) as cache:
        cache.set('key', value, expire=50)
        assert cache.freeze('key', case='case-a')
        assert cache.freeze('key', case='case-b')
        filename = cache.frozen_info('key', case='case-a')['filename']
        full_path = op.join(directory, filename)

        clock.now = 1100.0
        assert cache.thaw('key', case='case-a') == 1
        assert cache.get_frozen('key', case='case-b') == value
        assert op.exists(full_path)

        assert cache.thaw('key', case='case-b') == 1
        assert op.exists(full_path)

        clock.now = 1200.0
        assert cache.expire() == 1
        assert not op.exists(full_path)


def test_clear_preserves_frozen_by_default(tmp_path, clock):
    directory = str(tmp_path)
    value = b'clear' * 128

    with dc.Cache(directory, disk_min_file_size=32) as cache:
        cache.set('key', value, expire=50)
        cache.freeze('key', case='case')
        assert cache.clear() == 1
        assert cache.get_frozen('key', case='case') == value
        assert cache.clear(include_frozen=True) == 1
        assert cache.frozen_count() == 0


def test_cleanup_error_does_not_disable_expiry(tmp_path, clock):
    directory = str(tmp_path)

    with dc.Cache(directory, disk_min_file_size=32) as cache:
        cache.set('a', b'a' * 128, expire=10)
        cache.set('b', b'b' * 128, expire=10)
        clock.now = 1100.0

        def fail(_filename):
            raise sqlite3.OperationalError('database is locked')

        with mock.patch.object(cache, '_file_referenced', side_effect=fail):
            assert cache.expire() == 2

        assert cache.get('a') is None
        assert cache.get('b') is None
        assert cache.cull_limit == dc.DEFAULT_SETTINGS['cull_limit']

        warnings = cache.check(fix=True)
        assert any(
            'unknown file' in str(warning.message) for warning in warnings
        )


def _shard_for(cache, key):
    return cache._shards[cache._hash(key) % cache._count]


def _filename_for(shard, key):
    db_key, raw = shard.disk.put(key)
    select = 'SELECT filename FROM Cache WHERE key = ? AND raw = ?'
    row = shard._sql(select, (db_key, raw)).fetchone()
    return None if row is None else row[0]


def test_two_shards_three_objects_case_freeze(tmp_path, clock):
    directory = str(tmp_path)
    duplicate = b'duplicate-blob' * 256
    early = b'early-blob' * 256

    cache = dc.FanoutCache(
        directory, shards=2, disk_min_file_size=32
    )

    retained = 'retained-0'
    assert cache.set(retained, duplicate, expire=50)
    retained_shard = _shard_for(cache, retained)

    other = None

    for number in range(100):
        key = 'duplicate-%d' % number
        shard = _shard_for(cache, key)

        if shard is not retained_shard:
            other = key
            break

    assert other is not None
    assert cache.set(other, duplicate, expire=50)

    third = 'early-0'
    assert cache.set(third, early, expire=30)

    assert cache.freeze(retained, case='case-1')
    assert cache.freeze(third, case='case-2')

    retained_file = cache.frozen_info(retained, case='case-1')['filename']
    other_file = _filename_for(_shard_for(cache, other), other)

    retained_shard_dir = retained_shard.directory
    assert op.exists(op.join(retained_shard_dir, retained_file))
    other_shard_dir = _shard_for(cache, other).directory
    assert op.exists(op.join(other_shard_dir, other_file))

    clock.now = 1010.0
    assert cache.thaw(third, case='case-2') == 1
    third_file = _filename_for(_shard_for(cache, third), third)
    third_shard_dir = _shard_for(cache, third).directory
    assert op.exists(op.join(third_shard_dir, third_file))

    clock.now = 1060.0
    assert cache.expire() == 3
    assert cache.get(retained) is None
    assert cache.get(other) is None
    assert not op.exists(op.join(other_shard_dir, other_file))
    assert not op.exists(op.join(third_shard_dir, third_file))
    assert op.exists(op.join(retained_shard_dir, retained_file))

    cache.close()
    cache = dc.FanoutCache(
        directory, shards=2, disk_min_file_size=32
    )
    assert cache.get_frozen(retained, case='case-1') == duplicate
    assert cache.frozen_count('case-1') == 1

    clock.now = 1100.0
    assert cache.thaw(retained, case='case-1') == 1
    restored, expire_time = cache.get(retained, expire_time=True)
    assert restored == duplicate
    assert expire_time == 1150.0
    assert op.exists(op.join(retained_shard_dir, retained_file))

    clock.now = 1200.0
    assert cache.expire() == 1
    assert not op.exists(op.join(retained_shard_dir, retained_file))
    cache.close()


def test_fanout_case_helpers_span_shards(tmp_path, clock):
    directory = str(tmp_path)
    keys = ['case-key-%d' % number for number in range(3)]
    values = {key: key.encode('ascii') * 128 for key in keys}

    cache = dc.FanoutCache(
        directory, shards=2, disk_min_file_size=32
    )

    for key in keys:
        assert cache.set(key, values[key], expire=50)

    assert cache.freeze_case('case-all', keys) == 3
    assert cache.freeze_case('case-all', keys) == 0
    assert cache.frozen_count('case-all') == 3
    assert sorted(cache.frozen_keys('case-all')) == keys
    assert cache.is_frozen(keys[0], case='case-all') is True
    assert cache.frozen_info(keys[0], case='case-all') is not None
    assert cache.frozen_copy(keys[0], case='case-all') == values[keys[0]]
    assert cache.contains(keys[0], frozen=True, case='case-all') is True
    assert (
        cache.get(keys[0], read_only=True, case='case-all')
        == values[keys[0]]
    )

    with cache.read_frozen(keys[0], case='case-all') as reader:
        assert reader.read() == values[keys[0]]

    clock.now = 1100.0
    assert cache.expire() == 3

    for key in keys:
        assert cache.get(key) is None
        assert cache.get_frozen(key, case='case-all') == values[key]

    assert cache.thaw_case('case-all') == 3

    for key in keys:
        value, expire_time = cache.get(key, expire_time=True)
        assert value == values[key]
        assert expire_time == 1150.0

    cache.close()


def test_thaw_overwrites_expired_live_row(tmp_path, clock):
    directory = str(tmp_path)
    original = b'original' * 64
    replacement = b'replacement' * 64

    with dc.Cache(directory, disk_min_file_size=32) as cache:
        cache.set('key', original, expire=50)
        assert cache.freeze('key', case='case')
        original_file = cache.frozen_info('key')['filename']

        cache.set('key', replacement, expire=10)
        replacement_file = _filename_for(cache, 'key')

        clock.now = 1050.0
        assert cache.thaw('key', case='case') == 1

        value, expire_time = cache.get('key', expire_time=True)
        assert value == original
        assert expire_time == 1100.0
        assert op.exists(op.join(directory, original_file))
        assert not op.exists(op.join(directory, replacement_file))


def test_freeze_ttl_override_and_no_expiry(tmp_path, clock):
    directory = str(tmp_path)
    forever = b'forever' * 64
    overridden = b'overridden' * 64

    with dc.Cache(directory, disk_min_file_size=32) as cache:
        assert cache.set('forever', forever)
        assert cache.freeze('forever', case='case')
        assert cache.frozen_info('forever')['remaining_ttl'] is None

        assert cache.set('overridden', overridden, expire=10)
        assert cache.freeze('overridden', case='case', expire=100)
        assert cache.frozen_info('overridden')['remaining_ttl'] == 100

        clock.now = 1200.0
        assert cache.expire() == 1

        assert cache.freeze('missing', case='case') is False
        assert cache.thaw(case='case') == 2

        value, expire_time = cache.get('forever', expire_time=True)
        assert value == forever
        assert expire_time is None

        value, expire_time = cache.get('overridden', expire_time=True)
        assert value == overridden
        assert expire_time == 1300.0

        assert cache.set('zero', b'zero' * 64, expire=10)
        assert cache.freeze('zero', case='zero', expire=0)
        clock.now = 1220.0
        assert cache.thaw('zero', case='zero') == 1
        assert cache.get('zero') is None


def test_thaw_restore_false_and_missing_file(tmp_path, clock):
    directory = str(tmp_path)
    value = b'missing' * 64

    with dc.Cache(directory, disk_min_file_size=32) as cache:
        cache.set('key', value, expire=50)
        cache.freeze('key', case='case')
        filename = cache.frozen_info('key')['filename']
        full_path = op.join(directory, filename)
        os.unlink(full_path)

        assert cache.get_frozen('key', default='absent') == 'absent'

        clock.now = 1100.0
        with pytest.warns(UserWarning, match='frozen file not found'):
            assert cache.thaw('key', case='case') == 1

        assert cache.get('key') is None
        assert cache.frozen_count() == 0

        cache.set('keep', value, expire=50)
        cache.freeze('keep', case='case')
        clock.now = 1110.0
        assert cache.thaw('keep', case='case', restore=False) == 1
        live, expire_time = cache.get('keep', expire_time=True)
        assert live == value
        assert expire_time == 1150.0

        cache.set('nofile', value, expire=50)
        filename = _filename_for(cache, 'nofile')
        os.unlink(op.join(directory, filename))

        with pytest.warns(UserWarning, match='file not found'):
            assert cache.freeze('nofile', case='case') is False


def test_frozen_read_helpers(tmp_path, clock):
    directory = str(tmp_path)
    value = b'helpers' * 64

    with dc.Cache(directory, disk_min_file_size=32) as cache:
        cache.set('key', value, expire=50, tag='tag')
        assert cache.freeze('key', case='case') is True
        assert cache.freeze('key', case='case') is True

        assert cache.frozen_copy('key', case='case') == value
        assert cache.get('key', read_only=True, case='case') == value
        assert cache.contains('key', frozen=True, case='case') is True
        assert cache.get_frozen('key', case='case', tag=True) == (value, 'tag')
        assert cache.get_frozen('key', expire_time=True)[1] == 1050.0

        with cache.read_frozen('key', case='case') as reader:
            assert reader.read() == value

        assert cache.get_frozen('missing', default='none') == 'none'
        assert cache.get_frozen(
            'missing', expire_time=True, tag=True
        ) == (None, None, None)
        assert cache.frozen_info('missing') is None
        assert cache.frozen_info('key', case='other') is None
        assert cache.is_frozen('key', case='other') is False
        assert cache.frozen_count('other') == 0
        assert list(cache.frozen_keys('other')) == []
        assert sorted(cache.frozen_keys()) == ['key']
        assert cache.thaw('missing') == 0

        with pytest.raises(KeyError):
            cache.read_frozen('missing')

        assert cache.get('key', frozen=True, case='other') == value


def test_freeze_case_all_and_scalar(tmp_path, clock):
    directory = str(tmp_path)

    with dc.Cache(directory, disk_min_file_size=32) as cache:
        cache.set('a', b'a' * 128, expire=50)
        cache.set('b', b'b' * 128, expire=50)

        assert cache.freeze_case('case-all') == 2
        assert cache.freeze_case('case-all') == 0
        assert cache.freeze_case('case-a', keys='a') == 1
        assert cache.frozen_count('case-a') == 1
        assert cache.freeze('a', case=123) is True
        assert cache.frozen_count(123) == 1


def test_check_frozen_file_integrity(tmp_path, clock):
    directory = str(tmp_path)
    value = b'integrity' * 64

    with dc.Cache(directory, disk_min_file_size=32) as cache:
        cache.set('key', value, expire=50)
        cache.freeze('key', case='case')
        filename = cache.frozen_info('key')['filename']
        full_path = op.join(directory, filename)

        with open(full_path, 'ab') as writer:
            writer.write(b'extra')

        warnings = cache.check(fix=True)
        assert any(
            'wrong frozen file size' in str(w.message) for w in warnings
        )
        assert cache.frozen_info('key')['size'] == op.getsize(full_path)

        os.unlink(full_path)
        warnings = cache.check(fix=True)
        assert any('frozen file not found' in str(w.message) for w in warnings)
        assert cache.frozen_count() == 0
