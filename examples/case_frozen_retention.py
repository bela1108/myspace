"""Demonstrate case-scoped frozen copies across two cache shards.

Run with ``python examples/case_frozen_retention.py`` from the repository
root. The clock is deterministic so the lifecycle steps are reproducible.
"""

import os.path as op
import sys
import tempfile
from unittest import mock

sys.path.insert(0, op.dirname(op.dirname(op.abspath(__file__))))

import diskcache as dc


class Clock:
    """Controllable replacement for ``time.time``."""

    def __init__(self, now):
        self.now = now

    def time(self):
        return self.now


def shard_for(cache, key):
    """Return the FanoutCache shard that owns `key`."""
    return cache._shards[cache._hash(key) % cache._count]


def file_for(shard, key):
    """Return the live external filename for `key` in `shard`."""
    db_key, raw = shard.disk.put(key)
    select = 'SELECT filename FROM Cache WHERE key = ? AND raw = ?'
    row = shard._sql(select, (db_key, raw)).fetchone()
    return None if row is None else op.join(shard.directory, row[0])


def main():
    clock = Clock(1000.0)
    duplicate = b'disputed-evidence' * 256
    early_value = b'early-review' * 256

    with mock.patch('diskcache.core.time.time', clock.time):
        with tempfile.TemporaryDirectory() as directory:
            cache = dc.FanoutCache(
                directory, shards=2, disk_min_file_size=32
            )

            disputed = 'disputed-0'
            cache.set(disputed, duplicate, expire=50)
            disputed_shard = shard_for(cache, disputed)

            duplicate_key = None
            for number in range(100):
                key = 'duplicate-%d' % number
                if shard_for(cache, key) is not disputed_shard:
                    duplicate_key = key
                    break

            cache.set(duplicate_key, duplicate, expire=50)
            early = 'early-review-0'
            cache.set(early, early_value, expire=30)

            cache.freeze(disputed, case='case-disputed')
            cache.freeze(early, case='case-early')

            disputed_file = cache.frozen_info(
                disputed, case='case-disputed'
            )['filename']
            duplicate_file = file_for(
                shard_for(cache, duplicate_key), duplicate_key
            )

            print('freeze:')
            print('  frozen evidence present:', cache.is_frozen(disputed))
            print('  shard-local copy:', disputed_file)
            print('  same bytes in other shard:', duplicate_file)

            clock.now = 1010.0
            cache.thaw(early, case='case-early')
            early_file = file_for(shard_for(cache, early), early)
            print('\nthaw before source expiry:')
            print('  live row restored:', cache.get(early) == early_value)
            print('  external file still referenced:', op.exists(early_file))

            clock.now = 1060.0
            expired = cache.expire()
            print('\nexpire at 1060:')
            print('  live rows removed:', expired)
            print(
                '  unfrozen live value gone:',
                cache.get(duplicate_key) is None,
            )
            print('  duplicate file reclaimed:', not op.exists(duplicate_file))
            print(
                '  frozen file retained:',
                op.exists(op.join(disputed_shard.directory, disputed_file)),
            )

            cache.close()
            cache = dc.FanoutCache(
                directory, shards=2, disk_min_file_size=32
            )
            clock.now = 1100.0
            print('\nreopen and thaw at 1100:')
            print(
                '  frozen copy readable:',
                cache.get_frozen(disputed, case='case-disputed')
                == duplicate,
            )
            cache.thaw(disputed, case='case-disputed')
            value, expire_time = cache.get(disputed, expire_time=True)
            print('  restored value:', value == duplicate)
            print('  remaining TTL:', expire_time - clock.now)
            print(
                '  file kept by live reference:',
                op.exists(
                    op.join(disputed_shard.directory, disputed_file)
                ),
            )

            clock.now = 1200.0
            cache.expire()
            print('\nexpire after restored TTL:')
            print(
                '  external file removed:',
                not op.exists(
                    op.join(disputed_shard.directory, disputed_file)
                ),
            )
            cache.close()


if __name__ == '__main__':
    main()
