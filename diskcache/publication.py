"""Publication protocol for reviewed cache values."""

import hashlib
import pickle

from .core import ENOVAL
from .fanout import FanoutCache


PENDING = 'pending'
PUBLISHED = 'published'
REJECTED = 'rejected'


class GenerationError(RuntimeError):
    """Raised when storage and authorization generations differ."""


class PublishedCache:
    """Cache wrapper that only publishes reviewed and signed values."""

    def __init__(self, cache=None, **settings):
        if cache is None:
            cache = FanoutCache(**settings)
        elif not isinstance(cache, FanoutCache):
            raise TypeError('cache must be a FanoutCache')

        self._cache = cache
        self._generation_key = ('__publication__', 'generation')

        shard = self._shard(self._generation_key)
        with shard.transact(retry=True):
            if shard.get(self._generation_key, retry=True) is None:
                shard.set(self._generation_key, 0, retry=True)

    @property
    def cache(self):
        """Wrapped fanout cache."""
        return self._cache

    @property
    def directory(self):
        """Cache directory."""
        return self._cache.directory

    @property
    def generation(self):
        """Current storage and authorization generation."""
        return self._read_generation()

    def close(self):
        """Close the wrapped cache."""
        self._cache.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def rotate_generation(self, retry=True):
        """Atomically advance the storage and authorization generation."""
        shard = self._shard(self._generation_key)
        with shard.transact(retry=retry):
            self._check_generation()
            generation = self._read_generation() + 1
            shard.set(self._generation_key, generation, retry=retry)
            return generation

    def write_pending(self, key, value, retry=True):
        """Write a value that remains unavailable until it is approved.

        The returned record identifies the exact serialized content that must
        be approved. Retrying after a reviewer has captured an older record
        produces another revision and does not alter that review target.

        """
        shard = self._shard(key)
        with shard.transact(retry=retry):
            self._check_generation()
            generation = self._read_generation()
            revision = shard.incr(
                self._revision_key(generation, key), 1, 0, retry
            )
            digest = self.digest(value)
            record = {
                'key': key,
                'value': value,
                'digest': digest,
                'generation': generation,
                'revision': revision,
                'status': PENDING,
            }
            entry_key = self._entry_key(generation, key)
            audit_key = self._audit_key(generation, key, revision)
            shard.set(entry_key, record, retry=retry)
            shard.set(audit_key, record, retry=retry)
            return dict(record)

    def approve(self, record, retry=True):
        """Publish only the exact content represented by `record`.

        Approval is content-bound through the digest and generation-bound
        through the authorization generation. A newer pending value cannot be
        published by approving an older record.

        """
        generation = record['generation']
        key = record['key']
        revision = record['revision']
        digest = record['digest']

        shard = self._shard(key)
        with shard.transact(retry=retry):
            self._check_generation(generation)
            entry_key = self._entry_key(generation, key)
            audit_key = self._audit_key(generation, key, revision)
            audit = shard.get(audit_key, default=ENOVAL, retry=retry)

            if audit is ENOVAL:
                return False

            if (
                audit['digest'] != digest
                or audit['generation'] != generation
                or audit['revision'] != revision
            ):
                return False

            approved = dict(audit)
            approved['status'] = PUBLISHED
            shard.set(audit_key, approved, retry=retry)

            entry = shard.get(entry_key, default=ENOVAL, retry=retry)
            if entry is not ENOVAL and self._matches(entry, record):
                shard.set(entry_key, approved, retry=retry)

            return True

    def reject(self, record, retry=True):
        """Mark the exact reviewed record as rejected."""
        generation = record['generation']
        key = record['key']
        revision = record['revision']
        digest = record['digest']

        shard = self._shard(key)
        with shard.transact(retry=retry):
            self._check_generation(generation)
            audit_key = self._audit_key(generation, key, revision)
            audit = shard.get(audit_key, default=ENOVAL, retry=retry)

            if audit is ENOVAL or not self._matches(audit, record):
                return False

            rejected = dict(audit)
            rejected['status'] = REJECTED
            shard.set(audit_key, rejected, retry=retry)

            entry_key = self._entry_key(generation, key)
            entry = shard.get(entry_key, default=ENOVAL, retry=retry)
            if entry is not ENOVAL and self._matches(entry, record):
                shard.set(entry_key, rejected, retry=retry)

            return True

    def get_published(self, key, default=ENOVAL, retry=True):
        """Return the current key only when its revision is published."""
        shard = self._shard(key)
        with shard.transact(retry=retry):
            self._check_generation()
            generation = self._read_generation()
            entry = shard.get(
                self._entry_key(generation, key),
                default=ENOVAL,
                retry=retry,
            )
            if entry is ENOVAL or entry['status'] != PUBLISHED:
                return default
            return entry['value']

    def get_status(self, key, retry=True):
        """Return the publication status for the current revision."""
        shard = self._shard(key)
        with shard.transact(retry=retry):
            self._check_generation()
            entry = shard.get(
                self._entry_key(self._read_generation(), key),
                default=None,
                retry=retry,
            )
            return None if entry is None else entry['status']

    def audit_history(self, key, retry=True):
        """Return immutable review history for the current generation."""
        shard = self._shard(key)
        with shard.transact(retry=retry):
            self._check_generation()
            generation = self._read_generation()
            prefix = (key, '__publication_audit__', generation)
            records = [
                value
                for audit_key, value in self._scan(shard, prefix)
                if (
                    value is not None
                    and value['generation'] == generation
                    and value['key'] == key
                )
            ]
            return sorted(records, key=lambda item: item['revision'])

    def digest(self, value):
        """Return the stable content digest used for review signing."""
        payload = pickle.dumps(value, protocol=4)
        return hashlib.sha256(payload).hexdigest()

    def _read_generation(self):
        shard = self._shard(self._generation_key)
        generation = shard.get(self._generation_key, retry=True)
        if generation is None:
            raise GenerationError('publication generation is not initialized')
        return generation

    def _check_generation(self, expected=None):
        generation = self._read_generation()
        if expected is not None and generation != expected:
            raise GenerationError(
                'authorization generation %s does not match storage'
                ' generation %s' % (expected, generation)
            )

    def _matches(self, stored, record):
        return (
            stored['key'] == record['key']
            and stored['digest'] == record['digest']
            and stored['generation'] == record['generation']
            and stored['revision'] == record['revision']
        )

    def _shard(self, key):
        index = self._cache._hash(key) % self._cache._count
        return self._cache._shards[index]

    def _entry_key(self, generation, key):
        return (key, '__publication_entry__', generation)

    def _audit_key(self, generation, key, revision):
        return (key, '__publication_audit__', generation, revision)

    def _revision_key(self, generation, key):
        return (key, '__publication_revision__', generation)

    def _scan(self, shard, prefix):
        for stored_key in shard:
            if (
                isinstance(stored_key, tuple)
                and len(stored_key) >= len(prefix)
                and stored_key[: len(prefix)] == prefix
            ):
                yield stored_key, shard.get(stored_key, retry=True)
