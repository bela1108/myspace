.. _resolver-caching:

Resolver Caching Classes
========================

The dnspython resolver does not cache by default, but caching can be
enabled by creating a cache and assigning it to the resolver's *cache*
attribute.  If a cache has been configured, the resolver caches both
positive and negative responses.  The cache respects the DNS TTL of
the data, and will not return expired entries.

Two thread-safe cache implementations are provided, a simple
dictionary-based Cache, and an LRUCache which provides cache size
control suitable for use in web crawlers.  Both are subclasses of
a common base class which provides basic statistics.  The LRUCache can
also provide a hits count per cache entry.

.. autoclass:: dns.resolver.CacheBase
   :members:

.. autoclass:: dns.resolver.Cache
   :members:

.. autoclass:: dns.resolver.LRUCache
   :members:

.. autoclass:: dns.resolver.CacheStatistics
   :members:

Generation Caching
==================

Applications that know when the DNS namespace has changed -- for
example an enterprise network taking over a subzone, or an old alias
being withdrawn -- can use a generation cache.  The caller publishes a
new generation with ``publish()``, naming the zones whose data
changed, and only the cached conclusions that depend on those zones
are invalidated; unrelated positive and negative answers remain
hittable.  Every entry records its kind (positive or negative), the
generation it was written in, and the names it depends on, including
every link of the CNAME chain for positive answers and the SOA owners
for negative answers.

Lookups that are in flight when a new generation is published are
pinned to the generation current when they started, and their
conclusions are not written into the new generation if they depend on
a zone that changed.  Generation transitions are ordered by a logical
clock, so the boundary between generations can be proven exactly.

.. autoclass:: dns.generation.GenerationCache
   :members:

.. autoclass:: dns.generation.CacheGeneration
   :members:

.. autoclass:: dns.generation.CacheToken
   :members:

.. autoclass:: dns.generation.CacheEntry
   :members:

.. autoclass:: dns.generation.CacheEntryKind
   :members:

.. autoclass:: dns.generation.InvalidationReport
   :members:

.. autoclass:: dns.generation.GenerationClock
   :members:

.. autofunction:: dns.generation.answer_dependencies

.. autofunction:: dns.generation.answer_kind
