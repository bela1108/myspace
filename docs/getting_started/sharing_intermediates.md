# Sharing Intermediates

If you want to compute multiple similar contractions with common terms, you can embed them in a [`opt_einsum.shared_intermediates`](../api_reference.md#opt_einsumshared_intermediates) context. Computations of subexpressions in this context will be memoized, and will be garbage collected when the contexts exits.

For example, suppose we want to compute marginals at each point in a factor chain:

```python
inputs = 'ab,bc,cd,de,ef'
factors = [np.random.rand(1000, 1000) for _ in range(5)]

%%timeit
marginals = {output: contract('{}->{}'.format(inputs, output), *factors)
             for output in 'abcdef'}
#> 1 loop, best of 3: 5.82 s per loop
```

To share this computation, we can perform all contractions in a shared context:

```python
%%timeit
with shared_intermediates():
    marginals = {output: contract('{}->{}'.format(inputs, output), *factors)
                 for output in 'abcdef'}
#> 1 loop, best of 3: 1.55 s per loop
```

If it is difficult to fit your code into a context, you can instead save the sharing cache for later reuse.

```python
with shared_intermediates() as cache:  # create a cache
    pass
marginals = {}
for output in 'abcdef':
    with shared_intermediates(cache):  # reuse a common cache
        marginals[output] = contract('{}->{}'.format(inputs, output), *factors)
del cache  # garbage collect intermediates
```

Note that sharing contexts can be nested, so it is safe to to use [`opt_einsum.shared_intermediates`](../api_reference.md#opt_einsumshared_intermediates) in library code without leaking intermediates into user caches.

## Versioned buffers and review scopes

The sharing key includes the operation and tensor identities. For small NumPy
buffers (up to 256 KiB), a fast CRC fingerprint is also included, so refilling
the same buffer in place creates a new lookup instead of returning a stale
intermediate. Large buffers and native backend tensors retain identity-based
keys; explicit authorization changes should therefore use a new scope or
generation.

A `CacheScope` names the session and authorization range for all operations in
a context. Repeated requests with the same scope and unchanged tensors continue
to reuse intermediates. Different scopes or authorization generations use
disjoint cache namespaces and cannot read each other's entries.

```python
import numpy as np
import opt_einsum as oe
from opt_einsum.sharing import CacheScope, SharingCache

cache = SharingCache(max_bytes=8 * 1024 * 1024)
review = CacheScope("review-session-1", authorization_id="approved-parameters-v1")
coefficients = np.random.rand(64, 64)
scores = np.random.rand(64, 64)

with oe.shared_intermediates(cache, scope=review):
    result = oe.contract("ij,jk->ik", coefficients, scores)

review.close(cache)
```

When two approved parameter sets alternate, keep one bounded cache and one
scope per authorization:

```python
scope_a = CacheScope("review-group", authorization_id="params-a", generation=1)
scope_b = CacheScope("review-group", authorization_id="params-b", generation=1)

for request in interleaved_requests:
    scope = scope_a if request.authorization == "A" else scope_b
    with oe.shared_intermediates(cache, scope=scope):
        result = oe.contract(equation, *request.operands)
```

The `scoped_intermediates` helper creates a bounded cache and purges the
scope's entries when the block exits:

```python
with oe.scoped_intermediates("review-session", max_bytes=8 * 1024**2) as (cache, scope):
    result = oe.contract(equation, *operands)
# Entries owned by this scope are not available to a new session.
```

`SharingCache` is a dict subclass with least-recently-used eviction and byte
accounting. `cache.cache_bytes()` reports the tracked payload of cached arrays,
while `cache.stats()` reports entry, hit, and miss counts. The byte budget
bounds retained intermediate payloads; tensor pin entries and caller-owned
input arrays are not copied.

!!! note
    By default a cache is thread safe, to share intermediates between threads explicitly pass the same cache to each thread.
