"""A module for sharing intermediates between contractions.

Copyright (c) 2018 Uber Technologies
"""

import contextlib
import functools
import numbers
import threading
import uuid
import weakref
import zlib
from collections import Counter, OrderedDict, defaultdict
from collections import Counter as CounterType
from collections.abc import Generator
from typing import Any

from opt_einsum.parser import alpha_canonicalize, parse_einsum_input
from opt_einsum.typing import ArrayType

CacheKeyType = tuple[Any, ...]
CacheType = dict[CacheKeyType, ArrayType]
ScopeNamespace = tuple[Any, ...]

SCOPE_KEY_MARKER = "__opt_einsum_scope_marker__"
DEFAULT_CACHE_MAX_BYTES = 8 * 1024 * 1024
FINGERPRINT_MAX_BYTES = 256 * 1024

__all__ = [
    "currently_sharing",
    "get_sharing_cache",
    "shared_intermediates",
    "count_cached_ops",
    "transpose_cache_wrap",
    "einsum_cache_wrap",
    "to_backend_cache_wrap",
    "CacheScope",
    "SharingCache",
    "purge_scope",
    "scoped_intermediates",
]

_SHARING_STACK: dict[int, list[CacheType]] = defaultdict(list)
_SCOPE_STACK: dict[int, list[Any]] = defaultdict(list)
_CACHED_RESULT_IDS: set[int] = set()


def _remember_cached_result(result: ArrayType) -> None:
    result_id = id(result)
    _CACHED_RESULT_IDS.add(result_id)
    try:
        weakref.finalize(result, _CACHED_RESULT_IDS.discard, result_id)
    except TypeError:
        # Some backend array-like objects do not support weak references.
        pass


def _positive_limit(value: int | None, name: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer or None")
    return value


def _buffer_bytes(tensor: ArrayType) -> Any | bytes | None:
    """Return a raw, immediately-consumed buffer for a tensor fingerprint."""
    flags = getattr(tensor, "flags", None)
    if flags is not None and getattr(flags, "c_contiguous", False):
        try:
            view = memoryview(tensor)
            if view.c_contiguous:
                return view
        except (BufferError, TypeError, ValueError):
            pass

    tobytes = getattr(tensor, "tobytes", None)
    if callable(tobytes):
        try:
            return tobytes()
        except (TypeError, ValueError):
            pass

    try:
        return memoryview(tensor)
    except (BufferError, TypeError, ValueError):
        return None


def _tensor_fingerprint(tensor: ArrayType) -> tuple[int, int] | None:
    """Return a cheap content fingerprint for mutable native buffers."""
    nbytes = getattr(tensor, "nbytes", None)
    if not isinstance(nbytes, int):
        try:
            nbytes = int(tensor.size * tensor.dtype.itemsize)
        except (AttributeError, TypeError, ValueError):
            nbytes = None
    if nbytes is not None and nbytes > FINGERPRINT_MAX_BYTES:
        return None

    raw = _buffer_bytes(tensor)
    if raw is None:
        return None
    try:
        return zlib.crc32(raw) & 0xFFFFFFFF, len(raw)
    except (BufferError, TypeError, ValueError):
        return None


def _tensor_identity(tensor: ArrayType) -> tuple[Any, ...]:
    """Build a hashable identity that also observes in-place buffer updates."""
    tensor_id = id(tensor)
    if tensor_id in _CACHED_RESULT_IDS:
        return ("cached-result", tensor_id, type(tensor).__module__, type(tensor).__name__)

    fingerprint = _tensor_fingerprint(tensor)
    type_name = type(tensor).__name__
    module_name = type(tensor).__module__
    if fingerprint is None:
        return ("identity", tensor_id, module_name, type_name)

    return (
        "buffer",
        tensor_id,
        module_name,
        type_name,
        getattr(tensor, "shape", None),
        getattr(tensor, "dtype", None),
        getattr(tensor, "strides", None),
        fingerprint,
    )


def tensor_nbytes(tensor: Any) -> int:
    """Best-effort resident byte count for a cached array-like value."""
    nbytes = getattr(tensor, "nbytes", None)
    if isinstance(nbytes, int) and not isinstance(nbytes, bool):
        return nbytes
    try:
        return int(tensor.size * tensor.dtype.itemsize)
    except (AttributeError, TypeError, ValueError):
        return len(tensor) if hasattr(tensor, "__len__") else 0


class CacheScope:
    """An authorization/session namespace for shared intermediate results."""

    def __init__(
        self,
        session_id: str,
        review_scope: str = "review",
        *,
        authorization_id: str | None = None,
        generation: int = 0,
        token: str | None = None,
    ) -> None:
        self.session_id = session_id
        self.review_scope = review_scope
        self.authorization_id = authorization_id or f"{session_id}:{review_scope}"
        self.generation = int(generation)
        self.token = token or uuid.uuid4().hex
        self.closed = False
        self._namespaces: set[ScopeNamespace] = set()
        self._remember_namespace()

    def _remember_namespace(self) -> ScopeNamespace:
        namespace = (
            self.session_id,
            self.review_scope,
            self.authorization_id,
            self.generation,
            self.token,
        )
        self._namespaces.add(namespace)
        return namespace

    @property
    def namespace(self) -> ScopeNamespace:
        return self._remember_namespace()

    def reissue(
        self,
        *,
        authorization_id: str | None = None,
        generation: int | None = None,
    ) -> "CacheScope":
        """Move to a newly issued authorization generation."""
        self.ensure_active()
        if authorization_id is not None:
            self.authorization_id = authorization_id
        if generation is not None:
            self.generation = int(generation)
        self._remember_namespace()
        return self

    def ensure_active(self) -> None:
        if self.closed:
            raise PermissionError(f"Cache scope {self.session_id!r} is closed")

    def close(self, cache: CacheType | None = None) -> int:
        """Mark the scope closed and optionally purge its cache entries."""
        self.closed = True
        if cache is None:
            return 0
        return purge_scope(cache, self)

    def __enter__(self) -> "CacheScope":
        self.ensure_active()
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.close()


def _key_scope(key: CacheKeyType) -> ScopeNamespace | None:
    if len(key) >= 2 and key[-2] is SCOPE_KEY_MARKER and isinstance(key[-1], tuple):
        return key[-1]
    return None


def purge_scope(cache: CacheType, scope: CacheScope | ScopeNamespace) -> int:
    """Remove every cache key belonging to the scope and return the count."""
    if isinstance(scope, CacheScope):
        namespaces = set(scope._namespaces) | {scope.namespace}
    else:
        namespaces = {scope}

    removed = 0
    for key in list(cache):
        if _key_scope(key) in namespaces:
            del cache[key]
            removed += 1
    return removed


class SharingCache(dict[CacheKeyType, ArrayType]):
    """Dict-compatible sharing cache with LRU and byte-budget accounting."""

    def __init__(
        self,
        *,
        max_bytes: int | None = DEFAULT_CACHE_MAX_BYTES,
        max_entries: int | None = None,
    ) -> None:
        super().__init__()
        self.max_bytes = _positive_limit(max_bytes, "max_bytes")
        self.max_entries = _positive_limit(max_entries, "max_entries")
        self._lock = threading.RLock()
        self._lru: OrderedDict[CacheKeyType, None] = OrderedDict()
        self._value_bytes: dict[CacheKeyType, int] = {}
        self.used_bytes = 0
        self.hits = 0
        self.misses = 0

    def lookup(self, key: CacheKeyType) -> tuple[bool, ArrayType | None]:
        with self._lock:
            try:
                value = super().__getitem__(key)
            except KeyError:
                self.misses += 1
                return False, None
            self.hits += 1
            self._lru.move_to_end(key)
            return True, value

    def __getitem__(self, key: CacheKeyType) -> ArrayType:
        value = super().__getitem__(key)
        with self._lock:
            self._lru.move_to_end(key)
        return value

    def __setitem__(self, key: CacheKeyType, value: ArrayType) -> None:
        size = 0 if key and key[0] == "tensor" else tensor_nbytes(value)

        with self._lock:
            if key in self:
                self.used_bytes -= self._value_bytes.get(key, 0)
                self._lru.move_to_end(key)
            else:
                self._lru[key] = None

            if self.max_bytes is not None and size > self.max_bytes:
                if key in super().keys():
                    super().__delitem__(key)
                self._lru.pop(key, None)
                self._value_bytes.pop(key, None)
                return

            super().__setitem__(key, value)
            self._value_bytes[key] = size
            self.used_bytes += size
            self._evict_locked()

    def __delitem__(self, key: CacheKeyType) -> None:
        with self._lock:
            super().__delitem__(key)
            self._lru.pop(key, None)
            self.used_bytes -= self._value_bytes.pop(key, 0)

    def clear(self) -> None:
        with self._lock:
            super().clear()
            self._lru.clear()
            self._value_bytes.clear()
            self.used_bytes = 0

    def cache_bytes(self) -> int:
        return self.used_bytes

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "entries": len(self),
                "bytes": self.used_bytes,
                "hits": self.hits,
                "misses": self.misses,
            }

    def _evict_locked(self) -> None:
        while True:
            over_entries = self.max_entries is not None and len(self) > self.max_entries
            over_bytes = self.max_bytes is not None and self.used_bytes > self.max_bytes
            if not over_entries and not over_bytes:
                return

            victim: CacheKeyType | None = None
            for candidate in self._lru:
                if candidate[0] != "tensor" or over_entries:
                    victim = candidate
                    break
            if victim is None:
                victim = next(iter(self._lru), None)
            if victim is None:
                return
            del self[victim]


def currently_sharing() -> bool:
    """Check if we are currently sharing a cache -- thread specific."""
    return threading.get_ident() in _SHARING_STACK


def get_sharing_cache() -> CacheType:
    """Return the most recent sharing cache -- thread specific."""
    return _SHARING_STACK[threading.get_ident()][-1]


def _add_sharing_cache(cache: CacheType, scope: CacheScope | None = None) -> Any:
    tid = threading.get_ident()
    _SHARING_STACK[tid].append(cache)
    _SCOPE_STACK[tid].append(scope)
    return cache


def _remove_sharing_cache() -> None:
    tid = threading.get_ident()
    _SHARING_STACK[tid].pop()
    _SCOPE_STACK[tid].pop()
    if not _SHARING_STACK[tid]:
        del _SHARING_STACK[tid]
    if not _SCOPE_STACK[tid]:
        del _SCOPE_STACK[tid]


def get_current_scope() -> CacheScope | None:
    """Return the innermost active cache scope for this thread."""
    scope_stack = _SCOPE_STACK.get(threading.get_ident())
    return scope_stack[-1] if scope_stack else None


def _scope_suffix(scope: CacheScope | None = None) -> CacheKeyType:
    active_scope = scope if scope is not None else get_current_scope()
    if active_scope is None:
        return ()
    return (SCOPE_KEY_MARKER, active_scope.namespace)


@contextlib.contextmanager
def shared_intermediates(
    cache: CacheType | None = None,
    *,
    scope: CacheScope | None = None,
    max_bytes: int | None = None,
    max_entries: int | None = None,
) -> Generator[CacheType, None, None]:
    """Context in which contract intermediate results are shared.

    Note that intermediate computations will not be garbage collected until
    1. this context exits, and
    2. the yielded cache is garbage collected (if it was captured).

    **Parameters:**

    - **cache** - *(dict)* If specified, a user-stored dict in which intermediate results will be stored. This can be used to interleave sharing contexts.
    - **scope** - *(CacheScope)* Optional authorization/session namespace. Keys created in this context are isolated from other scopes.
    - **max_bytes** - *(int)* Optional byte budget for a newly created or bounded cache.
    - **max_entries** - *(int)* Optional maximum number of cache entries.

    **Returns:**

    - **cache** - *(dict)* A dictionary in which sharing results are stored. If ignored,
        sharing results will be garbage collected when this context is
        exited. This dict can be passed to another context to resume
        sharing.
    """
    if scope is not None:
        scope.ensure_active()

    if cache is None:
        if max_bytes is None and max_entries is None:
            cache = {}
        else:
            cache = SharingCache(max_bytes=max_bytes, max_entries=max_entries)
    elif isinstance(cache, SharingCache):
        if max_bytes is not None:
            cache.max_bytes = _positive_limit(max_bytes, "max_bytes")
        if max_entries is not None:
            cache.max_entries = _positive_limit(max_entries, "max_entries")
    elif max_bytes is not None or max_entries is not None:
        bounded_cache = SharingCache(max_bytes=max_bytes, max_entries=max_entries)
        bounded_cache.update(cache)
        cache = bounded_cache

    _add_sharing_cache(cache, scope)
    try:
        yield cache
    finally:
        _remove_sharing_cache()


@contextlib.contextmanager
def scoped_intermediates(
    session_id: str,
    cache: CacheType | None = None,
    *,
    review_scope: str = "review",
    authorization_id: str | None = None,
    generation: int = 0,
    max_bytes: int | None = DEFAULT_CACHE_MAX_BYTES,
    max_entries: int | None = None,
) -> Generator[tuple[CacheType, CacheScope], None, None]:
    """Open a bounded, session-scoped sharing context and purge it on exit."""
    scope = CacheScope(
        session_id,
        review_scope,
        authorization_id=authorization_id,
        generation=generation,
    )
    if cache is None:
        cache = SharingCache(max_bytes=max_bytes, max_entries=max_entries)

    with shared_intermediates(
        cache,
        scope=scope,
        max_bytes=max_bytes,
        max_entries=max_entries,
    ) as active_cache:
        try:
            yield active_cache, scope
        finally:
            scope.close(active_cache)


def count_cached_ops(cache: CacheType) -> CounterType[str]:
    """Returns a counter of the types of each op in the cache.
    This is useful for profiling to increase sharing.
    """
    return Counter(key[0] for key in cache.keys())


def _save_tensors(*tensors: ArrayType) -> None:
    """Save tensors in the cache to prevent their ids from being recycled.
    This is needed to prevent false cache lookups.
    """
    cache = get_sharing_cache()
    suffix = _scope_suffix()
    for tensor in tensors:
        cache["tensor", id(tensor), *suffix] = tensor


def _memoize(key: CacheKeyType, fn: Any, *args: Any, **kwargs: Any) -> ArrayType:
    """Memoize ``fn(*args, **kwargs)`` using the given ``key``.
    Results will be stored in the innermost ``cache`` yielded by
    :func:`shared_intermediates`.
    """
    cache = get_sharing_cache()
    scoped_key = (*key, *_scope_suffix())
    if isinstance(cache, SharingCache):
        found, cached_result = cache.lookup(scoped_key)
        if found:
            return cached_result
    elif scoped_key in cache:
        return cache[scoped_key]

    result = fn(*args, **kwargs)
    cache[scoped_key] = result
    _remember_cached_result(result)
    return result


def transpose_cache_wrap(transpose: Any) -> Any:
    """Decorates a ``transpose()`` implementation to be memoized inside a
    :func:`shared_intermediates` context.
    """

    @functools.wraps(transpose)
    def cached_transpose(a, axes, backend="numpy"):
        if not currently_sharing():
            return transpose(a, axes, backend=backend)

        # hash by axes
        _save_tensors(a)
        axes = tuple(axes)
        key = "transpose", backend, _tensor_identity(a), axes
        return _memoize(key, transpose, a, axes, backend=backend)

    return cached_transpose


def tensordot_cache_wrap(tensordot: Any) -> Any:
    """Decorates a ``tensordot()`` implementation to be memoized inside a
    :func:`shared_intermediates` context.
    """

    @functools.wraps(tensordot)
    def cached_tensordot(x, y, axes=2, backend="numpy"):
        if not currently_sharing():
            return tensordot(x, y, axes, backend=backend)

        # hash based on the (axes_x,axes_y) form of axes
        _save_tensors(x, y)
        if isinstance(axes, numbers.Number):
            axes = (
                list(range(len(x.shape)))[len(x.shape) - axes :],
                list(range(len(y.shape)))[:axes],
            )
        axes = tuple(axes[0]), tuple(axes[1])
        key = "tensordot", backend, _tensor_identity(x), _tensor_identity(y), axes
        return _memoize(key, tensordot, x, y, axes, backend=backend)

    return cached_tensordot


def einsum_cache_wrap(einsum: Any) -> Any:
    """Decorates an ``einsum()`` implementation to be memoized inside a
    :func:`shared_intermediates` context.
    """

    @functools.wraps(einsum)
    def cached_einsum(*args, **kwargs):
        if not currently_sharing():
            return einsum(*args, **kwargs)

        # hash modulo commutativity by computing a canonical ordering and names
        backend = kwargs.pop("backend", "numpy")
        equation = args[0]
        inputs, output, operands = parse_einsum_input(args)
        inputs = inputs.split(",")

        _save_tensors(*operands)

        # Build canonical key from stable tensor identities and content versions.
        tensor_identities = [_tensor_identity(operand) for operand in operands]
        canonical = sorted(zip(inputs, tensor_identities), key=lambda item: item[1])
        canonical_ids = tuple(identity for _, identity in canonical)
        canonical_inputs = ",".join(input_ for input_, _ in canonical)
        canonical_equation = alpha_canonicalize(canonical_inputs + "->" + output)

        key = "einsum", backend, canonical_equation, canonical_ids
        return _memoize(key, einsum, equation, *operands, backend=backend)

    return cached_einsum


def to_backend_cache_wrap(to_backend: Any = None, constants: Any = False) -> Any:
    """Decorates an ``to_backend()`` implementation to be memoized inside a
    :func:`shared_intermediates` context (e.g. ``to_cupy``, ``to_torch``).
    """
    # manage the case that decorator is called with args
    if to_backend is None:
        return functools.partial(to_backend_cache_wrap, constants=constants)

    if constants:

        @functools.wraps(to_backend)
        def cached_to_backend(array, constant=False):
            if not currently_sharing():
                return to_backend(array, constant=constant)

            # hash by id
            _save_tensors(array)
            key = to_backend.__name__, _tensor_identity(array), constant
            return _memoize(key, to_backend, array, constant=constant)

    else:

        @functools.wraps(to_backend)
        def cached_to_backend(array):
            if not currently_sharing():
                return to_backend(array)

            # hash by id
            _save_tensors(array)
            key = to_backend.__name__, _tensor_identity(array)
            return _memoize(key, to_backend, array)

    return cached_to_backend
