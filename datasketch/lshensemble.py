import logging
import struct
from collections import Counter, deque
from collections.abc import Generator, Hashable, Iterable
from dataclasses import dataclass
from numbers import Integral
from typing import Optional

import numpy as np

from datasketch.lsh import MinHashLSH, integrate
from datasketch.lshensemble_partition import optimal_partitions
from datasketch.minhash import MinHash
from datasketch.storage import _RANDOM_NAME_LENGTH, _random_name

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class SizeProof:
    """Evidence that a set contains exactly ``count`` distinct observations.

    A proof is intentionally explicit.  Callers that only have an externally
    supplied cardinality can still index it through the legacy three-tuple
    API, but records that arrive without observations or proof are retained as
    ``pending`` and are not used by the containment guard.
    """

    count: int
    source: Optional[str] = None
    kind: str = "distinct"

    def __post_init__(self):
        if self.count <= 0:
            raise ValueError("Size proof must be positive")

    @property
    def size(self):
        return self.count


@dataclass(frozen=True)
class Observation:
    """An observation with provenance that is ignored by canonicalization."""

    value: Hashable
    source: Optional[Hashable] = None
    batch: Optional[Hashable] = None
    position: Optional[int] = None


VERIFIED = "verified"
PENDING = "pending"


def _is_blank(value) -> bool:
    if isinstance(value, str):
        return not value.strip()
    if isinstance(value, (bytes, bytearray, memoryview)):
        return not bytes(value).strip()
    return False


def _observation_value(value):
    """Return the payload of an observation, discarding provenance.

    Mappings may use any of the conventional payload names below.  Source,
    batch, and position are metadata: changing them or replaying the same
    observation in another batch must not change the effective set.
    """
    if isinstance(value, Observation):
        return value.value
    if isinstance(value, dict):
        for name in ("value", "observation", "token", "item", "content", "line"):
            if name in value:
                return value[name]
        raise ValueError("Observation mapping needs a value/observation/token field")
    return value


def _hashable_observation(value):
    value = _observation_value(value)
    if _is_blank(value):
        return None
    try:
        hash(value)
    except TypeError:
        if isinstance(value, (list, tuple, set, frozenset)):
            return tuple(_hashable_observation(v) for v in value)
        raise TypeError("Observations must be hashable") from None
    return value


def canonicalize_observations(observations: Iterable) -> tuple:
    """Collapse an observation stream into its effective, order-free set.

    Blank/whitespace-only observations are dropped.  Repeated observations are
    collapsed regardless of the batch or position at which they arrived.  The
    returned tuple preserves first-seen order so that building a MinHash from
    it is deterministic while the size is independent of stream order.
    """
    if isinstance(observations, (str, bytes, bytearray, memoryview, Observation, dict)):
        observations = [observations]
    seen = set()
    result = []
    for observation in observations:
        value = _hashable_observation(observation)
        if value is None or value in seen:
            continue
        seen.add(value)
        result.append(value)
    return tuple(result)


canonical_observations = canonicalize_observations


def effective_size(observations: Iterable) -> int:
    """Number of distinct, non-blank observations in ``observations``."""
    return len(canonicalize_observations(observations))


canonical_size = effective_size
distinct_size = effective_size
effective_set_size = effective_size


def containment_score(query_minhash, query_size: int, candidate_minhash, candidate_size: int) -> float:
    """Estimate ``|Q intersects X| / |Q|`` from two MinHashes.

    Both sizes must be verified distinct cardinalities.  Using the estimated
    Jaccard similarity ``j``, containment is
    ``j * (|Q| + |X|) / (|Q| * (1 + j))``.  This is the same conversion used by
    the linear-scan reference in the LSH Ensemble benchmarks.
    """
    if query_size <= 0 or candidate_size <= 0:
        return 0.0
    jaccard = query_minhash.jaccard(candidate_minhash)
    if jaccard <= 0.0:
        return 0.0
    score = jaccard * (float(query_size) + float(candidate_size)) / (float(query_size) * (1.0 + jaccard))
    return float(min(1.0, max(0.0, score)))


containment = containment_score
coverage_score = containment_score


def containment_guard(
    query_minhash,
    query_size: int,
    candidate_minhash,
    candidate_size: int,
    threshold: float,
    tolerance: float = 0.0,
) -> bool:
    """Return whether verified-size containment reaches ``threshold``."""
    return containment_score(query_minhash, query_size, candidate_minhash, candidate_size) >= threshold - tolerance


guard = containment_guard


def _coerce_proof(proof, size: Optional[int] = None) -> Optional[SizeProof]:
    if proof is None or proof is False:
        return None
    if isinstance(proof, SizeProof):
        return proof
    if proof is True:
        if size is None:
            raise ValueError("A boolean size proof also needs a size")
        return SizeProof(int(size))
    if isinstance(proof, dict):
        count = proof.get("count", proof.get("size", proof.get("distinct", size)))
        if count is None or proof.get("verified", True) is False:
            return None
        return SizeProof(int(count), source=proof.get("source"), kind=str(proof.get("kind", "distinct")))
    if isinstance(proof, int) and not isinstance(proof, bool):
        return SizeProof(int(proof))
    raise TypeError("size proof must be SizeProof, int, mapping, bool, or None")


@dataclass
class _EnsembleRecord:
    key: Hashable
    minhash: MinHash
    size: int
    status: str = VERIFIED
    proof: Optional[SizeProof] = None
    claimed_size: Optional[int] = None


def _false_positive_probability(threshold, b, r, xq):
    """Compute the false positive probability given the containment threshold.
    xq is the ratio of x/q.
    """
    _probability = lambda t: 1 - (1 - (t / (1 + xq - t)) ** float(r)) ** float(b)
    if xq >= threshold:
        a, _err = integrate(_probability, 0.0, threshold)
        return a
    a, _err = integrate(_probability, 0.0, xq)
    return a


def _false_negative_probability(threshold, b, r, xq):
    """Compute the false negative probability given the containment threshold."""
    _probability = lambda t: 1 - (1 - (1 - (t / (1 + xq - t)) ** float(r)) ** float(b))
    if xq >= 1.0:
        a, _err = integrate(_probability, threshold, 1.0)
        return a
    if xq >= threshold:
        a, _err = integrate(_probability, threshold, xq)
        return a
    return 0.0


def _optimal_param(threshold, num_perm, max_r, xq, false_positive_weight, false_negative_weight):
    """Compute the optimal parameters that minimizes the weighted sum
    of probabilities of false positive and false negative.
    xq is the ratio of x/q.
    """
    min_error = float("inf")
    opt = (0, 0)
    for b in range(1, num_perm + 1):
        for r in range(1, max_r + 1):
            if b * r > num_perm:
                continue
            fp = _false_positive_probability(threshold, b, r, xq)
            fn = _false_negative_probability(threshold, b, r, xq)
            error = fp * false_positive_weight + fn * false_negative_weight
            if error < min_error:
                min_error = error
                opt = (b, r)
    return opt


class MinHashLSHEnsemble:
    """The :ref:`minhash_lsh_ensemble` index. It supports
    :ref:`containment` queries.
    The implementation is based on
    `E. Zhu et al. <http://www.vldb.org/pvldb/vol9/p1185-zhu.pdf>`_.

    Args:
        threshold (float): The Containment threshold between 0.0 and
            1.0. The initialized LSH Ensemble will be optimized for the threshold by
            minizing the false positive and false negative.
        num_perm (int): The number of permutation functions used
            by the MinHash to be indexed. For weighted MinHash, this
            is the sample size (`sample_size`).
        num_part (int): The number of partitions in LSH Ensemble.
        m (int): The memory usage factor: an LSH Ensemble uses approximately
            `m` times more memory space than a MinHash LSH with the same number of
            sets indexed. The higher the `m` the better the accuracy.
        weights (Tuple[float, float]): Used to adjust the relative importance of
            minizing false positive and false negative when optimizing
            for the Containment threshold. Similar to the `weights` parameter
            in :class:`datasketch.MinHashLSH`.
        storage_config (Optional[Dict]): Type of storage service to use for storing
            hashtables and keys.
            `basename` is an optional property whose value will be used as the prefix to
            stored keys. If this is not set, a random string will be generated instead. If you
            set this, you will be responsible for ensuring there are no key collisions.
        prepickle (Optional[bool]): If True, all keys are pickled to bytes before
            insertion. If None, a default value is chosen based on the
            `storage_config`.
        scheme (str): MinHash permutation scheme used when a record supplies
            canonical observations instead of a ready-made MinHash.

    Note:
        Using more partitions (`num_part`) leads to better accuracy, at the
        expense of slower query performance.
        This is different from `the paper`_ and the `Go implementation`_, in which
        more partitions leads to better accuracy AND faster query performance,
        due to parallelism.

    Note:
        More information about the parameter `m` can be found in the
        `Go implementation`_
        of LSH Ensemble, in which `m` is named `MaxK`.

    .. _`Go implementation`: https://github.com/ekzhu/lshensemble
    .. _`the paper`: http://www.vldb.org/pvldb/vol9/p1185-zhu.pdf

    """

    def __init__(
        self,
        threshold: float = 0.9,
        num_perm: int = 128,
        num_part: int = 16,
        m: int = 8,
        weights: tuple[float, float] = (0.5, 0.5),
        storage_config: Optional[dict] = None,
        prepickle: Optional[bool] = None,
        scheme: str = "affine32",
    ) -> None:
        if threshold > 1.0 or threshold < 0.0:
            raise ValueError("threshold must be in [0.0, 1.0]")
        if num_perm < 2:
            raise ValueError("Too few permutation functions")
        if num_part < 1:
            raise ValueError("num_part must be at least 1")
        if m < 2 or m > num_perm:
            raise ValueError("m must be in the range of [2, num_perm]")
        if any(w < 0.0 or w > 1.0 for w in weights):
            raise ValueError("Weight must be in [0.0, 1.0]")
        if sum(weights) != 1.0:
            raise ValueError("Weights must sum to 1.0")
        self.threshold = threshold
        self.h = num_perm
        self.m = m
        self.scheme = scheme
        self._record_scheme = None
        self._records: dict[Hashable, _EnsembleRecord] = {}
        rs = self._init_optimal_params(weights)
        # Initialize multiple LSH indexes for each partition
        storage_config = storage_config if storage_config else {"type": "dict"}
        basename = storage_config.get("basename", _random_name(_RANDOM_NAME_LENGTH))
        self.indexes = [
            dict(
                (
                    r,
                    MinHashLSH(
                        num_perm=self.h,
                        params=(int(self.h / r), r),
                        storage_config=self._get_storage_config(basename, storage_config, partition, r),
                        prepickle=prepickle,
                    ),
                )
                for r in rs
            )
            for partition in range(0, num_part)
        ]
        self.lowers = [None for _ in self.indexes]
        self.uppers = [None for _ in self.indexes]

    def _init_optimal_params(self, weights):
        false_positive_weight, false_negative_weight = weights
        self.xqs = np.exp(np.linspace(-5, 5, 10))
        self.params = np.array(
            [
                _optimal_param(
                    self.threshold,
                    self.h,
                    self.m,
                    xq,
                    false_positive_weight,
                    false_negative_weight,
                )
                for xq in self.xqs
            ],
            dtype=int,
        )
        # Find all unique r
        rs = set()
        for _, r in self.params:
            rs.add(r)
        return rs

    def _get_optimal_param(self, x, q):
        i = np.searchsorted(self.xqs, float(x) / float(q), side="left")
        if i == len(self.params):
            i = i - 1
        return self.params[i]

    def _get_storage_config(self, basename, base_config, partition, r):
        config = dict(base_config)
        config["basename"] = b"-".join([basename, struct.pack(">H", partition), struct.pack(">H", r)])
        return config

    def _minhash_from_observations(self, observations):
        scheme = self._record_scheme or self.scheme
        minhash = MinHash(num_perm=self.h, scheme=scheme)
        tokens = []
        for value in observations:
            if isinstance(value, bytes):
                tokens.append(value)
            elif isinstance(value, str):
                tokens.append(value.encode("utf8"))
            elif isinstance(value, Integral) and not isinstance(value, bool):
                integer = int(value)
                tokens.append(integer.to_bytes(8, "little", signed=integer < 0))
            else:
                tokens.append(str(value).encode("utf8"))
        if tokens:
            minhash.update_batch(tokens)
        return minhash

    @staticmethod
    def _entry_parts(entry, size_proof=None):
        """Return ``(key, minhash, size, observations, proof)``.

        Legacy three-tuples keep their contract: the supplied size is the
        number of distinct observations and is treated as verified.  Mapping
        and extended records can carry observations and an explicit proof;
        without either of those a positive size is only a claim and the record
        stays pending.
        """
        if isinstance(entry, dict):
            if "key" not in entry:
                raise ValueError("Index record must contain a key")
            key = entry["key"]
            minhash = entry.get("minhash", entry.get("sketch"))
            observations = entry.get("observations", entry.get("items", entry.get("records")))
            size = entry.get("size", entry.get("count"))
            proof = entry.get("size_proof", entry.get("proof", size_proof))
            if entry.get("verified_size") is not None:
                proof = entry["verified_size"]
            return key, minhash, size, observations, proof, False
        if not isinstance(entry, (tuple, list)):
            raise ValueError("Index entry must be a tuple, list, or mapping")
        if len(entry) == 3:
            key, minhash, size = entry
            return key, minhash, size, None, size_proof, True
        if len(entry) == 4:
            key, minhash, size, proof = entry
            return key, minhash, size, None, proof if size_proof is None else size_proof, True
        if len(entry) == 5:
            key, minhash, size, observations, proof = entry
            return key, minhash, size, observations, proof if size_proof is None else size_proof, True
        if len(entry) == 2:
            key, minhash = entry
            return key, minhash, None, None, size_proof, False
        raise ValueError("Index entry must have 2, 3, 4, or 5 items")

    def _normalize_entry(self, entry, size_proof=None) -> _EnsembleRecord:
        key, minhash, size, observations, proof, legacy = self._entry_parts(entry, size_proof)
        claimed_size = None if size is None else int(size)
        canonical = ()
        if observations is not None:
            canonical = canonicalize_observations(observations)
            if not canonical:
                raise ValueError("Set size must be positive")
            # If the caller already supplied a sketch, trust it: observation
            # encodings are application-defined.  The canonical stream is still
            # authoritative for the effective size, which is what the guard
            # uses.  Omitting the sketch builds one from the distinct values.
            if minhash is None:
                minhash = self._minhash_from_observations(canonical)
            proof = SizeProof(len(canonical), kind="canonical-distinct")
            effective = len(canonical)
            status = VERIFIED
        else:
            if minhash is None:
                raise ValueError("Index record needs a MinHash or observations")
            if legacy:
                if claimed_size is None or claimed_size <= 0:
                    raise ValueError("Set size must be positive")
                proof = None
                effective = claimed_size
                status = VERIFIED
            else:
                proof = _coerce_proof(proof, claimed_size)
                if proof is not None:
                    effective = proof.count
                    status = VERIFIED
                else:
                    if claimed_size is not None and claimed_size > 0:
                        effective = claimed_size
                    else:
                        effective = max(1, int(round(minhash.count())))
                    status = PENDING
        if effective <= 0:
            raise ValueError("Set size must be positive")
        if len(minhash) != self.h:
            raise ValueError("Expecting minhash with length %d, got %d" % (self.h, len(minhash)))
        if self._record_scheme is None:
            self._record_scheme = getattr(minhash, "scheme", None)
        return _EnsembleRecord(
            key=key,
            minhash=minhash,
            size=effective,
            status=status,
            proof=proof,
            claimed_size=claimed_size,
        )

    def _partition_for_size(self, size):
        for i, upper in enumerate(self.uppers):
            if upper is None or size <= upper:
                if self.lowers[i] is None or size >= self.lowers[i]:
                    return i
        return len(self.indexes) - 1

    def _insert_record(self, record):
        partition = self._partition_for_size(record.size)
        for r in self.indexes[partition]:
            self.indexes[partition][r].insert(record.key, record.minhash)
        self._records[record.key] = record

    def _clear_indexes(self):
        for index in self.indexes:
            for lsh in index.values():
                lsh.clear()
        self._record_scheme = None

    def _rebuild(self):
        records = sorted(self._records.values(), key=lambda record: record.size)
        self._clear_indexes()
        if not records:
            self.lowers = [None for _ in self.indexes]
            self.uppers = [None for _ in self.indexes]
            return
        sizes, counts = np.array(sorted(Counter(record.size for record in records).most_common())).T
        partitions = optimal_partitions(sizes, counts, len(self.indexes))
        for i, (lower, upper) in enumerate(partitions):
            self.lowers[i], self.uppers[i] = lower, upper
        for record in records:
            self._insert_record(record)

    def index(self, entries: Iterable[tuple[Hashable, MinHash, int]], size_proof=None, size_proofs=None) -> None:
        """Index all sets given their keys, MinHashes, and sizes.
        It can be called only once after the index is created.

        Args:
            entries (Iterable[tuple[Hashable, MinHash, int]]): An iterable of
                tuples, each must be in the form of ``(key, minhash, size)``,
                where ``key`` is the unique
                identifier of a set, ``minhash`` is the MinHash of the set,
                and ``size`` is the size or number of unique items in the set.
                Entries may also be mappings with ``key`` and either
                ``minhash``/``sketch`` or ``observations``/``items``/``records``.
                A mapping's ``size`` is only a claim unless accompanied by
                ``size_proof``; canonical observations establish an exact
                proof automatically.  A record without either proof stays
                pending and is excluded from :meth:`query_verified`.
            size_proof: Optional proof applied to every entry.
            size_proofs: Optional per-entry proofs, either a mapping from key or
                a sequence in entry order.

        Raises:
            ValueError: If the index is not empty, ``entries`` is empty,
                or a set size is not positive.

        """
        if not self.is_empty():
            raise ValueError("Cannot call index again on a non-empty index")
        created_scheme = self._record_scheme
        if not isinstance(entries, list):
            entries = list(deque(entries))
        if len(entries) == 0:
            raise ValueError("entries is empty")
        try:
            records = []
            for position, entry in enumerate(entries):
                proof = size_proof
                if isinstance(size_proofs, dict):
                    proof = size_proofs.get(entry[0] if isinstance(entry, (tuple, list)) else entry.get("key"), proof)
                elif isinstance(size_proofs, (list, tuple)):
                    proof = size_proofs[position]
                records.append(self._normalize_entry(entry, proof))
        except Exception:
            self._record_scheme = created_scheme
            raise
        if not records:
            raise ValueError("entries is empty")
        # Create optimal partitions.
        sizes, counts = np.array(sorted(Counter(record.size for record in records).most_common())).T
        partitions = optimal_partitions(sizes, counts, len(self.indexes))
        for i, (lower, upper) in enumerate(partitions):
            self.lowers[i], self.uppers[i] = lower, upper
        # Insert into partitions.
        records.sort(key=lambda record: record.size)
        curr_part = 0
        for record in records:
            u = self.uppers[curr_part]
            if record.size > u:
                curr_part += 1
            for r in self.indexes[curr_part]:
                self.indexes[curr_part][r].insert(record.key, record.minhash)
            self._records[record.key] = record

    def query(
        self,
        minhash: MinHash,
        size: Optional[int] = None,
        guard: bool = False,
        verify: Optional[bool] = None,
        recover: bool = False,
        verifier=None,
        tolerance: float = 0.0,
        include_pending: bool = False,
        with_scores: bool = False,
    ) -> Generator[Hashable, None, None]:
        """Giving the MinHash and size of the query set, retrieve
        keys that references sets with containment with respect to
        the query set greater than the threshold.

        Args:
            minhash (MinHash): The MinHash of the query set.
            size (int): The size (number of unique items) of the query set.
            guard (bool): Only return candidates whose containment, computed
                from verified distinct sizes, reaches the index threshold.
            verify (Optional[bool]): Alias for ``guard``.
            recover (bool): Also check every verified record, not only LSH
                candidates.  This restores a candidate after its record is
                updated and its partition changes.
            verifier (callable): Optional exact verifier.  It receives
                ``(query_minhash, query_size, key, record)`` and may return a
                bool, a score, or ``None`` for pending.
            tolerance (float): Guard slack for MinHash estimation noise.
            include_pending (bool): With ``guard``, also return records that
                lack a verified size so the caller can review them.
            with_scores (bool): Yield ``(key, containment_or_None)`` tuples.

        Returns:
            Generator[Hashable, None, None]: an iterator of keys.

        """
        if size is None:
            size = max(1, int(round(minhash.count())))
        guard = bool(guard or verify)
        if not guard:
            # Preserve the original lazy candidate generator and its memory
            # profile.  Only the guarded path needs to materialize candidates.
            for i, index in enumerate(self.indexes):
                u = self.uppers[i]
                if u is None:
                    continue
                b, r = self._get_optimal_param(u, size)
                for key in index[r]._query_b(minhash, b):
                    yield (key, None) if with_scores else key
            return
        if recover:
            candidates = [record.key for record in getattr(self, "_records", {}).values()
                          if record.status == VERIFIED]
        else:
            candidates = []
            for i, index in enumerate(self.indexes):
                u = self.uppers[i]
                if u is None:
                    continue
                b, r = self._get_optimal_param(u, size)
                # The permutation-scheme guard lives in the inner MinHashLSH
                # (_query_b calls _check_scheme_consistency), so it is checked
                # lazily as this generator is iterated and only for partitions
                # that have had an insert. A query reaching only empty partitions
                # returns nothing regardless, so it cannot yield wrong results.
                candidates.extend(index[r]._query_b(minhash, b))
            if guard and verifier is not None and self._records:
                candidates.extend(record.key for record in self._records.values())

        seen = set()
        for key in candidates:
            if key in seen:
                continue
            seen.add(key)
            record = getattr(self, "_records", {}).get(key)
            if record is None:
                if include_pending:
                    yield (key, None) if with_scores else key
                continue
            score = None
            if verifier is not None:
                score = verifier(minhash, size, key, record)
                if isinstance(score, bool):
                    score = 1.0 if score else 0.0
            elif record.status == VERIFIED:
                score = containment_score(minhash, size, record.minhash, record.size)
            if score is None:
                if record.status == PENDING and include_pending:
                    yield (key, None) if with_scores else key
                continue
            if score >= self.threshold - tolerance:
                yield (key, float(score)) if with_scores else key

    def query_verified(self, minhash: MinHash, size: int, **kwargs):
        """Return only candidates confirmed by the containment guard.

        ``recover=True`` additionally checks every verified record, which is
        useful after an update moved a record to an adjacent partition.
        """
        kwargs["guard"] = True
        return self.query(minhash, size, **kwargs)

    def query_pending(self, minhash: MinHash, size: int):
        """Yield only candidates that cannot be verified because size is missing."""
        for key, score in self.query(minhash, size, guard=True, include_pending=True, with_scores=True):
            if score is None:
                yield key

    @property
    def pending_keys(self):
        return {key for key, record in getattr(self, "_records", {}).items() if record.status == PENDING}

    @property
    def verified_keys(self):
        return {key for key, record in getattr(self, "_records", {}).items() if record.status == VERIFIED}

    @property
    def pending(self):
        return self.pending_keys

    @property
    def verified(self):
        return self.verified_keys

    def record_status(self, key: Hashable):
        record = getattr(self, "_records", {}).get(key)
        if record is None:
            return None
        return record.status

    def record_size(self, key: Hashable):
        record = getattr(self, "_records", {}).get(key)
        return None if record is None else record.size

    def status(self, key: Hashable):
        return self.record_status(key)

    def size(self, key: Hashable):
        return self.record_size(key)

    def update(
        self,
        key: Hashable,
        minhash: Optional[MinHash] = None,
        size: Optional[int] = None,
        observations=None,
        size_proof=None,
    ):
        """Insert or replace a record and rebuild the affected partitions.

        Supplying canonical observations establishes an exact distinct-size
        proof, so a previously pending key becomes verifiable.  Rebuilding the
        partition boundaries is what lets recovered candidates appear in their
        new, adjacent partition.
        """
        entry = {
            "key": key,
            "minhash": minhash,
            "size": size,
            "observations": observations,
            "size_proof": size_proof,
        }
        record = self._normalize_entry(entry)
        previous = self._records.get(key)
        self._records[key] = record
        try:
            self._rebuild()
        except Exception:
            if previous is None:
                self._records.pop(key, None)
            else:
                self._records[key] = previous
            raise
        return record.status

    def upsert(self, key: Hashable, minhash: Optional[MinHash] = None, size: Optional[int] = None, **kwargs):
        """Alias for :meth:`update`."""
        return self.update(key, minhash, size, **kwargs)

    def confirm(self, key: Hashable, size: int):
        """Attach an explicit distinct-size proof to an existing pending record."""
        record = self._records.get(key)
        if record is None:
            raise KeyError(key)
        proof = SizeProof(int(size), kind="confirmed")
        record.size = proof.count
        record.proof = proof
        record.status = VERIFIED
        self._rebuild()
        return record.status

    def remove(self, key: Hashable):
        """Remove a record and rebuild the index."""
        if key not in self._records:
            raise KeyError(key)
        del self._records[key]
        self._rebuild()

    def __contains__(self, key: Hashable) -> bool:
        """Args:
            key (hashable): The unique identifier of a set.

        Returns:
            bool: True only if the key exists in the index.

        """
        return any(any(key in index[r] for r in index) for index in self.indexes)

    def is_empty(self) -> bool:
        """Returns:
        bool: Check if the index is empty.

        """
        return all(all(index[r].is_empty() for r in index) for index in self.indexes)


if __name__ == "__main__":
    import numpy as np

    xqs = np.exp(np.linspace(-5, 5, 10))
    threshold = 0.5
    max_r = 8
    num_perm = 256
    false_negative_weight, false_positive_weight = 0.5, 0.5
    for xq in xqs:
        b, r = _optimal_param(threshold, num_perm, max_r, xq, false_positive_weight, false_negative_weight)
        logger.info("threshold: %.2f, xq: %.3f, b: %d, r: %d", threshold, xq, b, r)
