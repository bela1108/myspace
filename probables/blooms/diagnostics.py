"""Explainable per-key frequency diagnostics for counting Bloom filters.

A counting Bloom filter increments a physical bucket once for every hash slot that maps to it.
When several slots for the same key collide, the raw bucket therefore contains the key's count
multiple times.  The diagnostic groups those slots, preserves the original per-slot readings,
and reports the integer range that can be established from the persisted buckets alone.
"""

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from probables.constants import UINT32_T_MAX
from probables.hashes import HashResultsT, KeyT

if TYPE_CHECKING:
    from probables.blooms.countingbloom import CountingBloomFilter

__all__ = [
    "BucketFrequencyEvidence",
    "FrequencyDiagnosis",
    "KeyFrequencyDiagnosis",
    "KeyFrequencyDiagnostic",
    "diagnose_frequency",
    "diagnose_key_frequency",
    "frequency_diagnosis",
    "key_frequency_diagnostic",
]


@dataclass(frozen=True, slots=True)
class BucketFrequencyEvidence:
    """Evidence for one distinct physical bucket used by a diagnosed key."""

    index: int
    hash_slots: tuple[int, ...]
    multiplicity: int
    raw_count: int
    saturated: bool
    upper_bound: int | None
    quotient: int | None
    remainder: int | None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly representation of the bucket evidence."""
        return {
            "index": self.index,
            "hash_slots": list(self.hash_slots),
            "multiplicity": self.multiplicity,
            "raw_count": self.raw_count,
            "saturated": self.saturated,
            "upper_bound": self.upper_bound,
            "quotient": self.quotient,
            "remainder": self.remainder,
        }


@dataclass(frozen=True, slots=True)
class KeyFrequencyDiagnosis:
    """The observable frequency bounds and human-readable evidence for one key."""

    key: KeyT | None
    hashes: tuple[int, ...]
    indexes: tuple[int, ...]
    raw_readings: tuple[int, ...]
    legacy_reading: int
    buckets: tuple[BucketFrequencyEvidence, ...]
    elements_added: int
    lower_bound: int
    upper_bound: int | None
    bucket_upper_bound: int | None
    recovered_count: int | None
    exact_pattern: bool
    has_saturated_bucket: bool

    @property
    def exact(self) -> bool:
        """Whether all unsaturated evidence has one exact zero-collision reconstruction."""
        return self.exact_pattern

    @property
    def is_exact(self) -> bool:
        """Alias for exact_pattern."""
        return self.exact_pattern

    @property
    def exact_count(self) -> int | None:
        """The exact reconstructed count when the bucket pattern is exact."""
        return self.recovered_count if self.exact_pattern else None

    @property
    def estimate(self) -> int | None:
        """The tightest multiplicity-corrected integer upper estimate."""
        return self.bucket_upper_bound

    @property
    def count(self) -> int | None:
        """Alias for the multiplicity-corrected estimate."""
        return self.bucket_upper_bound

    @property
    def lower(self) -> int:
        """Alias for ``lower_bound``."""
        return self.lower_bound

    @property
    def upper(self) -> int | None:
        """Alias for ``upper_bound``."""
        return self.upper_bound

    @property
    def range(self) -> tuple[int, int | None]:
        """The deterministic integer range consistent with the raw buckets."""
        return self.lower_bound, self.upper_bound

    @property
    def bounds(self) -> tuple[int, int | None]:
        """Alias for range."""
        return self.range

    @property
    def min_count(self) -> int:
        """The lower endpoint of the deterministic range."""
        return self.lower_bound

    @property
    def max_count(self) -> int | None:
        """The upper endpoint of the deterministic range, or None when unbounded."""
        return self.upper_bound

    @property
    def raw_counts(self) -> tuple[int, ...]:
        """Alias for raw_readings."""
        return self.raw_readings

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly representation of the diagnosis."""
        return {
            "key": self.key.decode("utf-8") if isinstance(self.key, bytes) else self.key,
            "hashes": list(self.hashes),
            "indexes": list(self.indexes),
            "raw_readings": list(self.raw_readings),
            "legacy_reading": self.legacy_reading,
            "buckets": [bucket.to_dict() for bucket in self.buckets],
            "elements_added": self.elements_added,
            "lower_bound": self.lower_bound,
            "upper_bound": self.upper_bound,
            "bucket_upper_bound": self.bucket_upper_bound,
            "recovered_count": self.recovered_count,
            "exact_pattern": self.exact_pattern,
            "has_saturated_bucket": self.has_saturated_bucket,
        }

    def explain(self) -> str:
        """Render a concise, explainable report of the bucket arithmetic."""
        lines = [f"Key frequency diagnosis for {self.key!r}"]
        lines.append(f"Old per-hash raw readings: {list(self.raw_readings)}")
        lines.append(f"Old minimum report: {self.legacy_reading}")
        for bucket in self.buckets:
            slots = ", ".join(str(slot) for slot in bucket.hash_slots)
            if bucket.saturated:
                lines.append(
                    f"Bucket {bucket.index} (hash slots {slots}, multiplicity {bucket.multiplicity}): "
                    f"raw={bucket.raw_count} is saturated at {UINT32_T_MAX}; its true total has no finite upper bound"
                )
            else:
                lines.append(
                    f"Bucket {bucket.index} (hash slots {slots}, multiplicity {bucket.multiplicity}): "
                    f"raw={bucket.raw_count}; integer upper bound = floor({bucket.raw_count}/"
                    f"{bucket.multiplicity}) = {bucket.upper_bound}"
                )
        upper_text = "unbounded" if self.upper_bound is None else str(self.upper_bound)
        lines.append(f"Deterministic range from bucket evidence: {self.lower_bound}..{upper_text}")
        if self.exact_pattern and self.recovered_count is not None:
            lines.append(
                f"Exact zero-collision reconstruction: {self.recovered_count} write(s); "
                "the raw buckets are all exact multiples of their slot multiplicities"
            )
        else:
            lines.append("Collision excess, remainders, or saturation prevent an exact count from these buckets alone")
        return "\n".join(lines)

    def report(self) -> str:
        """Alias for :meth:`explain`."""
        return self.explain()

    def __str__(self) -> str:
        return self.explain()

    def __iter__(self):
        yield self.lower_bound
        yield self.upper_bound

    def __getitem__(self, item: int | str) -> Any:
        if isinstance(item, str):
            return self.to_dict()[item]
        return tuple(self)[item]


def diagnose_key_frequency(
    filter: "CountingBloomFilter",
    key: KeyT | None = None,
    hashes: HashResultsT | None = None,
) -> KeyFrequencyDiagnosis:
    """Diagnose one key using only the counting filter's current persisted buckets.

    The returned range is valid for additive insertions.  For each distinct bucket touched by the
    key, let ``m`` be the number of the key's hash slots mapped to that bucket and ``r`` the raw
    stored count.  The key's own contributions are ``m * n``, while other keys may add a
    nonnegative collision amount.  Thus an ordinary bucket proves ``n <= floor(r / m)``.  A bucket
    at ``UINT32_T_MAX`` is saturated and contributes no finite upper bound.
    """
    if hashes is None:
        if key is None:
            msg = "diagnose_key_frequency requires a key or precomputed hashes"
            raise ValueError(msg)
        hashes = filter.hashes(key)

    slot_count = filter.number_hashes
    indexes = tuple(int(hashes[slot]) % filter.number_bits for slot in range(slot_count))
    raw_readings = tuple(int(filter.bloom[index]) for index in indexes)
    legacy_reading = min(raw_readings) if raw_readings else 0

    grouped_slots: dict[int, list[int]] = {}
    for slot, index in enumerate(indexes):
        grouped_slots.setdefault(index, []).append(slot)

    evidence: list[BucketFrequencyEvidence] = []
    finite_upper_bounds: list[int] = []
    quotient_values: list[int] = []
    exact_pattern = True
    has_saturated_bucket = False

    for index, slots in grouped_slots.items():
        multiplicity = len(slots)
        raw_count = int(filter.bloom[index])
        saturated = raw_count == UINT32_T_MAX
        if saturated:
            has_saturated_bucket = True
            bucket_upper: int | None = None
            quotient: int | None = None
            remainder: int | None = None
            exact_pattern = False
        else:
            quotient, remainder = divmod(raw_count, multiplicity)
            bucket_upper = quotient
            finite_upper_bounds.append(quotient)
            quotient_values.append(quotient)
            if remainder != 0:
                exact_pattern = False

        evidence.append(
            BucketFrequencyEvidence(
                index=index,
                hash_slots=tuple(slots),
                multiplicity=multiplicity,
                raw_count=raw_count,
                saturated=saturated,
                upper_bound=bucket_upper,
                quotient=quotient,
                remainder=remainder,
            )
        )

    bucket_upper_bound = min(finite_upper_bounds) if finite_upper_bounds else None
    if quotient_values and all(quotient == quotient_values[0] for quotient in quotient_values):
        recovered_count = quotient_values[0]
    else:
        recovered_count = None
        exact_pattern = False

    upper_bound = bucket_upper_bound
    return KeyFrequencyDiagnosis(
        key=key,
        hashes=tuple(int(value) for value in hashes[:slot_count]),
        indexes=indexes,
        raw_readings=raw_readings,
        legacy_reading=legacy_reading,
        buckets=tuple(evidence),
        elements_added=int(filter.elements_added),
        lower_bound=0,
        upper_bound=upper_bound,
        bucket_upper_bound=bucket_upper_bound,
        recovered_count=recovered_count if exact_pattern else None,
        exact_pattern=exact_pattern and recovered_count is not None,
        has_saturated_bucket=has_saturated_bucket,
    )


FrequencyDiagnosis = KeyFrequencyDiagnosis
KeyFrequencyDiagnostic = KeyFrequencyDiagnosis
diagnose_frequency = diagnose_key_frequency
frequency_diagnosis = diagnose_key_frequency
key_frequency_diagnostic = diagnose_key_frequency
