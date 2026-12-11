from __future__ import annotations

import copy
import math
import struct
import warnings
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Optional

import numpy as np

try:
    from .hyperloglog_const import _bias, _raw_estimate, _thresholds
except ImportError:
    # For Python 2
    from hyperloglog_const import _bias, _raw_estimate, _thresholds

from datasketch.hashfunc import sha1_hash32, sha1_hash64

# Get the number of bits starting from the first non-zero bit to the right
_bit_length = lambda bits: bits.bit_length()
# For < Python 2.7
if not hasattr(int, "bit_length"):
    _bit_length = lambda bits: len(bin(bits)) - 2 if bits > 0 else 0


class HyperLogLogStatus(str, Enum):
    """Read-only lifecycle and 32-bit saturation state of a HyperLogLog."""

    UNINITIALIZED = "uninitialized"
    NORMAL = "normal"
    NEAR_SATURATION = "near_saturation"
    SATURATED = "saturated"
    INVALID = "invalid"

    # Convenient aliases for callers using adjective/state naming.
    EMPTY = "uninitialized"
    ORDINARY = "normal"
    NEAR_SATURATED = "near_saturation"
    SATURATION = "saturated"
    MALFORMED = "invalid"

    @classmethod
    def _missing_(cls, value):
        if not isinstance(value, str):
            return None
        normalized = value.strip().lower().replace("-", "_")
        aliases = {
            "uninitialized": cls.UNINITIALIZED,
            "empty": cls.UNINITIALIZED,
            "normal": cls.NORMAL,
            "ordinary": cls.NORMAL,
            "near_saturation": cls.NEAR_SATURATION,
            "near_saturated": cls.NEAR_SATURATION,
            "saturated": cls.SATURATED,
            "saturation": cls.SATURATED,
            "invalid": cls.INVALID,
            "malformed": cls.INVALID,
        }
        return aliases.get(normalized)


_DEFAULT_NEAR_SATURATION_RATIO = 0.5


@dataclass(frozen=True)
class HyperLogLogEstimate:
    """Immutable register-only HyperLogLog reading.

    The numeric estimate uses the same interval corrections as
    HyperLogLog.count.  Status makes zero/uninitialized, ordinary,
    near-saturation, and unrepresentable saturated readings explicit.
    """

    status: HyperLogLogStatus
    estimate: Optional[float]
    raw_estimate: float
    zero_registers: int
    register_count: int
    saturation_bound: int
    saturation_ratio: float
    corrected_estimate: Optional[float] = None
    valid: bool = True
    near_saturation_ratio: float = _DEFAULT_NEAR_SATURATION_RATIO

    @property
    def value(self) -> Optional[float]:
        return self.estimate

    @property
    def count(self) -> Optional[float]:
        return self.estimate

    @property
    def state(self) -> HyperLogLogStatus:
        return self.status

    @property
    def raw(self) -> float:
        return self.raw_estimate

    @property
    def zeros(self) -> int:
        return self.zero_registers

    @property
    def m(self) -> int:
        return self.register_count

    @property
    def is_uninitialized(self) -> bool:
        return self.status is HyperLogLogStatus.UNINITIALIZED

    @property
    def is_normal(self) -> bool:
        return self.status is HyperLogLogStatus.NORMAL

    @property
    def is_near_saturated(self) -> bool:
        return self.status is HyperLogLogStatus.NEAR_SATURATION

    @property
    def is_saturated(self) -> bool:
        return self.status is HyperLogLogStatus.SATURATED

    @property
    def is_invalid(self) -> bool:
        return self.status is HyperLogLogStatus.INVALID

    @property
    def finite(self) -> bool:
        return self.estimate is not None and math.isfinite(self.estimate)

    def __float__(self) -> float:
        if self.estimate is None:
            raise ValueError("This HyperLogLog reading has no numeric estimate")
        return float(self.estimate)

    def __iter__(self):
        yield self.status
        yield self.estimate

    def __getitem__(self, index):
        if index == 0:
            return self.status
        if index == 1:
            return self.estimate
        raise IndexError("HyperLogLogEstimate only contains status and estimate")


HyperLogLogReading = HyperLogLogEstimate
HyperLogLogCountResult = HyperLogLogEstimate
CardinalityEstimate = HyperLogLogEstimate


class HyperLogLog:
    """The HyperLogLog data sketch for estimating
    cardinality of very large dataset in a single pass.
    The original HyperLogLog is described `here
    <http://algo.inria.fr/flajolet/Publications/FlFuGaMe07.pdf>`_.

    This HyperLogLog implementation is based on:
    https://github.com/svpcom/hyperloglog

    Args:
        p (int): The precision parameter. It is ignored if
            the `reg` is given.
        reg (Optional[numpy.ndarray]): The internal state.
            This argument is for initializing the HyperLogLog from
            an existing one.
        hashfunc (Callable): The hash function used by this MinHash.
            It takes the input passed to the `update` method and
            returns an integer that can be encoded with 32 bits.
            The default hash function is based on SHA1 from hashlib_.
        hashobj (**deprecated**): This argument is deprecated since version
            1.4.0. It is a no-op and has been replaced by `hashfunc`.

    """

    __slots__ = ("alpha", "hashfunc", "m", "max_rank", "p", "reg")

    # The range of the hash values used for HyperLogLog
    _hash_range_bit = 32
    _hash_range_byte = 4
    _status_uses_32bit_correction = True

    def _get_alpha(self, p):
        if not (4 <= p <= 16):
            raise ValueError("p=%d should be in range [4 : 16]" % p)
        if p == 4:
            return 0.673
        if p == 5:
            return 0.697
        if p == 6:
            return 0.709
        return 0.7213 / (1.0 + 1.079 / (1 << p))

    def __init__(
        self,
        p: int = 8,
        reg: Optional[np.ndarray] = None,
        hashfunc: Callable = sha1_hash32,
        hashobj: Optional[object] = None,  # Deprecated
    ):
        if reg is None:
            self.p = p
            self.m = 1 << p
            self.reg = np.zeros((self.m,), dtype=np.int8)
        else:
            # Check if the register has the correct type
            if not isinstance(reg, np.ndarray):
                raise ValueError("The imported register must be a numpy.ndarray.")
            # We have to check if the imported register has the correct length.
            self.m = reg.size
            self.p = _bit_length(self.m) - 1
            if 1 << self.p != self.m:
                raise ValueError(
                    "The imported register has \
                    incorrect size. Expect a power of 2."
                )
            # Generally we trust the user to import register that contains
            # reasonable counter values, so we don't check for every values.
            self.reg = reg
        # Check the hash function.
        if not callable(hashfunc):
            raise ValueError("The hashfunc must be a callable.")
        # Check for use of hashobj and issue warning.
        if hashobj is not None:
            warnings.warn("hashobj is deprecated, use hashfunc instead.", DeprecationWarning, stacklevel=2)
        self.hashfunc = hashfunc
        # Common settings
        self.alpha = self._get_alpha(self.p)
        self.max_rank = self._hash_range_bit - self.p

    def update(self, b) -> None:
        """Update the HyperLogLog with a new data value in bytes.
        The value will be hashed using the hash function specified by
        the `hashfunc` argument in the constructor.

        Args:
            b: The value to be hashed using the hash function specified.

        Example:
            To update with a new string value (using the default SHA1 hash
            function, which requires bytes as input):

            .. code-block:: python

                hll = HyperLogLog()
                hll.update("new value".encode("utf-8"))

            We can also use a different hash function, for example, `pyfarmhash`:

            .. code-block:: python

                import farmhash


                def _hash_32(b):
                    return farmhash.hash32(b)


                hll = HyperLogLog(hashfunc=_hash_32)
                hll.update("new value")

        """
        # Digest the hash object to get the hash value
        hv = self.hashfunc(b)
        # Get the index of the register using the first p bits of the hash
        reg_index = hv & (self.m - 1)
        # Get the rest of the hash
        bits = hv >> self.p
        # Update the register
        self.reg[reg_index] = max(self.reg[reg_index], self._get_rank(bits))

    def _raw_estimate(self) -> float:
        # Cast before negation so unsigned imported registers do not wrap.
        return self.alpha * float(self.m**2) / np.sum(2.0 ** (-self.reg.astype(np.float64)))

    def _zero_register_count(self) -> int:
        return int(self.m - np.count_nonzero(self.reg))

    def _resolve_count(
        self,
        e: float,
        num_zero: Optional[int] = None,
        *,
        warn: bool = True,
    ) -> float:
        # Small range correction
        small_range_threshold = (5.0 / 2.0) * self.m
        if warn and abs(e - small_range_threshold) / small_range_threshold < 0.15:
            warnings.warn(
                "Warning: estimate is close to error correction threshold. "
                "Output may not satisfy HyperLogLog accuracy guarantee.",
                stacklevel=2,
            )
        if e <= small_range_threshold:
            if num_zero is None:
                num_zero = self._zero_register_count()
            # Linear counting is only defined when at least one register is zero;
            # otherwise the raw estimate is used (Flajolet et al., 2007, Figure 3).
            if num_zero > 0:
                return self._linearcounting(num_zero)
        # Normal range, no correction
        if e <= (1.0 / 30.0) * (1 << self._hash_range_bit):
            return e
        # Large range correction
        return self._largerange_correction(e)

    def _count_for_status(self, e: float, num_zero: int) -> float:
        return self._resolve_count(e, num_zero, warn=False)

    def count(self) -> float:
        """Estimate the cardinality of the data values seen so far.

        Returns:
            float: The estimated cardinality.

        """
        return self._resolve_count(self._raw_estimate())

    def count_with_status(
        self,
        near_saturation_ratio: Optional[float] = _DEFAULT_NEAR_SATURATION_RATIO,
    ) -> HyperLogLogEstimate:
        """Read the current register snapshot with an explicit saturation state.

        This method is register-only and deterministic: it does not update the
        sketch, retain a second register table, or use the 64-bit estimator.
        The ordinary numeric estimate follows the same interval rules as count.

        Args:
            near_saturation_ratio: Raw-estimate divided by the 32-bit hash
                bound at or above which the reading is classified as near
                saturation.  The default is a conservative 0.5 band.

        Returns:
            HyperLogLogEstimate: The estimate, raw harmonic estimate, zero
            register count, ratio to the 32-bit bound, and status.

        """
        if near_saturation_ratio is None:
            near_saturation_ratio = _DEFAULT_NEAR_SATURATION_RATIO
        if not 0.0 < near_saturation_ratio <= 1.0:
            raise ValueError("near_saturation_ratio must be in (0, 1]")

        raw_estimate = float(self._raw_estimate())
        zero_registers = self._zero_register_count()
        saturation_bound = 1 << self._hash_range_bit
        saturation_ratio = raw_estimate / float(saturation_bound)
        large_correction_threshold = (1.0 / 30.0) * saturation_bound

        if zero_registers == self.m:
            status = HyperLogLogStatus.UNINITIALIZED
            estimate: Optional[float] = 0.0
            corrected_estimate = None
        elif not math.isfinite(raw_estimate) or (self._status_uses_32bit_correction and saturation_ratio >= 1.0):
            # The 32-bit large-range logarithm has no real argument at or
            # above the raw 2**32 boundary.  Preserve the explicit state
            # instead of producing NaN.
            status = HyperLogLogStatus.SATURATED
            estimate = math.inf
            corrected_estimate = None
        elif saturation_ratio >= near_saturation_ratio:
            status = HyperLogLogStatus.NEAR_SATURATION
            estimate = float(self._count_for_status(raw_estimate, zero_registers))
            corrected_estimate = estimate if raw_estimate > large_correction_threshold else None
        else:
            status = HyperLogLogStatus.NORMAL
            estimate = float(self._count_for_status(raw_estimate, zero_registers))
            corrected_estimate = estimate if raw_estimate > large_correction_threshold else None

        return HyperLogLogEstimate(
            status=status,
            estimate=estimate,
            raw_estimate=raw_estimate,
            zero_registers=zero_registers,
            register_count=self.m,
            saturation_bound=saturation_bound,
            saturation_ratio=saturation_ratio,
            corrected_estimate=corrected_estimate,
            valid=True,
            near_saturation_ratio=float(near_saturation_ratio),
        )

    def estimate_with_status(
        self,
        near_saturation_ratio: Optional[float] = _DEFAULT_NEAR_SATURATION_RATIO,
    ) -> HyperLogLogEstimate:
        """Alias for count_with_status."""
        return self.count_with_status(near_saturation_ratio)

    def read_estimate(
        self,
        near_saturation_ratio: Optional[float] = _DEFAULT_NEAR_SATURATION_RATIO,
    ) -> HyperLogLogEstimate:
        """Alias for count_with_status."""
        return self.count_with_status(near_saturation_ratio)

    def inspect(
        self,
        near_saturation_ratio: Optional[float] = _DEFAULT_NEAR_SATURATION_RATIO,
    ) -> HyperLogLogEstimate:
        """Alias for count_with_status."""
        return self.count_with_status(near_saturation_ratio)

    def get_status(
        self,
        near_saturation_ratio: Optional[float] = _DEFAULT_NEAR_SATURATION_RATIO,
    ) -> HyperLogLogStatus:
        """Return only the classification for the current register snapshot."""
        return self.count_with_status(near_saturation_ratio).status

    def estimate(
        self,
        near_saturation_ratio: Optional[float] = _DEFAULT_NEAR_SATURATION_RATIO,
    ) -> HyperLogLogEstimate:
        """Alias for count_with_status."""
        return self.count_with_status(near_saturation_ratio)

    def get_count_status(
        self,
        near_saturation_ratio: Optional[float] = _DEFAULT_NEAR_SATURATION_RATIO,
    ) -> HyperLogLogEstimate:
        """Alias for count_with_status."""
        return self.count_with_status(near_saturation_ratio)

    def merge(self, other: HyperLogLog) -> None:
        """Merge the other HyperLogLog with this one, making this the union of the
        two.

        Args:
            other (HyperLogLog): The other HyperLogLog to be merged.

        """
        if self.m != other.m or self.p != other.p:
            raise ValueError(
                "Cannot merge HyperLogLog with different\
                    precisions."
            )
        self.reg = np.maximum(self.reg, other.reg)

    def digest(self) -> np.ndarray:
        """Returns:
        numpy.array: The current internal state.

        """
        return copy.copy(self.reg)

    def copy(self) -> HyperLogLog:
        """Create a copy of the current HyperLogLog by exporting its state.

        Returns:
            HyperLogLog: A copy of the current HyperLogLog.

        """
        return self.__class__(reg=self.digest(), hashfunc=self.hashfunc)

    def is_empty(self) -> bool:
        """Returns:
        bool: True if the current HyperLogLog is empty - at the state of just
        initialized.

        """
        return not np.any(self.reg)

    def clear(self) -> None:
        """Reset the current HyperLogLog to empty."""
        self.reg = np.zeros((self.m,), dtype=np.int8)

    def __len__(self) -> int:
        """Returns:
        int: Get the size of the HyperLogLog as the size of
            `reg`.

        """
        return len(self.reg)

    def __eq__(self, other: HyperLogLog) -> bool:
        """Check equivalence between two HyperLogLogs.

        Args:
            other (HyperLogLog):

        Returns:
            bool: True if both have the same internal state.

        """
        return (
            type(self) is type(other)
            and self.p == other.p
            and self.m == other.m
            and np.array_equal(self.reg, other.reg)
        )

    def _get_rank(self, bits):
        rank = self.max_rank - _bit_length(bits) + 1
        if rank <= 0:
            raise ValueError(
                "Hash value overflow, maximum size is %d\
                    bits"
                % self.max_rank
            )
        return rank

    def _linearcounting(self, num_zero):
        return self.m * np.log(self.m / float(num_zero))

    def _largerange_correction(self, e):
        bound = float(1 << 32)
        if e >= bound:
            return float("inf")
        with np.errstate(divide="ignore", invalid="ignore"):
            return -bound * np.log1p(-e / bound)

    @classmethod
    def union(cls, *hyperloglogs: HyperLogLog) -> HyperLogLog:
        if len(hyperloglogs) < 2:
            raise ValueError(
                "Cannot union less than 2 HyperLogLog\
                    sketches"
            )
        m = hyperloglogs[0].m
        if not all(h.m == m for h in hyperloglogs):
            raise ValueError(
                "Cannot union HyperLogLog sketches with\
                    different precisions"
            )
        reg = np.maximum.reduce([h.reg for h in hyperloglogs])
        return cls(reg=reg, hashfunc=hyperloglogs[0].hashfunc)

    def bytesize(self) -> int:
        """Get the size of the HyperLogLog in bytes."""
        # Since p is no larger than 64, use 8 bits
        p_size = struct.calcsize("B")
        # Each register value is no larger than 64, use 8 bits
        # TODO: is there a way to use 5 bits instead of 8 bits
        # to store integer in Python?
        reg_val_size = struct.calcsize("B")
        return p_size + reg_val_size * self.m

    def serialize(self, buf):
        if len(buf) < self.bytesize():
            raise ValueError(
                "The buffer does not have enough space\
                    for holding this HyperLogLog."
            )
        fmt = "B%dB" % self.m
        struct.pack_into(fmt, buf, 0, self.p, *self.reg)

    @classmethod
    def deserialize(cls, buf):
        size = struct.calcsize("B")
        try:
            p = struct.unpack_from("B", buf, 0)[0]
        except TypeError:
            p = struct.unpack_from("B", memoryview(buf), 0)[0]
        h = cls(p)
        offset = size
        try:
            h.reg = np.array(struct.unpack_from("%dB" % h.m, buf, offset), dtype=np.int8)
        except TypeError:
            h.reg = np.array(struct.unpack_from("%dB" % h.m, memoryview(buf), offset), dtype=np.int8)
        return h

    def __getstate__(self):
        buf = bytearray(self.bytesize())
        self.serialize(buf)
        return buf

    def __setstate__(self, buf):
        size = struct.calcsize("B")
        try:
            p = struct.unpack_from("B", buf, 0)[0]
        except TypeError:
            p = struct.unpack_from("B", memoryview(buf), 0)[0]
        self.__init__(p=p)
        offset = size
        try:
            self.reg = np.array(struct.unpack_from("%dB" % self.m, buf, offset), dtype=np.int8)
        except TypeError:
            self.reg = np.array(struct.unpack_from("%dB" % self.m, memoryview(buf), offset), dtype=np.int8)


class HyperLogLogPlusPlus(HyperLogLog):
    """HyperLogLog++ is an enhanced HyperLogLog `from Google.

    <http://research.google.com/pubs/pub40671.html>`_.
    Main changes from the original HyperLogLog:

    1. Use 64 bits instead of 32 bits for hash function
    2. A new small-cardinality estimation scheme
    3. Sparse representation (not implemented here)

    Args:
        p (int): The precision parameter. It is ignored if
            the `reg` is given.
        reg (Optional[numpy.array]): The internal state.
            This argument is for initializing the HyperLogLog from
            an existing one.
        hashfunc (Callable): The hash function used by this MinHash.
            It takes the input passed to the `update` method and
            returns an integer that can be encoded with 64 bits.
            The default hash function is based on SHA1 from hashlib_.
        hashobj (**deprecated**): This argument is deprecated since version
            1.4.0. It is a no-op and has been replaced by `hashfunc`.

    """

    _hash_range_bit = 64
    _hash_range_byte = 8
    _status_uses_32bit_correction = False

    def __init__(
        self,
        p: int = 8,
        reg: Optional[np.ndarray] = None,
        hashfunc: Callable = sha1_hash64,
        hashobj: Optional[object] = None,
    ):
        super(HyperLogLogPlusPlus, self).__init__(p=p, reg=reg, hashfunc=hashfunc, hashobj=hashobj)

    def _get_threshold(self, p):
        return _thresholds[p - 4]

    def _estimate_bias(self, e, p):
        bias_vector = _bias[p - 4]
        estimate_vector = _raw_estimate[p - 4]
        nearest_neighbors = np.argsort((e - estimate_vector) ** 2)[:6]
        return np.mean(bias_vector[nearest_neighbors])

    def _count_for_status(self, e: float, num_zero: int) -> float:
        if num_zero > 0:
            # linear counting
            lc = self._linearcounting(num_zero)
            if lc <= self._get_threshold(self.p):
                return lc
        if e <= 5 * self.m:
            return e - self._estimate_bias(e, self.p)
        return e

    def count(self) -> float:
        """Estimate the cardinality of the data values seen so far."""
        return self._count_for_status(self._raw_estimate(), self._zero_register_count())
