import numpy as np

from .abc import Codec
from .compat import ensure_ndarray_like, ndarray_copy

# The size in bits of the mantissa/significand for the various floating types.
# You cannot keep more bits of data than you have available.
# https://en.wikipedia.org/wiki/IEEE_754
max_bits = {
    "float16": 10,
    "float32": 23,
    "float64": 52,
}

# Process large arrays in blocks so the additional mask/temporary memory stays
# bounded.  One block is about four MiB for the benchmark dtype.
_CHUNK_BYTES = 4 << 20


def _round_chunk(source, target, keepbits, mantissa_bits):
    """Round one block and preserve IEEE-754 category boundaries."""
    dropped_bits = mantissa_bits - keepbits
    signed_dtype = target.dtype
    unsigned_dtype = np.dtype(source.dtype.str.replace("f", "u"))

    # This is the historical round-to-nearest, ties-to-even bit operation.
    mask = (np.array(-1, dtype=signed_dtype) >> dropped_bits) << dropped_bits
    half_quantum1 = (1 << (dropped_bits - 1)) - 1

    target += ((target >> dropped_bits) & 1) + half_quantum1
    target &= mask

    decoded = target.view(source.dtype)
    # Original NaN/infinity patterns must keep their category and payload.
    # A finite extreme can otherwise carry into the reserved exponent-all-ones
    # pattern and become an infinity; restore its original finite bits.
    preserve_bits = (~np.isfinite(source)) | (~np.isfinite(decoded))
    if np.any(preserve_bits):
        target_words = target.view(unsigned_dtype)
        source_words = source.view(unsigned_dtype)
        np.copyto(target_words, source_words, where=preserve_bits)


class BitRound(Codec):
    """Floating-point bit rounding codec

    Drops a specified number of bits from the floating point mantissa,
    leaving an array more amenable to compression. The number of bits to keep should
    be determined by an information analysis of the data to be compressed.
    The approach is based on the paper by Klöwer et al. 2021
    (https://www.nature.com/articles/s43588-021-00156-2). See
    https://github.com/zarr-developers/numcodecs/issues/298 for discussion
    and the original implementation in Julia referred to at
    https://github.com/milankl/BitInformation.jl

    Parameters
    ----------

    keepbits: int
        The number of bits of the mantissa to keep. The range allowed
        depends on the dtype input data. If keepbits is
        equal to the maximum allowed for the data type, this is equivalent
        to no transform.

    Notes
    -----
    Rounding is performed on IEEE-754 bit patterns, so little-endian and
    big-endian arrays with the same logical values use the same mapping.
    NaN payloads and signed infinities are preserved exactly. Finite values
    whose rounding would produce NaN or infinity are restored to their
    original finite bit patterns. Signed zero is handled by the bit rounding
    operation and retains its sign.
    """

    codec_id = "bitround"

    def __init__(self, keepbits: int):
        if keepbits < 0:
            raise ValueError("keepbits must be zero or positive")
        self.keepbits = keepbits

    def encode(self, buf):
        """Create int array by rounding floating-point data

        The itemsize will be preserved, but the output should be much more
        compressible.
        """
        a = ensure_ndarray_like(buf)
        if a.dtype.kind != "f" or a.dtype.name not in max_bits:
            raise TypeError("Only float arrays (16-64bit) can be bit-rounded")

        mantissa_bits = max_bits[a.dtype.name]
        keepbits = self.keepbits

        if keepbits == mantissa_bits:
            return a
        if keepbits > mantissa_bits:
            raise ValueError("Keepbits too large for given dtype")

        # Copy first so the input buffer is never mutated, then reinterpret
        # the copy as the matching signed integer dtype.
        signed_dtype = np.dtype(a.dtype.str.replace("f", "i"))
        encoded = a.copy().view(signed_dtype)
        source_flat = a.reshape(-1)
        target_flat = encoded.reshape(-1)
        chunk_elements = max(1, _CHUNK_BYTES // a.dtype.itemsize)

        for start in range(0, source_flat.size, chunk_elements):
            stop = min(start + chunk_elements, source_flat.size)
            _round_chunk(
                source_flat[start:stop],
                target_flat[start:stop],
                keepbits,
                mantissa_bits,
            )

        return encoded

    def decode(self, buf, out=None):
        """Remake floats from ints

        As with ``encode``, preserves itemsize.
        """
        buf = ensure_ndarray_like(buf)
        if buf.dtype.kind == "f":
            float_dtype = buf.dtype
        elif buf.dtype.kind in {"i", "u"} and buf.dtype.itemsize in {2, 4, 8}:
            dtype_str = buf.dtype.str.replace("i", "f").replace("u", "f")
            float_dtype = np.dtype(dtype_str)
        else:
            # Retain the historical behavior for unrelated buffer dtypes.
            float_dtype = np.dtype(buf.dtype.str.replace("i", "f"))

        data = buf.view(float_dtype)
        return ndarray_copy(data, out)
