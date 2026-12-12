import numpy as np
import pytest

from numcodecs.bitround import BitRound, max_bits

# adapted from https://github.com/milankl/BitInformation.jl/blob/main/test/round_nearest.jl


# TODO: add other dtypes
@pytest.fixture(params=["float32", "float64"])
def dtype(request):
    return request.param


def round(data, keepbits):
    codec = BitRound(keepbits=keepbits)
    data = data.copy()  # otherwise overwrites the input
    encoded = codec.encode(data)
    return codec.decode(encoded)


def test_round_zero_to_zero(dtype):
    a = np.zeros((3, 2), dtype=dtype)
    # Don't understand Milan's original test:
    # How is it possible to have negative keepbits?
    # for k in range(-5, 50):
    for k in range(max_bits[dtype]):
        ar = round(a, k)
        np.testing.assert_equal(a, ar)


def test_round_one_to_one(dtype):
    a = np.ones((3, 2), dtype=dtype)
    for k in range(max_bits[dtype]):
        ar = round(a, k)
        np.testing.assert_equal(a, ar)


def test_round_minus_one_to_minus_one(dtype):
    a = -np.ones((3, 2), dtype=dtype)
    for k in range(max_bits[dtype]):
        ar = round(a, k)
        np.testing.assert_equal(a, ar)


def test_no_rounding(dtype):
    a = np.random.random_sample((300, 200)).astype(dtype)
    keepbits = max_bits[dtype]
    ar = round(a, keepbits)
    np.testing.assert_equal(a, ar)


APPROX_KEEPBITS = {"float32": 11, "float64": 18}


def test_approx_equal(dtype):
    a = np.random.random_sample((300, 200)).astype(dtype)
    ar = round(a, APPROX_KEEPBITS[dtype])
    # Mimic julia behavior - https://docs.julialang.org/en/v1/base/math/#Base.isapprox
    rtol = np.sqrt(np.finfo(np.float32).eps)
    # This gets us much closer but still failing for ~6% of the array
    # It does pass if we add 1 to keepbits (11 instead of 10)
    # Is there an off-by-one issue here?
    np.testing.assert_allclose(a, ar, rtol=rtol)


def test_idempotence(dtype):
    a = np.random.random_sample((300, 200)).astype(dtype)
    for k in range(20):
        ar = round(a, k)
        ar2 = round(a, k)
        np.testing.assert_equal(ar, ar2)


def test_errors():
    with pytest.raises(ValueError):
        BitRound(keepbits=99).encode(np.array([0], dtype="float32"))
    with pytest.raises(TypeError):
        BitRound(keepbits=10).encode(np.array([0]))
    with pytest.raises(ValueError):
        BitRound(-1)


FLOAT_DTYPE_NAMES = ("float16", "float32", "float64")

BOUNDARY_BIT_PATTERNS = {
    "float16": (
        2,
        [
            0x0000,
            0x8000,
            0x7C00,
            0xFC00,
            0x7E00,
            0x7FFF,
            0xFFE0,
            0x7BFF,
            0x7BFE,
            0xFBFF,
            0x03FF,
            0x0001,
            0x0400,
        ],
    ),
    "float32": (
        4,
        [
            0x00000000,
            0x80000000,
            0x7F800000,
            0xFF800000,
            0x7FC00000,
            0x7FFFFFFF,
            0xFFC00000,
            0x7F7FFFFF,
            0x7F7FFFFE,
            0xFF7FFFFF,
            0x007FFFFF,
            0x00000001,
            0x00800000,
        ],
    ),
    "float64": (
        8,
        [
            0x0000000000000000,
            0x8000000000000000,
            0x7FF0000000000000,
            0xFFF0000000000000,
            0x7FF8000000000000,
            0x7FFFFFFFFFFFFFFF,
            0xFFF8000000000000,
            0x7FEFFFFFFFFFFFFF,
            0x7FEFFFFFFFFFFFFE,
            0xFFEFFFFFFFFFFFFF,
            0x000FFFFFFFFFFFFF,
            0x0000000000000001,
            0x0010000000000000,
        ],
    ),
}

BOUNDARY_CATEGORIES = (
    "+zero",
    "-zero",
    "+inf",
    "-inf",
    "nan",
    "nan",
    "nan",
    "finite",
    "finite",
    "finite",
)


def _float_category(value):
    if np.isnan(value):
        return "nan"
    if np.isposinf(value):
        return "+inf"
    if np.isneginf(value):
        return "-inf"
    if value == 0:
        return "-zero" if np.signbit(value) else "+zero"
    return "finite"


@pytest.mark.parametrize("dtype_name", FLOAT_DTYPE_NAMES)
def test_boundary_categories_and_endian_mapping(dtype_name):
    width, patterns = BOUNDARY_BIT_PATTERNS[dtype_name]
    words_le = np.array(patterns, dtype=f"<u{width}")
    words_be = words_le.astype(f">u{width}")
    data_le = words_le.view(f"<f{width}")
    data_be = words_be.view(f">f{width}")

    for keepbits in range(max_bits[dtype_name] + 1):
        codec = BitRound(keepbits)
        encoded_le = codec.encode(data_le)
        encoded_be = codec.encode(data_be)
        decoded_le = codec.decode(encoded_le)
        decoded_be = codec.decode(encoded_be)

        encoded_words_le = encoded_le.view(f"<u{width}")
        encoded_words_be = encoded_be.view(f">u{width}")
        decoded_words_le = decoded_le.view(f"<u{width}")
        decoded_words_be = decoded_be.view(f">u{width}")

        np.testing.assert_array_equal(encoded_words_le, encoded_words_be)
        np.testing.assert_array_equal(decoded_words_le, decoded_words_be)

        categories = [_float_category(value) for value in decoded_le]
        assert tuple(categories[: len(BOUNDARY_CATEGORIES)]) == BOUNDARY_CATEGORIES

        # Zeros, infinities and all NaN payloads retain their exact bit words.
        np.testing.assert_array_equal(encoded_words_le[:7], words_le[:7])

        raw_le = data_le.tobytes()
        raw_be = data_be.tobytes()
        from_raw_le = np.frombuffer(raw_le, dtype=f"<f{width}")
        from_raw_be = np.frombuffer(raw_be, dtype=f">f{width}")
        np.testing.assert_array_equal(
            codec.encode(from_raw_le).view(f"<u{width}"), encoded_words_le
        )
        np.testing.assert_array_equal(
            codec.encode(from_raw_be).view(f">u{width}"), encoded_words_be
        )


def test_big_endian_missing_and_maximum_values_keep_categories():
    words = np.array(
        [0x7FC00000, 0x7FFFFFFF, 0x7F7FFFFF, 0x7F7FFFFE, 0xFF7FFFFF],
        dtype=">u4",
    )
    data = words.view(">f4")
    codec = BitRound(keepbits=10)

    encoded = codec.encode(data)
    decoded = codec.decode(encoded)

    assert encoded.dtype.str == ">i4"
    assert np.isnan(decoded[:2]).all()
    assert np.isinf(decoded[2:4]).sum() == 0
    assert np.isfinite(decoded[2:]).all()
    np.testing.assert_array_equal(encoded.view(">u4"), words)


@pytest.mark.parametrize("dtype_name", FLOAT_DTYPE_NAMES)
def test_shuffled_chunks_have_same_element_mapping(dtype_name):
    rng = np.random.default_rng(20261212)
    width = np.dtype(dtype_name).itemsize
    data = rng.normal(size=5000).astype(dtype_name).astype(f"<f{width}")
    nan_word = np.array(BOUNDARY_BIT_PATTERNS[dtype_name][1][5], dtype=f"<u{width}")
    data[::333] = nan_word.view(f"<f{width}")

    keepbits = max(1, max_bits[dtype_name] // 2)
    codec = BitRound(keepbits)

    endian_le = data
    endian_be = data.astype(f">f{width}")
    encoded_le = codec.encode(endian_le)
    encoded_be = codec.encode(endian_be)
    np.testing.assert_array_equal(encoded_le.view(f"<u{width}"), encoded_be.view(f">u{width}"))

    chunk_size = 97
    chunks = [data[i : i + chunk_size] for i in range(0, data.size, chunk_size)]
    chunk_order = rng.permutation(len(chunks))
    shuffled_chunks = np.concatenate([chunks[i] for i in chunk_order])

    encoded_whole = codec.encode(shuffled_chunks)
    encoded_by_chunks = np.concatenate([codec.encode(chunks[i]) for i in chunk_order])
    np.testing.assert_array_equal(
        encoded_whole.view(f"<u{width}"), encoded_by_chunks.view(f"<u{width}")
    )

    element_order = rng.permutation(data.size)
    encoded_permuted = codec.encode(data[element_order])
    restored_order = np.empty_like(encoded_permuted)
    restored_order[element_order] = encoded_permuted
    np.testing.assert_array_equal(
        restored_order.view(f"<u{width}"),
        codec.encode(data).view(f"<u{width}"),
    )


@pytest.mark.parametrize("dtype_name", FLOAT_DTYPE_NAMES)
def test_reduced_precision_normal_values_remain_within_kept_bits(dtype_name):
    rng = np.random.default_rng(7)
    data = rng.uniform(-100.0, 100.0, size=20000).astype(dtype_name)

    for keepbits in (1, max(1, max_bits[dtype_name] // 2), max_bits[dtype_name] - 1):
        codec = BitRound(keepbits)
        decoded = codec.decode(codec.encode(data))
        np.testing.assert_allclose(
            decoded,
            data,
            rtol=2.0**-keepbits,
            atol=0.0,
            err_msg=f"{dtype_name} keepbits={keepbits}",
        )
