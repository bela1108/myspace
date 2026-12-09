"""Regression tests for aliased output buffers."""

import pytest

from opt_einsum import contract, contract_expression
from opt_einsum.contract import _prepare_aliased_out

np = pytest.importorskip("numpy")

N = 128
BATCHES = 64
EQ = "ij,jk->ik"


def _layout(layout: str, seed: int, size: int = N):
    rng = np.random.default_rng(seed)

    if layout == "separate":
        return rng.normal(size=(size, size)), rng.normal(size=(size, size)), np.empty((size, size))

    if layout == "exact":
        source = rng.normal(size=(size, size))
        return source, source, source

    if layout == "transpose":
        source = rng.normal(size=(size, size))
        return source.T, rng.normal(size=(size, size)), source

    if layout == "shifted-partial":
        backing = rng.normal(size=(size, size + 1))
        source = backing[:, :size]
        output = backing[:, 1 : size + 1]
        return source, rng.normal(size=(size, size)), output

    if layout == "strided-partial":
        pool = rng.normal(size=(2 * size, 2 * size))
        output = pool[:size, :size]
        source = pool[size // 2 : size // 2 + size, :size]
        return source, rng.normal(size=(size, size)), output

    if layout == "strided-step":
        pool = rng.normal(size=(2 * size, 2 * size))
        output = pool[::2, :size]
        source = pool[::2, size // 2 : size // 2 + size]
        return source, rng.normal(size=(size, size)), output

    raise AssertionError(f"unknown layout: {layout}")


LAYOUTS = [
    "separate",
    "exact",
    "transpose",
    "shifted-partial",
    "strided-partial",
    "strided-step",
]


def test_sixty_four_size_128_layout_batches() -> None:
    for layout_index, layout in enumerate(LAYOUTS):
        for batch in range(BATCHES):
            seed = 10_000 + batch * 17 + layout_index
            left, right, output = _layout(layout, seed=seed)
            expected = contract(EQ, left.copy(), right.copy(), optimize=False)

            result = contract(EQ, left, right, out=output)

            assert result is output
            np.testing.assert_allclose(output, expected, rtol=1e-8, atol=1e-8)


@pytest.mark.parametrize("optimize", [False, True, "greedy"])
@pytest.mark.parametrize("shift", [0, 1])
def test_shifted_shared_buffer_matches_snapshot(optimize: object, shift: int) -> None:
    backing = np.arange(12.0).reshape(3, 4)
    left = backing[:, :3]
    output = backing[:, shift : shift + 3]
    expected = left.copy() @ left.copy()

    result = contract(EQ, left, left, out=output, optimize=optimize)

    assert result is output
    np.testing.assert_array_equal(output, expected)


@pytest.mark.parametrize("optimize", [False, True])
def test_multiple_distinct_aliases_are_rejected_before_write(optimize: bool) -> None:
    size = 16
    pool = np.random.default_rng(0).normal(size=(2 * size, 2 * size))
    output = pool[:size, :size]
    left = pool[size // 2 : size // 2 + size, :size]
    right = pool[:size, size // 2 : size // 2 + size]

    output[:] = 123.0
    output_before = output.copy()

    with pytest.raises(ValueError, match="more than one distinct input operand"):
        contract(EQ, left, right, out=output, optimize=optimize)

    np.testing.assert_array_equal(output, output_before)

    expression = contract_expression(EQ, (size, size), (size, size))
    with pytest.raises(ValueError, match="more than one distinct input operand"):
        expression(left, right, out=output)

    np.testing.assert_array_equal(output, output_before)


def test_prepare_aliased_out_deduplicates_repeated_source() -> None:
    source = np.arange(9.0).reshape(3, 3)
    output = source.T

    prepared = _prepare_aliased_out(output, [source, source])

    assert len(prepared) == 2
    assert prepared[0] is prepared[1]
    assert prepared[0] is not source
    assert not np.shares_memory(prepared[0], output)
    np.testing.assert_array_equal(prepared[0], source)

    disjoint_output = np.empty_like(source)
    other = np.ones_like(source)
    prepared_disjoint = _prepare_aliased_out(disjoint_output, [source, other])
    assert prepared_disjoint[0] is source
    assert prepared_disjoint[1] is other
