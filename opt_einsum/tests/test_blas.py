"""
Tests the BLAS capability for the opt_einsum module.
"""

from typing import Any

import pytest

from opt_einsum import blas, contract, contract_expression, contract_path
from opt_einsum.sharing import count_cached_ops, shared_intermediates

blas_tests = [
    # DOT
    ((["k", "k"], "", set("k")), "DOT"),  # DDOT
    ((["ijk", "ijk"], "", set("ijk")), "DOT"),  # DDOT
    # GEMV?
    # GEMM
    ((["ij", "jk"], "ik", set("j")), "GEMM"),  # GEMM N N
    ((["ijl", "jlk"], "ik", set("jl")), "GEMM"),  # GEMM N N Tensor
    ((["ij", "kj"], "ik", set("j")), "GEMM"),  # GEMM N T
    ((["ijl", "kjl"], "ik", set("jl")), "GEMM"),  # GEMM N T Tensor
    ((["ji", "jk"], "ik", set("j")), "GEMM"),  # GEMM T N
    ((["jli", "jlk"], "ik", set("jl")), "GEMM"),  # GEMM T N Tensor
    ((["ji", "kj"], "ik", set("j")), "GEMM"),  # GEMM T T
    ((["jli", "kjl"], "ik", set("jl")), "GEMM"),  # GEMM T T Tensor
    # GEMM with final transpose
    ((["ij", "jk"], "ki", set("j")), "GEMM"),  # GEMM N N
    ((["ijl", "jlk"], "ki", set("jl")), "GEMM"),  # GEMM N N Tensor
    ((["ij", "kj"], "ki", set("j")), "GEMM"),  # GEMM N T
    ((["ijl", "kjl"], "ki", set("jl")), "GEMM"),  # GEMM N T Tensor
    ((["ji", "jk"], "ki", set("j")), "GEMM"),  # GEMM T N
    ((["jli", "jlk"], "ki", set("jl")), "GEMM"),  # GEMM T N Tensor
    ((["ji", "kj"], "ki", set("j")), "GEMM"),  # GEMM T T
    ((["jli", "kjl"], "ki", set("jl")), "GEMM"),  # GEMM T T Tensor
    # Batched GEMM with aligned leading dimensions.
    ((["bij", "bjk"], "bik", set("j")), "BATCH_GEMM"),
    ((["bjk", "bij"], "bik", set("j")), "BATCH_GEMM"),
    ((["bcij", "bcjk"], "bcik", set("j")), "BATCH_GEMM"),
    # Tensor Dot (requires copy), lets not deal with this for now
    ((["ilj", "jlk"], "ik", set("jl")), "TDOT"),  # FT GEMM N N Tensor
    ((["ijl", "ljk"], "ik", set("jl")), "TDOT"),  # ST GEMM N N Tensor
    ((["ilj", "kjl"], "ik", set("jl")), "TDOT"),  # FT GEMM N T Tensor
    ((["ijl", "klj"], "ik", set("jl")), "TDOT"),  # ST GEMM N T Tensor
    ((["lji", "jlk"], "ik", set("jl")), "TDOT"),  # FT GEMM T N Tensor
    ((["jli", "ljk"], "ik", set("jl")), "TDOT"),  # ST GEMM T N Tensor
    ((["lji", "jlk"], "ik", set("jl")), "TDOT"),  # FT GEMM T N Tensor
    ((["jli", "ljk"], "ik", set("jl")), "TDOT"),  # ST GEMM T N Tensor
    # Tensor Dot (requires copy), lets not deal with this for now with transpose
    ((["ilj", "jlk"], "ik", set("lj")), "TDOT"),  # FT GEMM N N Tensor
    ((["ijl", "ljk"], "ik", set("lj")), "TDOT"),  # ST GEMM N N Tensor
    ((["ilj", "kjl"], "ik", set("lj")), "TDOT"),  # FT GEMM N T Tensor
    ((["ijl", "klj"], "ik", set("lj")), "TDOT"),  # ST GEMM N T Tensor
    ((["lji", "jlk"], "ik", set("lj")), "TDOT"),  # FT GEMM T N Tensor
    ((["jli", "ljk"], "ik", set("lj")), "TDOT"),  # ST GEMM T N Tensor
    ((["lji", "jlk"], "ik", set("lj")), "TDOT"),  # FT GEMM T N Tensor
    ((["jli", "ljk"], "ik", set("lj")), "TDOT"),  # ST GEMM T N Tensor
    # Other
    ((["ijk", "ikj"], "", set("ijk")), "DOT/EINSUM"),  # Transpose DOT
    ((["i", "j"], "ij", set()), "OUTER/EINSUM"),  # Outer
    ((["ijk", "ik"], "j", set("ik")), "GEMV/EINSUM"),  # Matrix-vector
    ((["ijj", "jk"], "ik", set("j")), False),  # Double index
    ((["ijk", "j"], "ij", set()), False),  # Index sum 1
    ((["ij", "ij"], "ij", set()), False),  # Index sum 2
]


@pytest.mark.parametrize("inp,benchmark", blas_tests)
def test_can_blas(inp: Any, benchmark: bool) -> None:
    result = blas.can_blas(*inp)
    assert result == benchmark


def test_blas_out() -> None:
    np = pytest.importorskip("numpy")

    a = np.random.rand(4, 4)
    b = np.random.rand(4, 4)
    c = np.random.rand(4, 4)
    d = np.empty((4, 4))

    contract("ij,jk->ik", a, b, out=d)
    np.testing.assert_allclose(d, np.dot(a, b))
    assert np.allclose(d, np.dot(a, b))

    contract("ij,jk,kl->il", a, b, c, out=d)
    np.testing.assert_allclose(d, np.dot(a, b).dot(c))


@pytest.mark.parametrize(
    "string,shapes",
    [
        ("i,i->", [(4,), (4,)]),
        ("ij,ij->", [(3, 4), (3, 4)]),
        ("ij,jk,ik->", [(2, 3), (3, 4), (2, 4)]),
    ],
)
@pytest.mark.parametrize("use_blas", [False, True])
@pytest.mark.parametrize("expression", [False, True])
def test_scalar_out(string: str, shapes: list[tuple[int, ...]], use_blas: bool, expression: bool) -> None:
    np = pytest.importorskip("numpy")
    views = [np.arange(np.prod(shape), dtype=np.float64).reshape(shape) for shape in shapes]
    expected = np.einsum(string, *views)
    out = np.full((), np.nan)

    if expression:
        expr = contract_expression(string, *shapes, use_blas=use_blas)
        result = expr(*views, out=out)
    else:
        result = contract(string, *views, use_blas=use_blas, out=out)

    assert result is out
    assert out.shape == ()
    np.testing.assert_allclose(out, expected)


@pytest.mark.parametrize("out", [0, 1])
@pytest.mark.parametrize("use_blas", [False, True])
@pytest.mark.parametrize("expression", [False, True])
def test_scalar_out_python_int(out: int, use_blas: bool, expression: bool) -> None:
    np = pytest.importorskip("numpy")
    views = [np.arange(4, dtype=np.float64), np.arange(4, dtype=np.float64)]

    with pytest.raises(TypeError):
        if expression:
            expr = contract_expression("i,i->", (4,), (4,), use_blas=use_blas)
            expr(*views, out=out)
        else:
            contract("i,i->", *views, use_blas=use_blas, out=out)


def test_can_blas_batch_gemm_checks_contraction_shape() -> None:
    pytest.importorskip("numpy")

    assert blas.can_blas(["bij", "bjk"], "bik", {"j"}, [(2, 8, 8), (2, 8, 8)]) == "BATCH_GEMM"
    assert blas.can_blas(["bij", "bjk"], "bik", {"j"}, [(1, 8, 8), (2, 8, 8)]) == "BATCH_GEMM"
    assert blas.can_blas(["bij", "bjk"], "bik", {"j"}, [(2, 8, 7), (2, 8, 8)]) is False


def _mixed_stride_layouts(np: Any, rng: Any, batch: int, size: int) -> list[tuple[str, Any, Any]]:
    x = rng.normal(size=(batch, size, size))
    y = rng.normal(size=(batch, size, size))
    large_x = rng.normal(size=(batch, 16, 16))
    large_y = rng.normal(size=(batch, 16, 16))
    wide_x = rng.normal(size=(batch, size, 16))
    wide_y = rng.normal(size=(batch, 16, size))
    deep_x = rng.normal(size=(2 * batch, size, size))
    deep_y = rng.normal(size=(2 * batch, size, size))

    return [
        ("contiguous", x, y),
        ("fortran", np.asfortranarray(x), np.asfortranarray(y)),
        ("reversed-output-axis", x, y[:, :, ::-1]),
        ("reversed-row-axis", x[:, ::-1, :], y),
        ("large-slice", large_x[:, 2:10, 3:11], large_y[:, 1:9, 4:12]),
        ("batch-stride", deep_x[::2], deep_y[::2]),
        ("wide-contraction", wide_x[:, :, ::2], wide_y[:, ::2, :]),
        ("reversed-contraction", x[:, :, ::-1], y[:, ::-1, :]),
    ]


def test_batched_gemm_mixed_strides_preserves_each_score() -> None:
    np = pytest.importorskip("numpy")
    rng = np.random.default_rng(20261209)
    equation = "bij,bjk->bik"

    for name, left, right in _mixed_stride_layouts(np, rng, batch=16, size=8):
        path_info = contract_path(equation, left, right)
        assert path_info[1].contraction_list[0][-1] == "BATCH_GEMM", name

        actual = contract(equation, left, right)
        expected = np.stack(
            [contract("ij,jk->ik", left_item, right_item) for left_item, right_item in zip(left, right)]
        )

        assert actual.shape == (16, 8, 8), name
        np.testing.assert_allclose(actual, expected, rtol=1e-12, atol=1e-12, err_msg=name)


def test_batched_gemm_reorder_and_zero_empty_identity() -> None:
    np = pytest.importorskip("numpy")
    rng = np.random.default_rng(20261210)
    equation = "bij,bjk->bik"
    batch, size = 12, 8
    x = rng.normal(size=(batch, size, size))
    y = rng.normal(size=(batch, size, size))

    order = rng.permutation(batch)
    reordered = contract(equation, x[order], y[order])
    restored = np.empty_like(reordered)
    restored[order] = reordered

    expected = contract(equation, x, y)
    np.testing.assert_allclose(restored, expected, rtol=1e-12, atol=1e-12)

    zero_score = contract(equation, np.zeros((1, size, size)), y[:1])
    assert zero_score.shape == (1, size, size)
    assert np.count_nonzero(zero_score) == 0

    empty_score = contract(equation, np.empty((0, size, size)), np.empty((0, size, size)))
    assert empty_score.shape == (0, size, size)
    assert empty_score.dtype == np.float64


def test_strided_feature_slice_matches_complete_same_values() -> None:
    np = pytest.importorskip("numpy")
    rng = np.random.default_rng(20261211)
    equation = "bij,bjk->bik"

    large_features = rng.normal(size=(4, 16, 16))
    right = rng.normal(size=(4, 8, 8))
    sliced = large_features[:, :8, :8]
    complete = np.ascontiguousarray(sliced)

    assert not sliced.flags.c_contiguous
    np.testing.assert_array_equal(sliced, complete)

    from_slice = contract(equation, sliced, right)
    from_complete = contract(equation, complete, right)
    np.testing.assert_allclose(from_slice, from_complete, rtol=1e-12, atol=1e-12)


@pytest.mark.parametrize("use_expression", [False, True])
def test_batched_gemm_out_and_expression(use_expression: bool) -> None:
    np = pytest.importorskip("numpy")
    rng = np.random.default_rng(20261212)
    equation = "bij,bjk->bik"
    x = rng.normal(size=(6, 8, 8))
    y = rng.normal(size=(6, 8, 8))
    out = np.empty((6, 8, 8))
    expected = contract(equation, x, y, optimize=False, use_blas=False)

    if use_expression:
        expression = contract_expression(equation, x.shape, y.shape)
        result = expression(x, y, out=out)
    else:
        result = contract(equation, x, y, out=out)

    assert result is out
    np.testing.assert_allclose(out, expected, rtol=1e-12, atol=1e-12)


def test_batched_gemm_shared_intermediate_cache() -> None:
    np = pytest.importorskip("numpy")
    x = np.eye(8).reshape(1, 8, 8)
    y = np.ones((1, 8, 8))
    equation = "bij,bjk->bik"

    with shared_intermediates() as cache:
        first = contract(equation, x, y)
        second = contract(equation, x, y)

    assert count_cached_ops(cache)["matmul"] == 1
    assert first is second
