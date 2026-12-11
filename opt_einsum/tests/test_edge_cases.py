"""
Tets a series of opt_einsum contraction paths to ensure the results are the same for different paths
"""

from typing import Any

import pytest

from opt_einsum import contract, contract_expression, contract_path
from opt_einsum.typing import PathType

# NumPy is required for the majority of this file
np = pytest.importorskip("numpy")


def test_contract_expression_checks() -> None:
    # check optimize needed
    with pytest.raises(ValueError):
        contract_expression("ab,bc->ac", (2, 3), (3, 4), optimize=False)

    # check sizes are still checked
    with pytest.raises(ValueError):
        contract_expression("ab,bc->ac", (2, 3), (3, 4), (42, 42))

    # check if out given
    out = np.empty((2, 4))
    with pytest.raises(ValueError):
        contract_expression("ab,bc->ac", (2, 3), (3, 4), out=out)

    # check still get errors when wrong ranks supplied to expression
    expr = contract_expression("ab,bc->ac", (2, 3), (3, 4))

    # too few arguments
    with pytest.raises(ValueError) as err:
        expr(np.random.rand(2, 3))
    assert "`ContractExpression` takes exactly 2" in str(err.value)

    # too many arguments
    with pytest.raises(ValueError) as err:
        expr(np.random.rand(2, 3), np.random.rand(2, 3), np.random.rand(2, 3))
    assert "`ContractExpression` takes exactly 2" in str(err.value)

    # wrong shapes
    with pytest.raises(ValueError) as err:
        expr(np.random.rand(2, 3, 4), np.random.rand(3, 4))
    assert "Internal error while evaluating `ContractExpression`" in str(err.value)
    with pytest.raises(ValueError) as err:
        expr(np.random.rand(2, 4), np.random.rand(3, 4, 5))
    assert "Internal error while evaluating `ContractExpression`" in str(err.value)
    with pytest.raises(ValueError) as err:
        expr(np.random.rand(2, 3), np.random.rand(3, 4), out=np.random.rand(2, 4, 6))
    assert "Internal error while evaluating `ContractExpression`" in str(err.value)

    # should only be able to specify out
    with pytest.raises(TypeError) as err_type:
        expr(np.random.rand(2, 3), np.random.rand(3, 4), order="F")  # type: ignore
    assert "got an unexpected keyword" in str(err_type.value)


def test_broadcasting_contraction() -> None:
    a = np.random.rand(1, 5, 4)
    b = np.random.rand(4, 6)
    c = np.random.rand(5, 6)
    d = np.random.rand(10)

    ein_scalar = contract("ijk,kl,jl", a, b, c, optimize=False)
    opt_scalar = contract("ijk,kl,jl", a, b, c, optimize=True)
    assert np.allclose(ein_scalar, opt_scalar)

    result = ein_scalar * d

    ein = contract("ijk,kl,jl,i->i", a, b, c, d, optimize=False)
    opt = contract("ijk,kl,jl,i->i", a, b, c, d, optimize=True)

    assert np.allclose(ein, result)
    assert np.allclose(opt, result)


def test_broadcasting_contraction2() -> None:
    a = np.random.rand(1, 1, 5, 4)
    b = np.random.rand(4, 6)
    c = np.random.rand(5, 6)
    d = np.random.rand(7, 7)

    ein_scalar = contract("abjk,kl,jl", a, b, c, optimize=False)
    opt_scalar = contract("abjk,kl,jl", a, b, c, optimize=True)
    assert np.allclose(ein_scalar, opt_scalar)

    result = ein_scalar * d

    ein = contract("abjk,kl,jl,ab->ab", a, b, c, d, optimize=False)
    opt = contract("abjk,kl,jl,ab->ab", a, b, c, d, optimize=True)

    assert np.allclose(ein, result)
    assert np.allclose(opt, result)


def test_broadcasting_contraction3() -> None:
    a = np.random.rand(1, 5, 4)
    b = np.random.rand(4, 1, 6)
    c = np.random.rand(5, 6)
    d = np.random.rand(7, 7)

    ein = contract("ajk,kbl,jl,ab->ab", a, b, c, d, optimize=False)
    opt = contract("ajk,kbl,jl,ab->ab", a, b, c, d, optimize=True)

    assert np.allclose(ein, opt)


def test_broadcasting_contraction4() -> None:
    a = np.arange(64).reshape(2, 4, 8)
    ein = contract("obk,ijk->ioj", a, a, optimize=False)
    opt = contract("obk,ijk->ioj", a, a, optimize=True)

    assert np.allclose(ein, opt)


def test_zero_length_broadcasting_contraction() -> None:
    operands = (np.ones(1), np.empty(0), np.ones(1))
    expected = np.einsum("i,i,i->", *operands)
    actual = contract("i,i,i->", *operands)
    assert actual == expected


def test_can_blas_on_healed_broadcast_dimensions() -> None:
    expr = contract_expression("ab,bc,bd->acd", (5, 4), (1, 5), (4, 20))
    # first contraction involves broadcasting
    assert expr.contraction_list[0][2] == "bc,ab->bca"
    assert expr.contraction_list[0][-1] is False
    # but then is healed GEMM is usable
    assert expr.contraction_list[1][2] == "bca,bd->acd"
    assert expr.contraction_list[1][-1] == "GEMM"


@pytest.mark.parametrize(
    "shapes",
    [
        # ordinary shapes matching the expression
        ((4, 8), (8, 16)),
        # broadcast singleton on the left contracted dimension
        ((4, 1), (8, 16)),
        # broadcast singleton on the right contracted dimension
        ((4, 8), (1, 16)),
        # both contracted dimensions are singletons
        ((4, 1), (1, 16)),
        # non-contracted dimensions may independently change size
        ((2, 8), (8, 10)),
        # zero-sized non-contracted (batch) dimension
        ((0, 8), (8, 16)),
    ],
)
def test_contract_expression_broadcast_contracted_dimension(shapes: tuple[tuple[int, ...], ...]) -> None:
    # the cached path is a BLAS contraction for the original, non-broadcast shapes
    expr = contract_expression("ab,bc->ac", (4, 8), (8, 16))
    assert expr.contraction_list[0][-1] == "GEMM"

    a, b = (np.random.randn(*shape) for shape in shapes)
    expected = contract("ab,bc->ac", a, b)
    result = expr(a, b)

    assert result.shape == expected.shape
    np.testing.assert_allclose(result, expected, atol=1e-10, rtol=0.0)


def test_contract_expression_interleaved_broadcast_calls() -> None:
    expr = contract_expression("ab,bc->ac", (4, 8), (8, 16))
    cases = [
        ((4, 8), (8, 16)),
        ((4, 1), (8, 16)),
        ((4, 8), (1, 16)),
        ((2, 8), (8, 10)),
        ((0, 8), (8, 16)),
    ]

    # interleave every case several times within a single session
    for left_shape, right_shape in cases * 3:
        a, b = np.random.randn(*left_shape), np.random.randn(*right_shape)
        expected = contract("ab,bc->ac", a, b)
        result = expr(a, b)
        assert result.shape == expected.shape
        np.testing.assert_allclose(result, expected, atol=1e-10, rtol=0.0)

    # genuinely incompatible contracted sizes must still fail ...
    with pytest.raises(ValueError):
        expr(np.random.randn(4, 2), np.random.randn(3, 16))

    # ... and neither later valid calls nor independent output buffers are affected
    a, b = np.random.randn(4, 8), np.random.randn(8, 16)
    expected = contract("ab,bc->ac", a, b)
    out_expr = np.empty((4, 16))
    out_direct = np.empty((4, 16))

    result_expr = expr(a, b, out=out_expr)
    result_direct = contract("ab,bc->ac", a, b, out=out_direct)

    assert result_expr is out_expr
    assert result_direct is out_direct
    np.testing.assert_allclose(out_expr, expected, atol=1e-10, rtol=0.0)
    np.testing.assert_allclose(out_direct, expected, atol=1e-10, rtol=0.0)


def test_pathinfo_for_empty_contraction() -> None:
    eq = "->"
    arrays = (1.0,)
    path: PathType = []
    _, info = contract_path(eq, *arrays, optimize=path)
    # some info is built lazily, so check repr
    assert repr(info)
    assert info.largest_intermediate == 1


@pytest.mark.parametrize(
    "expression, operands",
    [
        [",,->", (5, 5.0, 2.0j)],
        ["ab,->", ([[5, 5], [2.0, 1]], 2.0j)],
        ["ab,bc->ac", ([[5, 5], [2.0, 1]], [[2.0, 1], [3.0, 4]])],
        ["ab,->", ([[5, 5], [2.0, 1]], True)],
    ],
)
def test_contract_with_assumed_shapes(expression: str, operands: tuple[Any]) -> None:
    """Test that we can contract with assumed shapes, and that the output is correct. This is required as we need to infer intermediate shape sizes."""

    benchmark = np.einsum(expression, *operands)
    result = contract(expression, *operands, optimize=True)
    assert np.allclose(benchmark, result)
