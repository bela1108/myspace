import os

if int(os.environ.get("TEST_CUPY_PYLOPS", 0)):
    import cupy as np
    from cupy.testing import assert_array_almost_equal

    backend = "cupy"
else:
    import numpy as np
    from numpy.testing import assert_array_almost_equal

    backend = "numpy"
import pytest

from pylops.basicoperators import Restriction
from pylops.utils import dottest

par1 = {
    "ny": 21,
    "nx": 11,
    "nt": 20,
    "imag": 0,
    "dtype": "float64",
    "inplace": "True",
}  # real (fp64), inplace
par1s = {
    "ny": 21,
    "nx": 11,
    "nt": 20,
    "imag": 0,
    "dtype": "float32",
    "inplace": "True",
}  # real (fp32), inplace
par1j = {
    "ny": 21,
    "nx": 11,
    "nt": 20,
    "imag": 1j,
    "dtype": "complex128",
    "inplace": "True",
}  # complex, inplace
par2 = {
    "ny": 21,
    "nx": 11,
    "nt": 20,
    "imag": 0,
    "dtype": "float64",
    "inplace": "False",
}  # real (fp64), out of place
par2s = {
    "ny": 21,
    "nx": 11,
    "nt": 20,
    "imag": 0,
    "dtype": "float32",
    "inplace": "False",
}  # real (fp32), out of place
par2j = {
    "ny": 21,
    "nx": 11,
    "nt": 20,
    "imag": 1j,
    "dtype": "complex128",
    "inplace": "False",
}  # complex, out of place

# subsampling factor
perc_subsampling = 0.4


@pytest.mark.parametrize("par", [(par1), (par1j)])
def test_Restriction_iava_out_of_bounds(par):
    """Check error is raised when iava contains out of bounds indices"""
    with pytest.raises(IndexError, match="out of bounds"):
        Restriction(par["nx"], np.array([0, par["nx"]]), dtype=par["dtype"])
    with pytest.raises(IndexError, match="out of bounds"):
        Restriction(par["nx"], np.array([-par["nx"] - 1, 0]), dtype=par["dtype"])


@pytest.mark.parametrize("par", [(par1), (par1s), (par1j), (par2), (par2s), (par2j)])
def test_Restriction_1dsignal(par):
    """Dot-test, forward and adjoint for Restriction operator for 1d signal"""
    dtype = np.empty(0, dtype=par["dtype"]).real.dtype

    Nsub = int(np.round(par["nx"] * perc_subsampling))
    iava = np.sort(np.random.permutation(np.arange(par["nx"]))[:Nsub])

    Rop = Restriction(par["nx"], iava, inplace=par["inplace"], dtype=par["dtype"])
    assert dottest(
        Rop,
        Nsub,
        par["nx"],
        complexflag=0 if par["imag"] == 0 else 3,
        rtol=1e-4 if dtype == np.float32 else 1e-6,
        backend=backend,
    )

    x = np.ones(par["nx"], dtype=dtype) + par["imag"] * np.ones(par["nx"], dtype=dtype)
    y = Rop * x
    x1 = Rop.H * y
    y1 = np.asarray(Rop.mask(x))

    assert y.dtype == par["dtype"]
    assert x1.dtype == par["dtype"]
    assert_array_almost_equal(y, y1[iava])
    assert_array_almost_equal(x[iava], x1[iava])


@pytest.mark.parametrize("par", [(par1), (par1s), (par1j), (par2), (par2s), (par2j)])
def test_Restriction_1dsignal_negative(par):
    """Forward and adjoint for Restriction operator for 1d signal with negative
    indices must match those of the equivalent positive indices"""
    dtype = np.empty(0, dtype=par["dtype"]).real.dtype

    Nsub = int(np.round(par["nx"] * perc_subsampling))
    iava = np.sort(np.random.permutation(np.arange(par["nx"]))[:Nsub])
    iavan = iava - par["nx"]  # negative equivalent of every index

    Rop = Restriction(par["nx"], iava, inplace=par["inplace"], dtype=par["dtype"])
    Ropn = Restriction(par["nx"], iavan, inplace=par["inplace"], dtype=par["dtype"])

    x = np.random.normal(0, 1, par["nx"]).astype(dtype) + par[
        "imag"
    ] * np.random.normal(0, 1, par["nx"]).astype(dtype)
    y = np.random.normal(0, 1, Nsub).astype(dtype) + par["imag"] * np.random.normal(
        0, 1, Nsub
    ).astype(dtype)

    assert_array_almost_equal(Rop * x, Ropn * x)
    assert_array_almost_equal(Rop.H * y, Ropn.H * y)
    assert_array_almost_equal(Rop * x, x[iava])


@pytest.mark.parametrize("par", [(par1), (par1s), (par1j), (par2), (par2s), (par2j)])
@pytest.mark.parametrize("negative", [False, True])
def test_Restriction_1dsignal_repeated(par, negative):
    """Dot-test, forward and adjoint for Restriction operator for 1d signal
    with repeated indices, also expressed as negative equivalents
    (adjoint must sum over them)"""
    dtype = np.empty(0, dtype=par["dtype"]).real.dtype

    Nsub = int(np.round(par["nx"] * perc_subsampling))
    iava = np.sort(np.random.permutation(np.arange(par["nx"]))[:Nsub])

    # Force 2 repetitions
    iava[1] = iava[0]
    iava[-1] = iava[-2]
    if negative:
        # repetitions expressed with the equivalent negative index
        iava[1] -= par["nx"]
        iava[-1] -= par["nx"]

    Rop = Restriction(par["nx"], iava, inplace=par["inplace"], dtype=par["dtype"])
    assert Rop.repeated
    assert dottest(
        Rop,
        Nsub,
        par["nx"],
        complexflag=0 if par["imag"] == 0 else 3,
        rtol=1e-4 if dtype == np.float32 else 1e-6,
        backend=backend,
    )

    x = np.arange(par["nx"], dtype=dtype) + par["imag"] * np.arange(
        par["nx"], dtype=dtype
    )
    y = Rop * x
    x1 = Rop.H * y

    x1ana_iava = np.zeros_like(x)
    x1ana_iava[iava[1:-1]] = x[iava[1:-1]]
    x1ana_iava[iava[0]] += x[iava[0]]
    x1ana_iava[iava[-1]] += x[iava[-1]]

    assert y.dtype == par["dtype"]
    assert x1.dtype == par["dtype"]
    assert_array_almost_equal(x1, x1ana_iava)


@pytest.mark.parametrize("par", [(par1), (par1s), (par1j), (par2), (par2s), (par2j)])
@pytest.mark.parametrize("negative", [False, True])
def test_Restriction_1dsignal_repeated_reference(par, negative):
    """Check repeated 1d accumulation against an independent reference"""
    dtype = np.empty(0, dtype=par["dtype"]).real.dtype
    iava = np.array([4, 1, 4, -2, 1, 0, 4])
    n = iava.size
    if negative:
        iava[1] = 1 - par["nx"]
        iava[4] = 1 - par["nx"]
    resolved_iava = np.where(iava < 0, iava + par["nx"], iava)

    y = np.random.normal(0, 1, n).astype(dtype) + par["imag"] * np.random.normal(
        0, 1, n
    ).astype(dtype)
    order = np.random.permutation(n)

    rop = Restriction(par["nx"], iava, inplace=par["inplace"], dtype=par["dtype"])
    reference = np.zeros(par["nx"], dtype=par["dtype"])
    for index, value in zip(resolved_iava[order], y[order], strict=True):
        reference[index] += value

    assert_array_almost_equal(rop.H @ y, reference)
    reverse_reference = np.zeros(par["nx"], dtype=par["dtype"])
    for index, value in zip(resolved_iava, y[::-1], strict=True):
        reverse_reference[index] += value
    assert_array_almost_equal(rop.H @ y[::-1], reverse_reference)

    chunks = np.zeros(par["nx"], dtype=par["dtype"])
    for start, end in ((0, 2), (2, 5), (5, n)):
        chunk_rop = Restriction(
            par["nx"],
            iava[start:end],
            inplace=par["inplace"],
            dtype=par["dtype"],
        )
        chunks += chunk_rop.H @ y[start:end]
    assert_array_almost_equal(chunks, reference)
    unselected = np.ones(par["nx"], dtype=bool)
    unselected[resolved_iava] = False
    assert_array_almost_equal((rop.H @ y)[unselected], np.zeros(np.sum(unselected)))

    with pytest.raises(IndexError, match="out of bounds"):
        Restriction(par["nx"], np.append(iava, par["nx"]), dtype=par["dtype"])


@pytest.mark.parametrize("par", [(par1), (par1s), (par1j), (par2), (par2s), (par2j)])
@pytest.mark.parametrize("axis", [0, 1])
def test_Restriction_nd_repeated_reference(par, axis):
    """Check repeated nd accumulation, negative-stride views, and adjointness"""
    dtype = np.empty(0, dtype=par["dtype"]).real.dtype
    dims = (par["nx"], par["nt"])
    iava = np.array([3, 1, 3, -2, 1, 0, 3])
    data_shape = list(dims)
    data_shape[axis] = iava.size
    y = np.random.normal(0, 1, data_shape).astype(dtype) + par[
        "imag"
    ] * np.random.normal(0, 1, data_shape).astype(dtype)

    rop = Restriction(
        dims, iava, axis=axis, inplace=par["inplace"], dtype=par["dtype"]
    )
    reference = np.zeros(dims, dtype=par["dtype"])
    moved_y = np.moveaxis(y, axis, 0)
    moved_reference = np.moveaxis(reference, axis, 0)
    for record, index in enumerate(iava):
        moved_reference[index] += moved_y[record]

    result = (rop.H @ y.ravel()).reshape(dims)
    assert_array_almost_equal(result, reference)

    view = y[::-1] if axis == 0 else y[:, ::-1]
    view_result = (rop.H @ view.ravel()).reshape(dims)
    view_reference = np.zeros(dims, dtype=par["dtype"])
    moved_view = np.moveaxis(view, axis, 0)
    moved_view_reference = np.moveaxis(view_reference, axis, 0)
    for record, index in enumerate(iava):
        moved_view_reference[index] += moved_view[record]
    assert_array_almost_equal(view_result, view_reference)

    x = np.random.normal(0, 1, dims).astype(dtype) + par["imag"] * np.random.normal(
        0, 1, dims
    ).astype(dtype)
    forward_inner = np.vdot(rop @ x.ravel(), y.ravel())
    adjoint_inner = np.vdot(x.ravel(), rop.H @ y.ravel())
    np.testing.assert_allclose(
        forward_inner,
        adjoint_inner,
        rtol=1e-4 if dtype == np.float32 else 1e-10,
        atol=1e-6 if dtype == np.float32 else 1e-12,
    )


@pytest.mark.parametrize("par", [(par1), (par1j)])
def test_Restriction_repeated_extreme_cancellation(par):
    """Check cancellation retains the remaining signed contribution"""
    iava = np.array([0, 0, 0])
    y = np.array([1e10, -1e10, 1.0], dtype=par["dtype"])
    rop = Restriction(2, iava, dtype=par["dtype"])

    assert_array_almost_equal(rop.H @ y, np.array([1.0, 0.0], dtype=par["dtype"]))

    matrix = rop._rmatvec_matrix
    index_bytes = iava.nbytes
    matrix_index_bytes = matrix.indices.nbytes + matrix.indptr.nbytes
    assert matrix_index_bytes <= 2 * index_bytes


@pytest.mark.parametrize("par", [(par1), (par1j)])
def test_Restriction_repeated_70000_records(par):
    """Check a large repeated-index acquisition against an independent reference"""
    n_records = 70_000
    n_locations = 35_000
    iava = np.random.permutation(np.arange(n_records)) % n_locations
    real_dtype = np.empty(0, dtype=par["dtype"]).real.dtype
    y = np.random.normal(0, 1, n_records).astype(real_dtype) + par[
        "imag"
    ] * np.random.normal(0, 1, n_records).astype(real_dtype)
    rop = Restriction(
        n_locations, iava, inplace=par["inplace"], dtype=par["dtype"]
    )

    reference = np.zeros(n_locations, dtype=par["dtype"])
    if par["imag"] == 0:
        reference = np.bincount(iava, weights=y, minlength=n_locations)
    else:
        reference.real = np.bincount(
            iava, weights=y.real, minlength=n_locations
        )
        reference.imag = np.bincount(
            iava, weights=y.imag, minlength=n_locations
        )

    assert_array_almost_equal(rop.H @ y, reference)
    matrix = rop._rmatvec_matrix
    matrix_index_bytes = matrix.indices.nbytes + matrix.indptr.nbytes
    assert matrix_index_bytes <= 2 * iava.nbytes


@pytest.mark.parametrize("par", [(par1), (par1s), (par1j), (par2), (par2s), (par2j)])
def test_Restriction_2dsignal(par):
    """Dot-test, forward and adjoint for Restriction operator for 2d signal"""
    dtype = np.empty(0, dtype=par["dtype"]).real.dtype

    x = np.ones((par["nx"], par["nt"]), dtype=dtype) + par["imag"] * np.ones(
        (par["nx"], par["nt"]), dtype=dtype
    )

    # 1st direction
    Nsub = int(np.round(par["nx"] * perc_subsampling))
    iava = np.sort(np.random.permutation(np.arange(par["nx"]))[:Nsub])

    Rop = Restriction(
        (par["nx"], par["nt"]), iava, axis=0, inplace=par["inplace"], dtype=par["dtype"]
    )
    assert dottest(
        Rop,
        Nsub * par["nt"],
        par["nx"] * par["nt"],
        complexflag=0 if par["imag"] == 0 else 3,
        rtol=1e-4 if dtype == np.float32 else 1e-6,
        backend=backend,
    )

    y = (Rop * x.ravel()).reshape(Nsub, par["nt"])
    x1 = (Rop.H * y.ravel()).reshape(par["nx"], par["nt"])
    y1_fromflat = np.asarray(Rop.mask(x.ravel()))
    y1 = np.asarray(Rop.mask(x))

    assert y.dtype == par["dtype"]
    assert x1.dtype == par["dtype"]
    assert_array_almost_equal(y, y1_fromflat.reshape(par["nx"], par["nt"])[iava])
    assert_array_almost_equal(y, y1[iava])
    assert_array_almost_equal(x[iava], x1[iava])

    # 2nd direction
    Nsub = int(np.round(par["nt"] * perc_subsampling))
    iava = np.sort(np.random.permutation(np.arange(par["nt"]))[:Nsub])

    Rop = Restriction(
        (par["nx"], par["nt"]), iava, axis=1, inplace=par["inplace"], dtype=par["dtype"]
    )
    assert dottest(
        Rop,
        par["nx"] * Nsub,
        par["nx"] * par["nt"],
        complexflag=0 if par["imag"] == 0 else 3,
        rtol=1e-4 if dtype == np.float32 else 1e-6,
        backend=backend,
    )

    y = (Rop * x.ravel()).reshape(par["nx"], Nsub)
    x1 = (Rop.H * y.ravel()).reshape(par["nx"], par["nt"])
    y1_fromflat = np.asarray(Rop.mask(x.ravel()))
    y1 = np.asarray(Rop.mask(x))

    assert y.dtype == par["dtype"]
    assert x1.dtype == par["dtype"]
    assert_array_almost_equal(y, y1_fromflat[:, iava])
    assert_array_almost_equal(y, y1[:, iava])
    assert_array_almost_equal(x[:, iava], x1[:, iava])


@pytest.mark.parametrize("par", [(par1), (par1s), (par1j), (par2), (par2s), (par2j)])
def test_Restriction_3dsignal(par):
    """Dot-test, forward and adjoint for Restriction operator for 3d signal"""
    dtype = np.empty(0, dtype=par["dtype"]).real.dtype

    x = np.ones((par["ny"], par["nx"], par["nt"]), dtype=dtype) + par["imag"] * np.ones(
        (par["ny"], par["nx"], par["nt"]), dtype=dtype
    )

    # 1st direction
    Nsub = int(np.round(par["ny"] * perc_subsampling))
    iava = np.sort(np.random.permutation(np.arange(par["ny"]))[:Nsub])

    Rop = Restriction(
        (par["ny"], par["nx"], par["nt"]),
        iava,
        axis=0,
        inplace=par["inplace"],
        dtype=par["dtype"],
    )
    assert dottest(
        Rop,
        Nsub * par["nx"] * par["nt"],
        par["ny"] * par["nx"] * par["nt"],
        complexflag=0 if par["imag"] == 0 else 3,
        rtol=1e-4 if dtype == np.float32 else 1e-6,
        backend=backend,
    )

    y = (Rop * x.ravel()).reshape(Nsub, par["nx"], par["nt"])
    x1 = (Rop.H * y.ravel()).reshape(par["ny"], par["nx"], par["nt"])
    y1_fromflat = np.asarray(Rop.mask(x.ravel()))
    y1 = np.asarray(Rop.mask(x))

    assert y.dtype == par["dtype"]
    assert x1.dtype == par["dtype"]
    assert_array_almost_equal(
        y, y1_fromflat.reshape(par["ny"], par["nx"], par["nt"])[iava]
    )
    assert_array_almost_equal(y, y1[iava])
    assert_array_almost_equal(x[iava], x1[iava])

    # 2nd direction
    Nsub = int(np.round(par["nx"] * perc_subsampling))
    iava = np.sort(np.random.permutation(np.arange(par["nx"]))[:Nsub])

    Rop = Restriction(
        (par["ny"], par["nx"], par["nt"]),
        iava,
        axis=1,
        inplace=par["inplace"],
        dtype=par["dtype"],
    )
    assert dottest(
        Rop,
        par["ny"] * Nsub * par["nt"],
        par["ny"] * par["nx"] * par["nt"],
        complexflag=0 if par["imag"] == 0 else 3,
        rtol=1e-4 if dtype == np.float32 else 1e-6,
        backend=backend,
    )

    y = (Rop * x.ravel()).reshape(par["ny"], Nsub, par["nt"])
    x1 = (Rop.H * y.ravel()).reshape(par["ny"], par["nx"], par["nt"])
    y1_fromflat = np.asarray(Rop.mask(x.ravel()))
    y1 = np.asarray(Rop.mask(x))

    assert y.dtype == par["dtype"]
    assert x1.dtype == par["dtype"]
    assert_array_almost_equal(y, y1_fromflat[:, iava])
    assert_array_almost_equal(y, y1[:, iava])
    assert_array_almost_equal(x[:, iava], x1[:, iava])

    # 3rd direction
    Nsub = int(np.round(par["nt"] * perc_subsampling))
    iava = np.sort(np.random.permutation(np.arange(par["nt"]))[:Nsub])

    Rop = Restriction(
        (par["ny"], par["nx"], par["nt"]),
        iava,
        axis=2,
        inplace=par["inplace"],
        dtype=par["dtype"],
    )
    assert dottest(
        Rop,
        par["ny"] * par["nx"] * Nsub,
        par["ny"] * par["nx"] * par["nt"],
        complexflag=0 if par["imag"] == 0 else 3,
        rtol=1e-4 if dtype == np.float32 else 1e-6,
        backend=backend,
    )

    y = (Rop * x.ravel()).reshape(par["ny"], par["nx"], Nsub)
    x1 = (Rop.H * y.ravel()).reshape(par["ny"], par["nx"], par["nt"])
    y1_fromflat = np.asarray(Rop.mask(x.ravel()))
    y1 = np.asarray(Rop.mask(x))

    assert y.dtype == par["dtype"]
    assert x1.dtype == par["dtype"]
    assert_array_almost_equal(y, y1_fromflat[:, :, iava])
    assert_array_almost_equal(y, y1[:, :, iava])
    assert_array_almost_equal(x[:, :, iava], x1[:, :, iava])
