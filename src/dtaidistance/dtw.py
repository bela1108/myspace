# -*- coding: UTF-8 -*-
"""
dtaidistance.dtw
~~~~~~~~~~~~~~~~

Dynamic Time Warping (DTW)

:author: Wannes Meert
:copyright: Copyright 2017-2026 KU Leuven, DTAI Research Group.
:license: Apache License, Version 2.0, see LICENSE for details.

"""
import logging
import array
import math
from collections import namedtuple

from . import ed
from . import util
from . import util_numpy
from . import innerdistance
from .util import SeriesContainer
from .exceptions import NumpyException, CythonException


logger = logging.getLogger("be.kuleuven.dtai.distance")

dtw_cc = None
try:
    from . import dtw_cc
except ImportError:
    logger.debug('DTAIDistance C library not available')
    dtw_cc = None

dtw_cc_omp = None
dtw_cc_omp_err = None
try:
    from . import dtw_cc_omp
except ImportError as exc:
    dtw_cc_omp_err = str(exc)
    logger.debug('DTAIDistance C-OMP library not available')
    logger.debug(exc)
    dtw_cc_omp = None

dtw_cc_numpy = None
try:
    from . import dtw_cc_numpy
except ImportError:
    logger.debug('DTAIDistance C-Numpy library not available')
    dtw_cc_numpy = None
except ValueError as exc:
    logger.debug('DTAIDistance C-Numpy library not available')
    dtw_cc_numpy = None

try:
    from tqdm import tqdm
except ImportError:
    tqdm = None

try:
    if util_numpy.test_without_numpy():
        raise ImportError()
    import numpy as np
    DTYPE = util_numpy.seq_t_dtype
    argmin = np.argmin
    argmax = np.argmax
    array_min = np.min
    array_max = np.max
except ImportError:
    np = None
    argmin = util.argmin
    argmax = util.argmax
    array_min = min
    array_max = max


def try_import_c(verbose=False):
    return util.try_import_c(verbose)


inf = float("inf")

DistanceTopK = namedtuple('DistanceTopK', ['row', 'indices', 'distances'])


def _check_library(include_omp=False, raise_exception=True):
    if dtw_cc is None:
        msg = "The compiled dtaidistance C library is not available.\n" + \
              "See the documentation for alternative installation options."
        logger.error(msg)
        if raise_exception:
            raise CythonException(msg)
    if include_omp and (dtw_cc_omp is None or not dtw_cc_omp.is_openmp_supported()):
        msg = "The compiled dtaidistance C-OMP library "
        if dtw_cc_omp and not dtw_cc_omp.is_openmp_supported():
            msg += "indicates that OpenMP was not avaiable during compilation.\n"
        else:
            msg += "is not available.\n"
        msg += "Use Python's multiprocessing library for parellelization (use_mp=True).\n" + \
               "Call dtw.try_import_c() to get more verbose errors.\n" + \
               "See the documentation for alternative installation options."
        logger.error(msg)
        if raise_exception:
            raise CythonException(msg)


class DTWSettings:
    def __init__(self, window=None, use_pruning=False, max_dist=None, max_step=None,
                 max_length_diff=None, penalty=None, psi=None, inner_dist=innerdistance.default,
                 use_ndim=False, use_c=False):
        """Settings for Dynamic Time Warping distance methods.

        :param window: Only allow for maximal shifts from the two diagonals smaller than this number.
            The maximally allowed warping, thus difference between indices i in series 1 and j in series 2,
            is thus ``|i-j| < window + |len(s1) - len(s2)|``.
            It includes the diagonal, meaning that Euclidean distance is obtained by setting
            ``window=1.`` Setting ``window=0`` or ``window=None`` means that no band is used.
            If the two series are of equal length, this means that the band you see appearing
            on the cumulative cost matrix is of width 2*window-1. In other definitions of DTW
            this width of the band can be referred to as the window.
        :param max_dist: Stop if the returned values will be larger than this value
        :param max_step: Do not allow steps larger than this value.
            If the difference between two values in the two series is larger than this, thus
            if ``|s1[i]-s2[j]| > max_step``, replace that value with infinity.
        :param max_length_diff: Return infinity if length of two series is larger
        :param penalty: Penalty to add if compression or expansion is applied
        :param psi: Psi relaxation parameter (ignore start and end of matching).
            If psi is a single integer, it is used for both start and end relaxations of both series.
            If psi is a 4-tuple, it is used as the psi-relaxation for
            (begin series1, end series1, begin series2, end series2).
            Useful for cyclical series.
        :param use_pruning: Prune values based on Euclidean distance.
            This is the same as passing ub_euclidean() to max_dist
        :param inner_dist: Distance between two points in the time series.
            One of 'squared euclidean' (default), 'euclidean'.
            When using the pure Python implementation (thus use_c=False) then the argument can also
            be an object that has as callable arguments 'inner_dist', 'result', and 'inner_val'. The 'inner_dist'
            function computes the distance between two points (e.g., squared euclidean) and 'result'
            is the function to apply to the final distance (e.g., sqrt when using squared euclidean).
            You can also inherit from the 'innerdistance.CustomInnerDist' class.
        :param use_ndim: Use n-dimensional (aka multivariate) series instead of 1-dimensional series.
        :param use_c: Use the C variant if available.
        """
        self.window = window
        self.use_pruning = use_pruning
        self.max_dist = max_dist
        self.max_step = max_step
        self.max_length_diff = max_length_diff
        self.penalty = penalty
        self.psi = psi
        self.inner_dist = inner_dist
        self.use_ndim = use_ndim
        self.use_c = use_c

        _, _, inner_val = innerdistance.inner_dist_fns(self.inner_dist)

        if not self.max_step:
            self.adj_max_step = inf
        else:
            self.adj_max_step = inner_val(self.max_step)

        if not self.max_dist:
            self.adj_max_dist = inf
        else:
            self.adj_max_dist = inner_val(self.max_dist)

        if not self.penalty:
            self.adj_penalty = 0
        else:
            self.adj_penalty = inner_val(self.penalty)

        if self.max_length_diff is None:
            self.adj_max_length_diff = inf
        else:
            self.adj_max_length_diff = self.max_length_diff

    @staticmethod
    def wrap(settings) -> 'DTWSettings':
        if settings is None:
            return DTWSettings()
        if (isinstance(settings, DTWSettings) or
                'DTWSettings' in str(type(settings))):
            return settings
        if type(settings) is dict and 'dtw_settings' in settings:
            if len(settings) > 1:
                raise ValueError('If dtw_settings is passed, no other arguments'
                                 f'can be given. Got {settings}')
            return settings['dtw_settings']
        return DTWSettings(**settings)

    @staticmethod
    def for_dtw(s1, s2, **kwargs) -> 'DTWSettings':
        settings = DTWSettings.wrap(kwargs)
        if settings.window is None:
            settings.window = max(len(s1), len(s2))
        settings.set_max_dist(s1, s2)
        ndim, settings.use_ndim = util.detect_use_ndim(s1)
        return settings

    def set_max_dist(self, s1, s2):
        _, _, ival_fn = innerdistance.inner_dist_fns(self.inner_dist, use_ndim=self.use_ndim)
        if self.use_pruning and (self.max_dist == 0 or self.max_dist is None):
            self.max_dist = ub_euclidean(s1, s2, inner_dist=self.inner_dist, use_ndim=self.use_ndim)
            self.adj_max_dist = ival_fn(self.max_dist)

    def inner_dist_fns(self):
        return innerdistance.inner_dist_fns(
            inner_dist=self.inner_dist,
            use_ndim=self.use_ndim,
        )

    def inner_dist_cls(self) -> innerdistance.InnerDistBase:
        return innerdistance.inner_dist_cls(
            inner_dist=self.inner_dist,
            use_ndim=self.use_ndim,
        )

    def kwargs(self):
        return {
            'window': self.window,
            'use_pruning': self.use_pruning,
            'max_dist': self.max_dist,
            'max_step': self.max_step,
            'max_length_diff': self.max_length_diff,
            'penalty': self.penalty,
            'psi': self.psi,
            'inner_dist': self.inner_dist,
            'use_ndim': self.use_ndim,
            'use_c': self.use_c
        }

    def c_kwargs(self):
        window = 0 if self.window is None else self.window
        max_dist = 0 if self.max_dist is None else self.max_dist
        max_step = 0 if self.max_step is None else self.max_step
        max_length_diff = 0 if (self.max_length_diff is None or math.isinf(self.max_length_diff)) \
            else self.max_length_diff
        penalty = 0 if self.penalty is None else self.penalty
        psi = 0 if self.psi is None else self.psi
        use_pruning = 0 if self.use_pruning is None else int(self.use_pruning)
        inner_dist = innerdistance.to_c(self.inner_dist)
        return {
            'window': window,
            'max_dist': max_dist,
            'max_step': max_step,
            'max_length_diff': max_length_diff,
            'penalty': penalty,
            'psi': psi,
            'use_pruning': use_pruning,
            'inner_dist': inner_dist
        }

    def use_psi(self):
        if self.psi is None or self.psi == 0:
            return False
        return True

    def split_psi(self):
        psi_1b = psi_1e = psi_2b = psi_2e = 0
        if type(self.psi) is int:
            psi_1b = psi_1e = psi_2b = psi_2e = self.psi
        elif type(self.psi) in [tuple, list]:
            if len(self.psi) == 1:
                psi_1b = psi_1e = psi_2b = psi_2e = self.psi[0]
            else:
                psi_1b, psi_1e, psi_2b, psi_2e = self.psi
        return psi_1b, psi_1e, psi_2b, psi_2e

    def to_h5_group(self, group):
        for key, value in self.c_kwargs().items():
            group.attrs[key] = value

    @staticmethod
    def from_h5_group(group):
        kwargs = {}
        for attr in ["window", "use_pruning", "max_dist", "max_step",
                     "max_length_diff", "penalty", "psi", "use_ndim", "use_c"]:
            if attr in group.attrs:
                val = group.attrs[attr]
                kwargs[attr] = None if val == 0 else val
        if "inner_dist" in group.attrs:
            kwargs["inner_dist"] = group.attrs["inner_dist"]
        return DTWSettings(**kwargs)

    def __str__(self):
        r = ''
        a = self.c_kwargs()
        for k, v in a.items():
            r += '{}: {}\n'.format(k, v)
        return r

    def __repr__(self):
        r = "DTWSettings("
        a = self.kwargs()
        r += ",".join([f"{k}={v}" for k,v in a.items()])
        r += ")"
        return r


def lb_keogh(s1, s2, **kwargs):
    """Lowerbound LB_KEOGH"""
    s = DTWSettings(**kwargs)
    if s.use_c:
        return dtw_cc.lb_keogh(s1, s2, window=s.window, max_dist=s.max_dist,
                               max_step=s.max_step, inner_dist=s.inner_dist)
    if s.window is None:
        s.window = max(len(s1), len(s2))
    idist_fn, result_fn, _ = innerdistance.inner_dist_fns(s.inner_dist, use_ndim=s.use_ndim)

    t = 0
    imin_diff = max(0, len(s1) - len(s2)) + s.window - 1
    imax_diff = max(0, len(s2) - len(s1)) + s.window
    for i in range(len(s1)):
        imin = max(0, i - imin_diff)
        imax = min(len(s2), i + imax_diff)
        ui = array_max(s2[imin:imax])
        li = array_min(s2[imin:imax])
        ci = s1[i]
        if ci > ui:
            t += idist_fn(ci, ui)  # (ci - ui)**2
        elif ci < li:
            t += idist_fn(ci, li)  # (ci - li)**2
        else:
            pass
    return result_fn(t)


def ub_euclidean(s1, s2, inner_dist=innerdistance.default, use_ndim=False):
    """ See :meth:`dtaidistance.ed.euclidean_distance`"""
    return ed.distance(s1, s2, inner_dist=inner_dist, use_ndim=use_ndim)


def distance(s1, s2, **kwargs) -> float:
    """
    Dynamic Time Warping.

    This function keeps a compact matrix, not the full warping paths matrix.

    Uses dynamic programming to compute::

        wps[i, j] = (s1[i]-s2[j])**2 + min(
                        wps[i-1, j  ] + penalty,  // vertical   / insertion / expansion
                        wps[i  , j-1] + penalty,  // horizontal / deletion  / compression
                        wps[i-1, j-1])            // diagonal   / match
        dtw = sqrt(wps[-1, -1])

    :param s1: First sequence
    :param s2: Second sequence
    :param kwargs: :class:`DTWSettings` arguments

    Returns: DTW distance
    """
    s = DTWSettings.for_dtw(s1, s2, **kwargs)
    if s.use_c:
        if dtw_cc is None:
            logger.warning("C-library not available, using the Python version")
        else:
            return distance_fast(s1, s2, **s.kwargs())
    idist_fn, result_fn, ival_fn = innerdistance.inner_dist_fns(s.inner_dist, use_ndim=s.use_ndim)
    r, c = len(s1), len(s2)
    if s.adj_max_length_diff is not None and abs(r - c) > s.adj_max_length_diff:
        return inf
    window = max(len(s1), len(s2)) if s.window is None else s.window

    psi_1b, psi_1e, psi_2b, psi_2e = s.split_psi()
    length = min(c + 1, abs(r - c) + 2 * (window - 1) + 1 + 1 + 1)
    dtw = array.array('d', [inf] * (2 * length))
    sc = 0
    ec = 0
    for i in range(psi_2b + 1):
        dtw[i] = 0
    skip = 0
    i0 = 1
    i1 = 0
    psi_shortest = inf
    for i in range(r):
        # print("i={}".format(i))
        # print(dtw)
        skipp = skip
        skip = max(0, i - max(0, r - c) - window + 1)
        i0 = 1 - i0
        i1 = 1 - i1
        for ii in range(i1*length, i1*length+length):
            dtw[ii] = inf
        j_start = max(0, i - max(0, r - c) - window + 1)
        j_end = min(c, i + max(0, c - r) + window)
        if sc > j_start:
            j_start = sc
        smaller_found = False
        ec_next = i
        if length == c + 1:
            skip = 0
        if psi_1b != 0 and j_start == 0 and i < psi_1b:
            dtw[i1 * length] = 0
        for j in range(j_start, j_end):
            # d = (s1[i] - s2[j])**2
            d = idist_fn(s1[i], s2[j])
            if d > s.adj_max_step:
                continue
            assert j + 1 - skip >= 0
            assert j - skipp >= 0
            assert j + 1 - skipp >= 0
            assert j - skip >= 0
            dtw[i1 * length + j + 1 - skip] = d + min(dtw[i0 * length + j - skipp],
                                                      dtw[i0 * length + j + 1 - skipp] + s.adj_penalty,
                                                      dtw[i1 * length + j - skip] + s.adj_penalty)
            # print('({},{}), ({},{}), ({},{})'.format(i0, j - skipp, i0, j + 1 - skipp, i1, j - skip))
            # print('{}, {}, {}'.format(dtw[i0, j - skipp], dtw[i0, j + 1 - skipp], dtw[i1, j - skip]))
            # print('i={}, j={}, d={}, skip={}, skipp={}'.format(i,j,d,skip,skipp))
            # print(dtw)
            if dtw[i1 * length + j + 1 - skip] > s.adj_max_dist:
                if not smaller_found:
                    sc = j + 1
                if j >= ec:
                    break
            else:
                smaller_found = True
                ec_next = j + 1
        ec = ec_next
        if psi_1e != 0 and j_end == len(s2) and len(s1) - 1 - i <= psi_1e:
            psi_shortest = min(psi_shortest, dtw[i1 * length + j_end - skip])
    if psi_1e == 0 and psi_2e == 0:
        d = dtw[i1 * length + min(c, c + window - 1) - skip]
    else:
        ic = min(c, c + window - 1) - skip
        if psi_2e != 0:
            vc = dtw[i1 * length + ic - psi_2e:i1 * length + ic + 1]
            d = min(array_min(vc), psi_shortest)
        else:
            d = min(dtw[i1 * length + min(c, c + window - 1) - skip], psi_shortest)
    if s.adj_max_dist and d > s.adj_max_dist:
        d = inf
    d = result_fn(d)
    return d


def distance_fast(s1, s2, use_pruning=True, **kwargs):
    """Same as :meth:`distance` but with different defaults to choose the fast C-based version of
    the implementation (use_c = True) and use pruning (use_pruning = True).

    Note: the series are expected to be arrays of the type ``double``.
    Thus ``numpy.array([1,2,3], dtype=numpy.double)`` or
    ``array.array('d', [1,2,3])``
    """
    _check_library(raise_exception=True)
    # Check that Numpy arrays for C contiguous
    s1 = util_numpy.verify_np_array(s1)
    s2 = util_numpy.verify_np_array(s2)
    s = DTWSettings(use_pruning=use_pruning, **kwargs)
    # Move data to C library
    if s.use_ndim is False:
        d = dtw_cc.distance(s1, s2, **s.c_kwargs())
    else:
        d = dtw_cc.distance_ndim(s1, s2, **s.c_kwargs())
    return d


def _distance_with_params(t):
    return distance(t[0], t[1], **t[2])


def _distance_with_params_ndim(t):
    return distance(t[0], t[1], use_ndim=True, **t[2])


def _distance_c_with_params(t):
    return dtw_cc.distance(t[0], t[1], **t[2])


def _distance_c_with_params_ndim(t):
    return dtw_cc.distance_ndim(t[0], t[1], **t[2])


def warping_paths(s1, s2, psi_neg=True, keep_int_repr=False,
                  second_matrix=None, **kwargs):
    """
    Dynamic Time Warping.

    The full matrix of all warping paths (or accumulated cost matrix) is built.

    :param s1: First sequence
    :param s2: Second sequence
    :param psi_neg: Replace values that should be skipped because of psi-relaxation with -1.
    :param keep_int_repr: Keep the internal representation of the numbers.
        For example, by default this is the squared differences.
    :param kwargs: See arguments for :class:`DTWSettings`
    :returns: (DTW distance, DTW matrix)
    """
    s = DTWSettings.for_dtw(s1, s2, **kwargs)
    if s.use_c:
        return warping_paths_fast(s1, s2, psi_neg=psi_neg,
                                  keep_int_repr=keep_int_repr,
                                  second_matrix=second_matrix,
                                  **s.kwargs())
    if np is None:
        raise NumpyException("Numpy is required for the warping_paths method")
    cost, result_fn, _ = innerdistance.inner_dist_fns(s.inner_dist, use_ndim=s.use_ndim)
    r, c = len(s1), len(s2)
    if s.adj_max_length_diff is not None and abs(r - c) > s.adj_max_length_diff:
        return inf, None
    window = max(len(s1), len(s2)) if s.window is None else s.window
    psi_1b, psi_1e, psi_2b, psi_2e = s.split_psi()
    dtw = np.full((r + 1, c + 1), inf)
    # dtw[0, 0] = 0
    for i in range(psi_2b + 1):
        dtw[0, i] = 0
    for i in range(psi_1b + 1):
        dtw[i, 0] = 0
    if second_matrix is None:
        dtw2 = None
    else:
        dtw2 = np.full((r + 1, c + 1), inf)
        for i in range(psi_2b + 1):
            dtw2[0, i] = 0
        for i in range(psi_1b + 1):
            dtw2[i, 0] = 0
    i1 = 0
    sc = 0
    ec = 0
    for i in range(r):
        i0 = i
        i1 = i + 1
        j_start = max(0, i - max(0, r - c) - window + 1)
        j_end = min(c, i + max(0, c - r) + window)
        if sc > j_start:
            j_start = sc
        smaller_found = False
        ec_next = i
        for j in range(j_start, j_end):
            d = cost(s1[i], s2[j])
            if s.adj_max_step is not None and d > s.adj_max_step:
                if s.adj_max_step_clip is None:
                    continue
                d = s.adj_max_step_clip
            # print(i, j + 1 - skip, j - skipp, j + 1 - skipp, j - skip)
            prev_costs = [
                dtw[i0, j],
                dtw[i0, j + 1] + s.adj_penalty,
                dtw[i1, j] + s.adj_penalty]
            if prev_costs[0] < prev_costs[1] and prev_costs[0] < prev_costs[2]:
                prev_costs_i = 0
            elif prev_costs[1] < prev_costs[2]:
                prev_costs_i = 1
            else:
                prev_costs_i = 2
            dtw[i1, j + 1] = d + prev_costs[prev_costs_i]
            if second_matrix is not None:
                d2 = cost(second_matrix[0][i], second_matrix[1][j])
                if prev_costs_i == 0:
                    d2 += dtw2[i0, j]
                elif prev_costs_i == 1:
                    d2 += dtw2[i0, j + 1]
                else:
                    d2 += dtw2[i1, j]
                dtw2[i1, j + 1] = d2
            if dtw[i1, j + 1] > s.adj_max_dist:
                if not smaller_found:
                    sc = j + 1
                if j >= ec:
                    break
            else:
                smaller_found = True
                ec_next = j + 1
        ec = ec_next
    # Decide which d to return
    if not keep_int_repr:
        dtw = result_fn(dtw)
        if second_matrix is not None:
            dtw2 = result_fn(dtw2)
    if psi_1e == 0 and psi_2e == 0:
        d = dtw[i1, min(c, c + window - 1)]
    else:
        ir = i1
        ic = min(c, c + window - 1)
        if psi_1e != 0:
            vr = dtw[ir:max(0, ir-psi_1e-1):-1, ic]
            mir = argmin(vr)
            vr_mir = vr[mir]
        else:
            mir = ir
            vr_mir = inf
        if psi_2e != 0:
            vc = dtw[ir, ic:max(0, ic-psi_2e-1):-1]
            mic = argmin(vc)
            vc_mic = vc[mic]
        else:
            mic = ic
            vc_mic = inf
        if vr_mir < vc_mic:
            if psi_neg:
                dtw[ir:ir-mir:-1, ic] = -1
            d = vr_mir
        else:
            if psi_neg:
                dtw[ir, ic:ic-mic:-1] = -1
            d = vc_mic
    if keep_int_repr:
        if s.adj_max_dist and d > s.adj_max_dist:
            d = inf
    else:
        if s.max_dist and d > s.max_dist:
            d = inf
    if second_matrix is not None:
        return d, dtw, dtw2
    return d, dtw


def warping_paths_fast(s1, s2, psi_neg=True, keep_int_repr=False,
                       compact=False, second_matrix=None, **kwargs):
    """Fast C version of :meth:`warping_paths`.

    The `use_pruning` argument is still False by default in case one needs the
    full matrix. If this is not the case, then `use_pruning` can be set to True.

    :param s1: See :meth:`warping_paths`
    :param s2: See :meth:`warping_paths`
    :param psi_neg: See :meth:`warping_paths`
    :param compact: Return a compact warping paths matrix.
        Size is ((l1 + 1), min(l2 + 1, abs(l1 - l2) + 2*window + 1)).
        This option is meant for internal use. For more details, see the C code.
    :param kwargs: See :meth:`warping_paths`
    """
    if second_matrix is not None:
        if compact:
            raise ValueError("Compact can not be true when second matrix is given")
    if np is None:
        raise util_numpy.NumpyException("Numpy needed for warping_paths_fast")
    s1 = util_numpy.verify_np_array(s1)
    s2 = util_numpy.verify_np_array(s2)
    r = len(s1)
    c = len(s2)
    _check_library(raise_exception=True)
    settings = DTWSettings.for_dtw(s1, s2, **kwargs)
    if compact:
        wps_width = dtw_cc.wps_width(r, c, **settings.c_kwargs())
        wps_compact = np.full((len(s1)+1, wps_width), inf)
        if settings.use_ndim:
            d = dtw_cc.warping_paths_compact_ndim(wps_compact, s1, s2, psi_neg, keep_int_repr, **settings.c_kwargs())
        else:
            d = dtw_cc.warping_paths_compact(wps_compact, s1, s2, psi_neg, keep_int_repr, **settings.c_kwargs())
        return d, wps_compact

    dtw = np.full((r + 1, c + 1), inf)
    if second_matrix is not None:
        s1b, s2b = second_matrix
        s1b = util_numpy.verify_np_array(s1b)
        s2b = util_numpy.verify_np_array(s2b)
        dtwb = np.full((r + 1, c + 1), inf)
        if settings.use_ndim:
            raise ValueError("ndim not yet supported")
        else:
            d = dtw_cc.warping_paths_full_twice(dtw, s1, s2,
                                                dtwb, s1b, s2b,
                                                psi_neg, keep_int_repr, **settings.c_kwargs())
        return d, dtw, dtwb
    if settings.use_ndim:
        d = dtw_cc.warping_paths_ndim(dtw, s1, s2, psi_neg, keep_int_repr, **settings.c_kwargs())
    else:
        d = dtw_cc.warping_paths(dtw, s1, s2, psi_neg, keep_int_repr, **settings.c_kwargs())
    return d, dtw


def warping_paths_affinity(s1, s2, window=None, only_triu=False,
                           penalty=None, psi=None, psi_neg=True,
                           gamma=1, tau=0, delta=0, delta_factor=1,
                           use_c=False):
    """
    Dynamic Time Warping paths using an affinity/similarity matrix instead of a distance matrix.

    The full matrix of all warping paths (or accumulated cost matrix) is built.

    :param s1: First sequence
    :param s2: Second sequence
    :param window: see :meth:`distance`
    :param only_triu: Only compute upper traingular matrix of warping paths.
        This is useful if s1 and s2 are the same series and the matrix would be mirrored around the diagonal.
    :param penalty: see :meth:`distance`
    :param psi: see :meth:`distance`
    :param psi_neg: Replace values that should be skipped because of psi-relaxation with -1.
    :param gamma:
    :param tau:
    :param delta:
    :param delta_factor:
    :param use_c:
    :returns: (DTW distance, DTW matrix)
    """
    if use_c:
        return warping_paths_affinity_fast(s1, s2, window=window, only_triu=only_triu,
                                           penalty=penalty, tau=tau, delta=delta, delta_factor=delta_factor)
    if np is None:
        raise NumpyException("Numpy is required for the warping_paths method")
    s = DTWSettings.for_dtw(s1, s2, window=window, psi=psi, penalty=penalty, use_c=use_c)
    r, c = len(s1), len(s2)
    psi_1b, psi_1e, psi_2b, psi_2e = s.split_psi()
    window = max(len(s1), len(s2)) if s.window is None else s.window
    dtw = np.full((r + 1, c + 1), -inf)
    # dtw[0, 0] = 0
    for i in range(psi_2b + 1):
        dtw[0, i] = 0
    for i in range(psi_1b + 1):
        dtw[i, 0] = 0
    i1 = 0
    for i in range(r):
        i0 = i
        i1 = i + 1
        j_start = max(0, i - max(0, r - c) - window + 1)
        if only_triu:
            j_start = max(i, j_start)
        j_end = min(c, i + max(0, c - r) + window)
        for j in range(j_start, j_end):
            d = np.exp(-gamma*(s1[i] - s2[j])**2)
            # print(f"{s1[i] - s2[j]=} -> {d=}")
            dtw_prev = max(dtw[i0, j],
                           dtw[i0, j + 1] - s.penalty,
                           dtw[i1, j] - s.penalty)
            if d < tau:
                dtw[i1, j + 1] = max(0, delta + delta_factor * dtw_prev)
            else:
                dtw[i1, j + 1] = max(0, d + dtw_prev)

    # Decide which d to return
    if psi_1e == 0 and psi_2e == 0:
        d = dtw[i1, min(c, c + window - 1)]
    else:
        ir = i1
        ic = min(c, c + window - 1)
        if psi_1e != 0:
            vr = dtw[ir:max(0, ir-psi_1e-1):-1, ic]
            mir = argmax(vr)
            vr_mir = vr[mir]
        else:
            mir = ir
            vr_mir = inf
        if psi_2e != 0:
            vc = dtw[ir, ic:max(0, ic-psi_2e-1):-1]
            mic = argmax(vc)
            vc_mic = vc[mic]
        else:
            mic = ic
            vc_mic = inf
        if vr_mir > vc_mic:
            if psi_neg:
                dtw[ir:ir-mir:-1, ic] = -1
            d = vr_mir
        else:
            if psi_neg:
                dtw[ir, ic:ic-mic:-1] = -1
            d = vc_mic
    return d, dtw


def warping_paths_affinity_fast(s1, s2, window=None, only_triu=False,
                                penalty=None, psi=None, psi_neg=True,
                                gamma=1, tau=0, delta=0, delta_factor=1,
                                compact=False, use_ndim=False):
    """Fast C version of :meth:`warping_paths`.

    :param s1:
    :param s2:
    :param window:
    :param only_triu:
    :param penalty:
    :param psi:
    :param psi_neg:
    :param gamma:
    :param tau:
    :param delta:
    :param delta_factor:
    :param compact: Return a compact warping paths matrix.
        Size is ((l1 + 1), min(l2 + 1, abs(l1 - l2) + 2*window + 1)).
        This option is meant for internal use. For more details, see the C code.
    :param use_ndim:
    """
    if np is None:
        raise util_numpy.NumpyException("Numpy needed for warping_paths_affinity_fast")
    s1 = util_numpy.verify_np_array(s1)
    s2 = util_numpy.verify_np_array(s2)
    r = len(s1)
    c = len(s2)
    _check_library(raise_exception=True)
    settings = DTWSettings.for_dtw(s1, s2, window=window, penalty=penalty, psi=psi)
    if compact:
        wps_width = dtw_cc.wps_width(r, c, **settings.c_kwargs())
        wps_compact = np.full((len(s1)+1, wps_width), -inf)
        if use_ndim:
            d = dtw_cc.warping_paths_compact_ndim_affinity(wps_compact, s1, s2, only_triu,
                                                           gamma, tau, delta, delta_factor, psi_neg,
                                                           **settings.c_kwargs())
        else:
            d = dtw_cc.warping_paths_compact_affinity(wps_compact, s1, s2, only_triu,
                                                      gamma, tau, delta, delta_factor, psi_neg, **settings.c_kwargs())
        return d, wps_compact

    dtw = np.full((r + 1, c + 1), -inf)
    if use_ndim:
        d = dtw_cc.warping_paths_affinity_ndim(dtw, s1, s2, only_triu,
                                               gamma, tau, delta, delta_factor, psi_neg, **settings.c_kwargs())
    else:
        d = dtw_cc.warping_paths_affinity(dtw, s1, s2, only_triu,
                                          gamma, tau, delta, delta_factor, psi_neg, **settings.c_kwargs())
    return d, dtw


def distance_matrix_func(use_c=False, parallel=False, show_progress=False):
    def distance_matrix_wrapper(seqs, **kwargs):
        return distance_matrix(seqs, parallel=parallel, use_c=use_c,
                               show_progress=show_progress, **kwargs)
    return distance_matrix_wrapper


def distance_matrix(s, block=None, compact=False, parallel=False,
                    use_mp=False, show_progress=False, only_triu=False, **kwargs):
    """Distance matrix for all sequences in s.

    :param s: Iterable of series
    :param block: Only compute block in matrix. Expects tuple with begin and end, e.g. ((0,10),(20,25)) will
        only compare rows 0:10 with rows 20:25.
    :param compact: Return the distance matrix as an array representing the upper triangular matrix.
    :param parallel: Use parallel operations
    :param use_mp: Force use Multiprocessing for parallel operations (not OpenMP)
    :param show_progress: Show progress using the tqdm library. This is only supported for
        the pure Python version (thus not the C-based implementations).
    :param only_triu: Only compute upper traingular matrix of warping paths.
        This is useful if s1 and s2 are the same series and the matrix would be mirrored around the diagonal.
    :param kwargs: See arguments for :class:`DTWSettings`
    :returns: The distance matrix or the condensed distance matrix if the compact argument is true
    """
    settings = DTWSettings.wrap(kwargs)
    # Check whether multiprocessing is available
    if settings.use_c:
        requires_omp = parallel and not use_mp
        _check_library(raise_exception=True, include_omp=requires_omp)
    if parallel and (use_mp or not settings.use_c):
        try:
            import multiprocessing as mp
            logger.info('Using multiprocessing')
        except ImportError:
            msg = 'Cannot load multiprocessing'
            logger.error(msg)
            raise Exception(msg)
    else:
        mp = None
    if block is not None:
        if len(block) > 2 and block[2] is False and compact is False:
            raise Exception(f'Block cannot have a third argument triu=false with compact=false')
        if (block[0][1] - block[0][0]) < 1 or (block[1][1] - block[1][0]) < 1:
            return []
    # Prepare options and data to pass to distance method
    dist_opts = settings.kwargs()
    s = SeriesContainer.wrap(s)
    if settings.use_ndim:
        ndim = s.detected_ndim
    else:
        ndim = 1
    if settings.use_c:
        for k, v in dist_opts.items():
            if v is None:
                # None is represented as 0.0 for C
                dist_opts[k] = 0

    logger.info('Computing distances')
    if settings.use_c and parallel and not use_mp and dtw_cc_omp is not None:
        logger.info("Compute distances in C (parallel=OMP)")
        dist_opts['block'] = block
        if settings.use_ndim:
            dists = dtw_cc_omp.distance_matrix_ndim(s, ndim, **dist_opts)
        else:
            dists = dtw_cc_omp.distance_matrix(s, **dist_opts)

    elif settings.use_c and parallel and (dtw_cc_omp is None or use_mp):
        logger.info("Compute distances in C (parallel=MP)")
        idxs = _distance_matrix_idxs(block, len(s))
        if settings.use_ndim:
            fn = _distance_c_with_params_ndim
        else:
            fn = _distance_c_with_params
        with mp.Pool() as p:
            dists = p.map(fn, [(s[r], s[c], dist_opts) for c, r in zip(*idxs)])

    elif settings.use_c and not parallel:
        logger.info("Compute distances in C (parallel=No)")
        dist_opts['block'] = block
        if settings.use_ndim:
            dists = dtw_cc.distance_matrix_ndim(s, ndim, **dist_opts)
        else:
            dists = dtw_cc.distance_matrix(s, **dist_opts)

    elif not settings.use_c and parallel:
        logger.info("Compute distances in Python (parallel=MP)")
        idxs = _distance_matrix_idxs(block, len(s))
        if settings.use_ndim:
            fn = _distance_with_params_ndim
        else:
            fn = _distance_with_params
        with mp.Pool() as p:
            dists = p.map(fn, [(s[r], s[c], dist_opts) for c, r in zip(*idxs)])

    elif not settings.use_c and not parallel:
        logger.info("Compute distances in Python (parallel=No)")
        dists = distance_matrix_python(s, block=block, show_progress=show_progress, settings=settings)

    else:
        raise Exception(f'Unsupported combination of: parallel={parallel}, '
                        f'use_c={s.use_c}, dtw_cc_omp={dtw_cc_omp}, use_mp={use_mp}')

    exp_length = _distance_matrix_length(block, len(s))
    assert len(dists) == exp_length, "len(dists)={} != {} (block = {})".format(len(dists), exp_length, block)
    if compact:
        return dists

    # Create full matrix and fill upper triangular matrix with distance values (or only block if specified)
    dists_matrix = distances_array_to_matrix(dists, nb_series=len(s), block=block, only_triu=only_triu)

    return dists_matrix


def distances_array_to_matrix(dists, nb_series, block=None, only_triu=False):
    """Transform a condensed distances array to a full matrix representation.

    The upper triangular matrix will contain all the distances.
    """
    if np is None:
        raise NumpyException("Numpy is required for the distances_array_to_matrix method, "
                             "set compact to true")
    dists_matrix = np.full((nb_series, nb_series), inf, dtype=DTYPE)
    idxs = _distance_matrix_idxs(block, nb_series)
    dists_matrix[idxs] = dists
    if not only_triu:
        dists_matrix.T[idxs] = dists
        np.fill_diagonal(dists_matrix, 0)
    # dists_cond = np.zeros(self._size_cond(len(series)))
    # idx = 0
    # for r in range(len(series) - 1):
    #     dists_cond[idx:idx + len(series) - r - 1] = dists[r, r + 1:]
    #     idx += len(series) - r - 1
    return dists_matrix


class DistanceMatrixBlock:
    """A row chunk of a blocked distance matrix.

    The block contains a dense ``values`` array together with an explicit
    ``mask``.  Only cells for which ``mask`` is true were actually compared;
    all other cells are ``numpy.inf``.  Rows and columns are global series
    indices, so a value can always be related back to a full distance matrix.

    ``topk_indices`` and ``topk_distances`` are only available when the
    generator was created with ``top_k`` (or ``k``) larger than zero.  Both
    have shape ``(len(rows), top_k)`` and are padded with ``-1`` and ``inf``.
    """

    __slots__ = ('row_start', 'row_end', 'col_start', 'col_end',
                 'rows', 'cols', 'values', 'mask',
                 'topk_indices', 'topk_distances')

    def __init__(self, row_start, row_end, col_start, col_end,
                 rows, cols, values, mask, topk_indices=None, topk_distances=None):
        self.row_start = row_start
        self.row_end = row_end
        self.col_start = col_start
        self.col_end = col_end
        self.rows = rows
        self.cols = cols
        self.values = values
        self.mask = mask
        self.topk_indices = topk_indices
        self.topk_distances = topk_distances

    @property
    def row_range(self):
        return self.row_start, self.row_end

    @property
    def col_range(self):
        return self.col_start, self.col_end

    @property
    def visited(self):
        """Boolean mask marking the cells that were actually compared."""
        return self.mask

    @property
    def topk(self):
        """Return ``(indices, distances)`` for the rows in this block."""
        if self.topk_indices is None:
            return None
        return self.topk_indices, self.topk_distances

    @property
    def shape(self):
        return self.values.shape

    def keys(self):
        keys = ['row_start', 'row_end', 'col_start', 'col_end',
                'rows', 'cols', 'values', 'mask']
        if self.topk_indices is not None:
            keys.extend(['topk_indices', 'topk_distances'])
        return keys

    def to_dict(self):
        return {key: getattr(self, key) for key in self.keys()}

    def __getitem__(self, key):
        if isinstance(key, str):
            return getattr(self, key)
        return self.values[key]

    def __array__(self, dtype=None, copy=None):
        if np is None:
            raise NumpyException("Numpy is required to convert a DistanceMatrixBlock")
        if dtype is None:
            return self.values
        return self.values.astype(dtype, copy=copy if copy is not None else False)

    def __len__(self):
        return self.values.shape[0]

    def __repr__(self):
        return (f'DistanceMatrixBlock(rows={self.row_start}:{self.row_end}, '
                f'cols={self.col_start}:{self.col_end}, shape={self.shape}, '
                f'visited={int(self.mask.sum())})')


def _normalize_distance_block(block, nb_series):
    """Normalize a DTW block and return ``(block, triu)``.

    This mirrors :func:`_complete_block`, but validates that the ranges fit the
    series collection.  Keeping the validation here makes compact-array
    decoding fail before it can silently associate values with wrong cells.
    """
    nb_series = int(nb_series)
    if block is None or block == 0:
        return ((0, nb_series), (0, nb_series)), True
    row_range, col_range = block[0], block[1]
    triu = not (len(block) > 2 and block[2] is False)
    rb, re = int(row_range[0]), int(row_range[1])
    cb, ce = int(col_range[0]), int(col_range[1])
    if rb < 0 or re < 0 or cb < 0 or ce < 0:
        raise ValueError(f'Block indices cannot be negative: {block}')
    if rb > nb_series or re > nb_series or cb > nb_series or ce > nb_series:
        raise ValueError(f'Block exceeds {nb_series} series: {block}')
    if rb > re or cb > ce:
        raise ValueError(f'Block ranges must be increasing: {block}')
    return ((rb, re), (cb, ce)), triu


def _compact_array_as_numpy(dists, dtype):
    """Return a compact distance array as a zero-copy NumPy view when possible."""
    if np is None:
        raise NumpyException("Numpy is required for the distance_matrix_blocks method")
    if isinstance(dists, np.ndarray):
        return dists.astype(dtype, copy=False)
    if isinstance(dists, array.array):
        if dists.typecode != 'd':
            raise ValueError(f"Expected an array with type code 'd', got {dists.typecode!r}")
        if len(dists) == 0:
            return np.empty(0, dtype=dtype)
        return np.frombuffer(dists, dtype=dtype)
    if isinstance(dists, memoryview):
        return np.frombuffer(dists, dtype=dtype)
    return np.asarray(dists, dtype=dtype)


def _looks_like_compact_array(value):
    """Distinguish a condensed distance array from a collection of series."""
    if isinstance(value, (array.array, memoryview)):
        return True
    if np is not None and isinstance(value, np.ndarray):
        return value.ndim == 1
    if isinstance(value, (list, tuple)):
        return len(value) > 0 and not hasattr(value[0], '__len__')
    return False


def _infer_nb_series_from_compact(dists):
    """Infer n from a full upper-triangular compact array of length n(n-1)/2."""
    length = len(dists)
    nb_series = int((1 + math.sqrt(1 + 8 * length)) / 2)
    if nb_series * (nb_series - 1) // 2 != length:
        raise ValueError(
            f'Cannot infer nb_series from {length} compact entries; pass nb_series explicitly')
    return nb_series


def _topk_from_block(values, mask, rows, cols, k, exclude_self=True):
    """Compute stable per-row top-k entries for one dense distance block."""
    nb_rows = values.shape[0]
    k = min(int(k), values.shape[1])
    idxs = np.full((nb_rows, k), -1, dtype=np.int64)
    dists = np.full((nb_rows, k), inf, dtype=DTYPE)
    for i in range(nb_rows):
        valid = mask[i]
        if exclude_self:
            valid = valid & (cols != rows[i])
        if not np.any(valid):
            continue
        local_cols = np.nonzero(valid)[0]
        vals = values[i, local_cols]
        # lexsort keeps equal distances ordered by ascending global column.
        order = np.lexsort((cols[local_cols], vals))[:k]
        idxs[i, :len(order)] = cols[local_cols][order]
        dists[i, :len(order)] = vals[order]
    return idxs, dists


def distances_array_to_blocks(dists, nb_series, block=None, block_rows=64,
                             top_k=None, k=None, only_triu=False,
                             exclude_self=True):
    """Yield dense row blocks from an already computed compact array.

    This is the low-memory counterpart of :func:`distances_array_to_matrix`:
    instead of expanding the condensed array to an ``nb_series x nb_series``
    matrix, rows are decoded in chunks.  The compact array is produced by
    :func:`distance_matrix` with ``compact=True`` (and by the native C
    implementations), so no distance is recomputed here.

    :param dists: Condensed distance array (``array.array``, NumPy array, or
        any sequence accepted by ``numpy.asarray``).
    :param nb_series: Number of series that were used to create ``dists``.
    :param block: The same block that was passed to :func:`distance_matrix`.
        A third element ``False`` selects the asymmetric (``triu=False``)
        layout.  Without it only the upper half is visited.
    :param block_rows: Maximum number of rows in one yielded block.  Memory is
        ``O(block_rows * block_width)`` and independent of ``nb_series``.
    :param top_k: Number of best columns to report for every row.  ``k`` is an
        alias for this argument.
    :param only_triu: Kept for API symmetry with :func:`distance_matrix`; it
        does not change the visited cells of the compact array.
    :param exclude_self: Do not include ``(row, row)`` in Top-k results.
    :returns: Iterator of :class:`DistanceMatrixBlock` objects.
    """
    if np is None:
        raise NumpyException("Numpy is required for the distances_array_to_blocks method")
    if top_k is None:
        top_k = k
    elif k is not None and int(k) != int(top_k):
        raise ValueError(f'Conflicting top_k={top_k} and k={k}')
    nb_series = int(nb_series)
    block, triu = _normalize_distance_block(block, nb_series)
    (rb, re), (cb, ce) = block
    if re <= rb or ce <= cb:
        return
    if block_rows is None:
        block_rows = max(1, re - rb)
    block_rows = int(block_rows)
    if block_rows < 1:
        raise ValueError(f'block_rows must be positive, got {block_rows}')
    length_block = block if triu else (block[0], block[1], False)
    total = _distance_matrix_length(length_block, nb_series)
    if total == 0:
        return
    compact = _compact_array_as_numpy(dists, DTYPE)
    if compact.ndim != 1:
        raise ValueError(f'Compact distance array must be one-dimensional, got {compact.ndim} dimensions')
    if compact.size != total:
        raise ValueError(
            f'Compact distance array has {compact.size} entries, expected {total} '
            f'for block={block} and nb_series={nb_series}')

    col_width = ce - cb
    offset = 0
    row_begin = rb
    while row_begin < re:
        row_end = min(re, row_begin + block_rows)
        values = np.full((row_end - row_begin, col_width), inf, dtype=DTYPE)
        mask = np.zeros((row_end - row_begin, col_width), dtype=bool)
        for row in range(row_begin, row_end):
            col_begin = max(row + 1, cb) if triu else cb
            width = ce - col_begin
            if width <= 0:
                continue
            local_col_begin = col_begin - cb
            values[row - row_begin, local_col_begin:local_col_begin + width] = \
                compact[offset:offset + width]
            mask[row - row_begin, local_col_begin:local_col_begin + width] = True
            offset += width
        rows = np.arange(row_begin, row_end, dtype=np.int64)
        cols = np.arange(cb, ce, dtype=np.int64)
        if top_k is not None and int(top_k) > 0:
            topk_indices, topk_distances = _topk_from_block(
                values, mask, rows, cols, int(top_k), exclude_self=exclude_self)
        else:
            topk_indices, topk_distances = None, None
        yield DistanceMatrixBlock(
            row_start=row_begin, row_end=row_end,
            col_start=cb, col_end=ce,
            rows=rows, cols=cols,
            values=values, mask=mask,
            topk_indices=topk_indices, topk_distances=topk_distances)
        row_begin = row_end


def distance_matrix_blocks(s=None, block=None, block_rows=64, top_k=None, k=None,
                           dists=None, nb_series=None, only_triu=False,
                           exclude_self=True, parallel=False, show_progress=False,
                           use_c=None,
                           **kwargs):
    """Yield distance-matrix blocks without expanding the full matrix.

    Either pass a series collection in ``s`` (the compact array is computed
    once with :func:`distance_matrix` using ``compact=True``) or pass the
    compact array in ``dists`` together with ``nb_series``.  The latter is
    useful when a native call has already produced the values.

    Every yielded :class:`DistanceMatrixBlock` contains only ``block_rows``
    rows, the visited-cell mask, and optionally per-row Top-k results.  Cells
    outside the requested block (or the upper triangle for a ``triu`` block)
    are marked with ``mask=False`` and stored as ``inf``.

    :param s: Iterable of series.  Ignored when ``dists`` is given.
    :param block: See :func:`distance_matrix`.
    :param block_rows: Number of rows per yielded block.
    :param top_k: Number of best columns to report for each row.  ``k`` is an
        alias.
    :param dists: Already computed compact distance array.
    :param nb_series: Number of series used for ``dists``.  Required when
        ``dists`` is passed.
    :param only_triu: See :func:`distances_array_to_blocks`.
    :param exclude_self: Do not include ``(row, row)`` in Top-k results.
    :param parallel: Passed to the native/Python distance matrix computation.
    :param show_progress: Passed to the pure-Python distance matrix computation.
    :param use_c: Use the native implementation.  Defaults to the native
        implementation when it is available, otherwise pure Python.
    :param kwargs: See :class:`DTWSettings`.
    :returns: Iterator of :class:`DistanceMatrixBlock` objects.
    """
    if dists is None and s is not None:
        is_compact = isinstance(s, (array.array, memoryview)) or (
            np is not None and isinstance(s, np.ndarray) and s.ndim == 1)
        if is_compact or (nb_series is not None and _looks_like_compact_array(s)):
            dists, s = s, None
    if dists is not None:
        if nb_series is None and block is None:
            nb_series = _infer_nb_series_from_compact(dists)
        if nb_series is None:
            raise ValueError('nb_series is required when dists is passed')
        yield from distances_array_to_blocks(
            dists, nb_series, block=block, block_rows=block_rows,
            top_k=top_k, k=k, only_triu=only_triu, exclude_self=exclude_self)
        return
    if s is None:
        raise ValueError('Either s or dists must be given')
    if use_c is None:
        use_c = dtw_cc is not None
    series = SeriesContainer.wrap(s)
    compact = distance_matrix(
        series, block=block, compact=True, parallel=parallel,
        show_progress=show_progress, use_c=use_c, **kwargs)
    if len(compact) == 0:
        return
    yield from distances_array_to_blocks(
        compact, len(series), block=block, block_rows=block_rows,
        top_k=top_k, k=k, only_triu=only_triu, exclude_self=exclude_self)


def iter_distance_topk(s=None, block=None, k=1, dists=None, nb_series=None,
                       only_triu=False, exclude_self=True, use_c=None,
                       parallel=False, **kwargs):
    """Yield per-row Top-k results directly from a compact distance array.

    Unlike :func:`distance_matrix_blocks`, this keeps only one row's values at
    a time (plus the compact array) and yields ``DistanceTopK`` records.  This
    is useful when the caller only needs the best matches for the rows that
    are currently being compared.

    :param s: Iterable of series.  Ignored when ``dists`` is given.
    :param block: See :func:`distance_matrix`.
    :param k: Number of best columns per row.
    :param dists: Already computed compact distance array.
    :param nb_series: Number of series used for ``dists``.
    :param only_triu: Kept for API symmetry; does not change visited cells.
    :param exclude_self: Do not include ``(row, row)`` in Top-k results.
    :param use_c: Use the native implementation when computing from ``s``.
    :param parallel: Passed to the distance matrix computation.
    :param kwargs: See :class:`DTWSettings`.
    :returns: Iterator of ``DistanceTopK(row, indices, distances)``.
    """
    if np is None:
        raise NumpyException("Numpy is required for iter_distance_topk")
    if dists is None:
        if s is None:
            raise ValueError('Either s or dists must be given')
        if use_c is None:
            use_c = dtw_cc is not None
        series = SeriesContainer.wrap(s)
        dists = distance_matrix(
            series, block=block, compact=True, parallel=parallel,
            use_c=use_c, **kwargs)
        nb_series = len(series)
    elif nb_series is None:
        raise ValueError('nb_series is required when dists is passed')
    nb_series = int(nb_series)
    block, triu = _normalize_distance_block(block, nb_series)
    length_block = block if triu else (block[0], block[1], False)
    total = _distance_matrix_length(length_block, nb_series)
    if total == 0:
        return
    compact = _compact_array_as_numpy(dists, DTYPE)
    if compact.size != total:
        raise ValueError(
            f'Compact distance array has {compact.size} entries, expected {total} '
            f'for block={block} and nb_series={nb_series}')
    k = int(k)
    if k < 1:
        raise ValueError(f'k must be positive, got {k}')
    (rb, re), (cb, ce) = block
    offset = 0
    for row in range(rb, re):
        col_begin = max(row + 1, cb) if triu else cb
        width = ce - col_begin
        if width <= 0:
            yield DistanceTopK(row, np.empty(0, dtype=np.int64), np.empty(0, dtype=DTYPE))
            continue
        cols = np.arange(col_begin, ce, dtype=np.int64)
        vals = compact[offset:offset + width]
        offset += width
        valid = np.ones(width, dtype=bool)
        if exclude_self:
            valid = cols != row
        local_cols = np.nonzero(valid)[0]
        if len(local_cols) == 0:
            yield DistanceTopK(row, np.empty(0, dtype=np.int64), np.empty(0, dtype=DTYPE))
            continue
        sorted_cols = cols[local_cols]
        sorted_vals = vals[local_cols]
        order = np.lexsort((sorted_cols, sorted_vals))[:k]
        yield DistanceTopK(row, sorted_cols[order], sorted_vals[order])


# Descriptive aliases for callers that refer to this operation as streaming,
# chunking, or block-wise traversal.
distance_matrix_stream = distance_matrix_blocks
distance_matrix_chunks = distance_matrix_blocks
distance_matrix_blockwise = distance_matrix_blocks
iter_distance_matrix_blocks = distance_matrix_blocks
distances_array_blocks = distances_array_to_blocks


def distance_array_index(a, b, nb_series):
    if a == b:
        raise ValueError("Distance between the same series is not available.")
    if a > b:
        a, b = b, a
    idx = 0
    for r in range(a):
        idx += nb_series - r - 1
    idx += b - a - 1
    return idx


def distance_matrix_python(s, block=None, show_progress=False, settings=None):
    if settings is None:
        settings = DTWSettings()
    dists = array.array('d', [inf] * _distance_matrix_length(block, len(s)))
    block, triu = _complete_block(block, len(s))
    it_r = range(block[0][0], block[0][1])
    if show_progress:
        if tqdm is None:
            raise ValueError('show_progress cannot be true is tqdm is not available')
        it_r = tqdm(it_r)
    idx = 0
    for r in it_r:
        if triu:
            it_c = range(max(r + 1, block[1][0]), min(len(s), block[1][1]))
        else:
            it_c = range(block[1][0], min(len(s), block[1][1]))
        for c in it_c:
            dists[idx] = distance(s[r], s[c], **settings.kwargs())
            idx += 1
    return dists


def _complete_block(block, nb_series):
    """Expand block variable to represent exact indices of ranges.

    :param block: None, 0, or tuple
    :param nb_series: Number of series in the list
    :return: Block with filled in indices, Boolean to indicate triu
    """
    if block is None or block == 0:
        block = ((0, nb_series), (0, nb_series))
        return block, True
    else:
        if len(block) > 2 and block[2] is False:
            return block, False
        else:
            return block, True


def _distance_matrix_idxs(block, nb_series):
    if block is None or block == 0:
        if np is not None:
            idxs = np.triu_indices(nb_series, k=1)
            return idxs
    # Numpy is not available or not triu
    block, triu = _complete_block(block, nb_series)
    idxsl_r = []
    idxsl_c = []
    for r in range(block[0][0], block[0][1]):
        if triu:
            it_c = range(max(r + 1, block[1][0]), min(nb_series, block[1][1]))
        else:
            it_c = range(block[1][0], min(nb_series, block[1][1]))
        for c in it_c:
            idxsl_r.append(r)
            idxsl_c.append(c)
    if np is not None:
        idxs = (np.array(idxsl_r), np.array(idxsl_c))
    else:
        idxs = (idxsl_r, idxsl_c)
    return idxs


def _distance_matrix_length(block, nb_series):
    if block is not None:
        block_rb = block[0][0]
        block_re = block[0][1]
        block_cb = block[1][0]
        block_ce = block[1][1]
        length = 0
        if len(block) > 2 and block[2] is False:
            length = (block_re - block_rb) * (block_ce - block_cb)
        else:
            for ri in range(block_rb, block_re):
                if block_cb <= ri:
                    if block_ce > ri:
                        length += (block_ce - ri - 1)
                else:
                    if block_ce > ri:
                        length += (block_ce - block_cb)
    else:
        length = int(nb_series * (nb_series - 1) / 2)
    return length


def distance_matrix_fast(
    s, block=None, compact=False, parallel=True, use_mp=False, only_triu=False, **kwargs
):
    """Same as :meth:`distance_matrix` but with different defaults to choose the
    fast parallized C version (use_c = True, parallel = True, use_pruning = True).

    This method uses the C-compiled version of the DTW algorithm and uses parallelization.
    By default, this is the OMP C parallelization. If the OMP functionality is not available
    the parallelization is changed to use Python's multiprocessing library.
    """
    dtw_settings = DTWSettings.wrap(kwargs)
    dtw_settings.use_c = True
    _check_library(raise_exception=True, include_omp=False)
    if not use_mp and parallel:
        try:
            _check_library(raise_exception=True, include_omp=True)
        except CythonException:
            use_mp = True
    return distance_matrix(s, block=block, compact=compact, parallel=parallel,
                           use_mp=use_mp, show_progress=False,
                           only_triu=only_triu, dtw_settings=dtw_settings)


def warping_path(from_s, to_s, include_distance=False, **kwargs):
    """Compute the warping path between two sequences.

    :param from_s: First time series
    :param to_s: Second time series
    :param include_distance: Change the return values to a tuple with
        (list of coordinates, distance value)
    :param use_ndim: The data is multi-dimensional (or multi-variate)
    :param kwargs: Additional options that are passed to :class:`DTWSettings`
    :return: List of 2d path coordinates
    """
    dtw_settings = DTWSettings.wrap(kwargs)
    if dtw_settings.use_c:
        return warping_path_fast(
            from_s, to_s, include_distance=include_distance, **kwargs
        )
    dist, paths = warping_paths(from_s, to_s, dtw_settings=dtw_settings)
    path = best_path(paths, dtw_settings=dtw_settings)
    if include_distance:
        return path, dist
    return path


def warping_path_fast(from_s, to_s, include_distance=False, use_lowmem=False,
                      **kwargs):
    """Compute warping path between two sequences.

    :param use_lowmem: Switch to a low-memory version of the warping path
        algorithm based on an adaptation for DTW of the Hirschberg algorithm
        (at the expense of speed).
        If, instead of a boolean, an int value is given then this will be
        used to set the largest block that can be computed at maximal
        memory usage (i.e, O(value*value)).
        This option is not compatible with the Psi-relaxiation.
    """
    if len(from_s.shape) > 1:
        ndim = from_s.shape[1]
    else:
        ndim = 1
    switch_to_full = 1000
    if type(use_lowmem) is int:
        switch_to_full = use_lowmem
    from_s, to_s, settings_kwargs = warping_path_args_to_c(from_s, to_s, **kwargs)
    if use_lowmem:
        if "psi" in kwargs:
            raise ValueError("The argument psi is not supported when use_lowmem=True")
        if "max_step" in kwargs:
            raise ValueError("The argument max_step is not supported when use_lowmem=True")
        if "max_length_diff" in kwargs:
            raise ValueError("The argument max_length_diff is not supported when use_lowmem=True")
        if ndim == 1:
            path, d = dtw_cc.warping_path_lowmem(
                from_s, to_s, switch_to_full=switch_to_full,
                ndim=ndim, **settings_kwargs)
        else:
            path, d = dtw_cc.warping_path_lowmem_ndim(
                from_s, to_s, switch_to_full=switch_to_full,
                ndim=ndim, **settings_kwargs)
        if include_distance:
            result = path, d
        result = path
    elif ndim > 1:
        result = dtw_cc.warping_path_ndim(
            from_s, to_s, ndim=ndim, include_distance=include_distance,
            **settings_kwargs)
    else:
        result = dtw_cc.warping_path(
            from_s, to_s, include_distance=include_distance,
            **settings_kwargs)
    return result


def warping_path_prob(from_s, to_s, avg, include_distance=False, use_c=True, **kwargs):
    """Compute warping path between two sequences."""
    if not use_c:
        raise AttributeError('warping_path_prob with use_c=False not yet supported')
    from_s, to_s, settings_kwargs = warping_path_args_to_c(from_s, to_s, **kwargs)
    result = dtw_cc.warping_path_prob(from_s, to_s, avg,
                                      include_distance=include_distance, **settings_kwargs)
    return result


def warping_amount(path):
    """
        Returns the number of compressions and expansions performed to obtain the best path.
        Can be used as a metric for the amount of warping.

        :param path: path to be tested

        :returns number of compressions or expansions

    """
    n = 0
    for i in range(1, len(path)):
        if path[i - 1][0] + 1 != path[i][0] or path[i - 1][1] + 1 != path[i][1]:
            n += 1

    return n


def warping_path_penalty(s1, s2, penalty_post=0, **kwargs):
    """Dynamic Time Warping with an alternative penalty.

    This function supports two different penalties. The traditional DTW penalty `penalty`
    is used in the matrix during calculation of the warping path (see :meth:`distance`).

    The second penalty `penalty_post` measures the amount of warping. This penalty doesn't
    affect the warping path and is added to the DTW distance after the warping for every compression or expansion.

    Same options as :meth:`warping_paths`

    :param s1: First sequence
    :param s2: Second sequence
    :param penalty_post: Penalty to be added after path calculation, for compression/extension

    :returns DTW distance, the best path, DTW distance between 2 path elements, DTW matrix
    """
    dist, paths = warping_paths(s1, s2, **kwargs)
    path = best_path(paths)

    path_stepsize = []
    for i in range(1, len(path)):
        if path[i - 1][0] + 1 != path[i][0] or path[i - 1][1] + 1 != path[i][1]:
            dist += penalty_post

        path_stepsize.append(paths[path[i][0] + 1, path[i][1] + 1] - paths[path[i - 1][0] + 1, path[i - 1][1] + 1])

    return [dist, path, path_stepsize, paths]


def warp(from_s, to_s, path=None, **kwargs):
    """Warp a function to optimally match a second function.

    :param from_s: First sequence
    :param to_s: Second sequence
    :param path: (Optional) Path to use wrap the 'from_s' sequence to the 'to_s' sequence
                If provided, this function will use it.
                If not provided, this function will calculate it using the warping_path function
    :param kwargs: Same options as :meth:`warping_paths`.
    """
    if path is None:
        path = warping_path(from_s, to_s, **kwargs)
    from_s2 = array.array('d', [0] * len(to_s))
    from_s2_cnt = array.array('i', [0] * len(to_s))
    for r_c, c_c in path:
        from_s2[c_c] += from_s[r_c]
        from_s2_cnt[c_c] += 1
    for i in range(len(to_s)):
        from_s2[i] /= from_s2_cnt[i]
    return from_s2, path


def best_path(paths, row=None, col=None, use_max=False, penalty=0, dtw_settings=None):
    """Compute the optimal path from the nxm warping paths matrix.

    :param paths: Warping paths matrix
    :param row: If given, start from this row (instead of lower-right corner)
    :param col: If given, start from this column (instead of lower-right corner)
    :param use_max: Find maximal path instead of minimal path
    :param penalty: The penalty used.
        If this is used, then paths should be expressed as the internal representation.
    :return: Array of (row, col) or (ts_1_idx, ts_2_idx) representing the best path
    """
    if use_max:
        argm = argmax
    else:
        argm = argmin
    if row is None:
        i = int(paths.shape[0] - 1)
    else:
        i = row
    if col is None:
        j = int(paths.shape[1] - 1)
    else:
        j = col
    p = []
    if paths[i, j] != -1:
        p.append((i - 1, j - 1))
    else:
        # Igore -1 at and of path
        if paths[i - 1, j] == -1:
            i -= 1
            while paths[i, j] == - 1 and i > 0:
                i -= 1
        elif paths[i, j - 1] == -1:
            j -= 1
            while paths[i, j] == -1 and j > 0:
                j -= 1
        else:
            if dtw_settings is not None:
                _, psi_1e, _, _ = dtw_settings.split_psi()
                if psi_1e == 0:
                    j -= 1
                else:
                    i -= 1
            else:
                i -= 1
        p.append((i - 1, j - 1))
    while i > 0 and j > 0:
        c = argm([paths[i - 1, j - 1],
                  paths[i - 1, j] + penalty,
                  paths[i, j - 1] + penalty])
        if c == 0:
            i, j = i - 1, j - 1
        elif c == 1:
            i = i - 1
        elif c == 2:
            j = j - 1
        p.append((i - 1, j - 1))
        if paths[i, j] == -1:
            # Igore -1 at begin of path
            break
    p.pop()
    p.reverse()
    return p


def best_path2(paths):
    """Compute the optimal path from the nxm warping paths matrix."""
    if np is None:
        raise util_numpy.NumpyException("Numpy needed for best_path2")
    m = paths
    path = []
    r, c = m.shape
    r -= 1
    c -= 1
    v = m[r, c]
    if v != -1:
        path.append((r - 1, c - 1))
    while r > 0 and c > 0:
        if v == -1:
            v = np.inf
        r_c, c_c = r, c
        if r >= 1 and c >= 1 and m[r - 1, c - 1] <= v:
            r_c, c_c, v = r - 1, c - 1, m[r - 1, c - 1]
        if r >= 1 and m[r - 1, c] <= v:
            r_c, c_c, v = r - 1, c, m[r - 1, c]
        if c >= 1 and m[r, c - 1] <= v:
            r_c, c_c, v = r, c - 1, m[r, c - 1]
        if v != -1:
            path.append((r_c - 1, c_c - 1))
        r, c = r_c, c_c
    path.pop()
    path.reverse()
    return path


def warping_path_args_to_c(s1, s2, **kwargs):
    s1 = util_numpy.verify_np_array(s1)
    s2 = util_numpy.verify_np_array(s2)
    _check_library(raise_exception=True)

    def get(key):
        value = kwargs.get(key, None)
        if value is None:
            return 0
        return value
    settings_kwargs = {key: get(key) for key in
                       ['window', 'max_dist', 'max_step', 'max_length_diff', 'penalty', 'psi']}
    return s1, s2, settings_kwargs
