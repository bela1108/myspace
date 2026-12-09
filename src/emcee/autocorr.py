# -*- coding: utf-8 -*-

import logging

import numpy as np

__all__ = [
    "function_1d",
    "integrated_time",
    "diagnose_integrated_time",
    "AutocorrMonitor",
    "ChainDiagnostics",
    "AutocorrDiagnostics",
    "AutocorrError",
]

logger = logging.getLogger(__name__)

CHAIN_HEALTHY = "healthy"
CHAIN_UNMIXED = "unmixed"
CHAIN_STALLED = "stalled"
CHAIN_INVALID = "invalid"


def next_pow_two(n):
    """Returns the next power of two greater than or equal to `n`"""
    i = 1
    while i < n:
        i = i << 1
    return i


def function_1d(x):
    """Estimate the normalized autocorrelation function of a 1-D series

    Args:
        x: The series as a 1-D numpy array.

    Returns:
        array: The autocorrelation function of the time series.

    """
    x = np.atleast_1d(x)
    if len(x.shape) != 1:
        raise ValueError("invalid dimensions for 1D autocorrelation function")
    n = next_pow_two(len(x))

    # Compute the FFT and then (from that) the auto-correlation function
    f = np.fft.fft(x - np.mean(x), n=2 * n)
    acf = np.fft.ifft(f * np.conjugate(f))[: len(x)].real
    if acf[0] == 0.0:
        return np.full_like(acf, np.nan)
    acf /= acf[0]
    return acf


def auto_window(taus, c):
    m = np.arange(len(taus)) < c * taus
    if np.any(m):
        return np.argmin(m)
    return len(taus) - 1


def _as_3d(x, has_walkers=True):
    x = np.atleast_1d(x)
    if len(x.shape) == 1:
        x = x[:, np.newaxis, np.newaxis]
    elif len(x.shape) == 2:
        if not has_walkers:
            x = x[:, np.newaxis, :]
        else:
            x = x[:, :, np.newaxis]
    if len(x.shape) != 3:
        raise ValueError("invalid dimensions")
    return x


def _is_constant(x):
    return np.all(np.isfinite(x)) and np.ptp(x) == 0.0


def _chain_diagnostic(x, c, tol):
    n_t = len(x)
    if not np.all(np.isfinite(x)):
        return ChainDiagnostics(
            CHAIN_INVALID, np.nan, 0.0, n_t - 1, True,
            "chain contains non-finite values",
        )

    if _is_constant(x):
        return ChainDiagnostics(
            CHAIN_STALLED, np.nan, 0.0, n_t - 1, True,
            "chain has no variance in the diagnostic window",
        )

    acf = function_1d(x)
    taus = 2.0 * np.cumsum(acf) - 1.0
    window = auto_window(taus, c)
    tau = taus[window]
    low_confidence = not np.isfinite(tau) or tol * tau > n_t
    if not np.isfinite(tau) or tau <= 0.0:
        return ChainDiagnostics(
            CHAIN_INVALID, np.nan, 0.0, window, True,
            "autocorrelation time estimate is not finite",
        )

    status = CHAIN_UNMIXED if low_confidence else CHAIN_HEALTHY
    message = (
        "chain is shorter than {0} autocorrelation times".format(tol)
        if low_confidence
        else ""
    )
    return ChainDiagnostics(
        status, tau, n_t / tau, window, low_confidence, message
    )


def _diagnose_window(x, c=5, tol=50):
    n_t, n_w, n_d = x.shape
    chain_status = np.empty((n_w, n_d), dtype=object)
    chain_tau = np.full((n_w, n_d), np.nan)
    chain_ess = np.zeros((n_w, n_d))
    chain_window = np.empty((n_w, n_d), dtype=int)
    chain_low_confidence = np.zeros((n_w, n_d), dtype=bool)
    tau = np.full(n_d, np.nan)
    ess = np.zeros(n_d)
    windows = np.full(n_d, n_t - 1, dtype=int)
    healthy_count = np.zeros(n_d, dtype=int)
    messages = []

    for d in range(n_d):
        acf = np.zeros(n_t)
        for k in range(n_w):
            diagnostic = _chain_diagnostic(x[:, k, d], c, tol)
            if diagnostic.message and diagnostic.status != CHAIN_HEALTHY:
                messages.append(
                    "walker {0}, parameter {1}: {2}".format(
                        k, d, diagnostic.message
                    )
                )

            chain_status[k, d] = diagnostic.status
            chain_tau[k, d] = diagnostic.tau
            chain_ess[k, d] = diagnostic.effective_sample_size
            chain_window[k, d] = diagnostic.window
            chain_low_confidence[k, d] = diagnostic.low_confidence

        healthy = np.flatnonzero(chain_status[:, d] == CHAIN_HEALTHY)
        healthy_count[d] = len(healthy)
        for k in healthy:
            acf += function_1d(x[:, k, d])

        if healthy_count[d] > 0:
            acf /= healthy_count[d]
            taus = 2.0 * np.cumsum(acf) - 1.0
            windows[d] = auto_window(taus, c)
            tau[d] = taus[windows[d]]
            if not np.isfinite(tau[d]) or tau[d] <= 0.0:
                tau[d] = np.nan
            else:
                ess[d] = n_t * healthy_count[d] / tau[d]

    low_confidence = np.zeros(n_d, dtype=bool)
    for d in range(n_d):
        low_confidence[d] = (
            healthy_count[d] == 0
            or np.any(chain_low_confidence[:, d])
            or not np.isfinite(tau[d])
            or tol * tau[d] > n_t
        )

    return AutocorrDiagnostics(
        tau,
        ess,
        windows,
        chain_status,
        chain_tau,
        chain_ess,
        chain_window,
        chain_low_confidence,
        healthy_count,
        low_confidence,
        messages,
    )


def diagnose_integrated_time(
    x, c=5, tol=50, window=300, has_walkers=True
):
    """Diagnose walker mixing and estimate autocorrelation time per parameter.

    Stuck, invalid, and insufficiently mixed walkers are reported separately
    instead of letting their non-finite autocorrelation functions contaminate
    the estimates from healthy walkers. Only the most recent ``window``
    samples are consumed.

    Args:
        x (numpy.ndarray): The time series, using the same dimensions as
            :func:`integrated_time`.
        c (Optional[float]): The step size for the window search.
        tol (Optional[float]): The minimum number of autocorrelation times
            needed for a high-confidence estimate.
        window (Optional[int]): The maximum number of recent samples to use.
        has_walkers (Optional[bool]): Whether a 2-dimensional input's last
            axis represents walkers or parameters.

    Returns:
        AutocorrDiagnostics: Per-parameter and per-walker diagnostic results.

    """
    x = _as_3d(x, has_walkers=has_walkers)
    window = int(window)
    if window <= 0:
        raise ValueError("window must be positive")
    return _diagnose_window(x[-window:], c, tol)


class ChainDiagnostics(object):
    """Diagnostic information for a single walker and parameter."""

    def __init__(
        self,
        status,
        tau,
        effective_sample_size,
        window,
        low_confidence,
        message,
    ):
        self.status = status
        self.tau = tau
        self.effective_sample_size = effective_sample_size
        self.window = window
        self.low_confidence = low_confidence
        self.message = message

    def __repr__(self):
        return "ChainDiagnostics(status={0!r}, tau={1!r})".format(
            self.status, self.tau
        )

    @property
    def ess(self):
        return self.effective_sample_size


class AutocorrDiagnostics(object):
    """Autocorrelation diagnostics for a window of walker samples."""

    def __init__(
        self, tau, effective_sample_size, windows, chain_status,
        chain_tau, chain_effective_sample_size, chain_windows,
        chain_low_confidence, healthy_walkers, low_confidence, messages,
    ):
        self.tau = tau
        self.effective_sample_size = effective_sample_size
        self.windows = windows
        self.chain_status = chain_status
        self.chain_tau = chain_tau
        self.chain_effective_sample_size = chain_effective_sample_size
        self.chain_windows = chain_windows
        self.chain_low_confidence = chain_low_confidence
        self.healthy_walkers = healthy_walkers
        self.low_confidence = low_confidence
        self.messages = messages

    @property
    def healthy_chains(self):
        return self.chain_status == CHAIN_HEALTHY

    @property
    def stalled_chains(self):
        return self.chain_status == CHAIN_STALLED

    @property
    def stuck_chains(self):
        return self.stalled_chains

    @property
    def unmixed_chains(self):
        return self.chain_status == CHAIN_UNMIXED

    @property
    def invalid_chains(self):
        return self.chain_status == CHAIN_INVALID

    @property
    def ess(self):
        return self.effective_sample_size

    def __repr__(self):
        return (
            "AutocorrDiagnostics(low_confidence={0!r}, stalled={1})"
            .format(self.low_confidence, np.sum(self.stalled_chains))
        )


class AutocorrMonitor(object):
    """Streaming autocorrelation diagnostics with a bounded sample window."""

    def __init__(self, c=5, tol=50, window=300, has_walkers=True):
        window = int(window)
        if window <= 0:
            raise ValueError("window must be positive")
        self.c = c
        self.tol = tol
        self.window_size = window
        self.has_walkers = has_walkers
        self._buffer = None
        self._shape = None
        self.iteration = 0

    def update(self, x):
        """Append a contiguous continuation of the same chains."""
        x = _as_3d(x, has_walkers=self.has_walkers)
        _, n_w, n_d = x.shape
        shape = (n_w, n_d)
        if self._buffer is None:
            self._shape = shape
            self._buffer = np.zeros(
                (self.window_size, n_w, n_d), dtype=x.dtype
            )
        elif shape != self._shape:
            raise ValueError("chain shape changed between updates")

        n_t = x.shape[0]
        if n_t >= self.window_size:
            self._buffer[:] = x[-self.window_size:]
        else:
            self._buffer[:-n_t] = self._buffer[n_t:]
            self._buffer[-n_t:] = x
        self.iteration += n_t
        return self

    def diagnose(self):
        """Return diagnostics for the samples currently retained."""
        if self._buffer is None or self.iteration == 0:
            raise RuntimeError("no samples have been observed")
        n_t = min(self.iteration, self.window_size)
        return _diagnose_window(self._buffer[:n_t], self.c, self.tol)

    def reset(self):
        """Restart monitoring; ordinary batch updates do not reset state."""
        self._buffer = None
        self._shape = None
        self.iteration = 0
        return self


def integrated_time(x, c=5, tol=50, quiet=False, has_walkers=True):
    """Estimate the integrated autocorrelation time of a time series.

    This estimate uses the iterative procedure described on page 16 of
    `Sokal's notes <https://www.semanticscholar.org/paper/Monte-Carlo-Methods-in-Statistical-Mechanics%3A-and-Sokal/0bfe9e3db30605fe2d4d26e1a288a5e2997e7225>`_ to
    determine a reasonable window size.

    Args:
        x (numpy.ndarray): The time series. If 2-dimensional, the array
            dimesions are interpreted as ``(n_step, n_walker)`` unless
            ``has_walkers==False``, in which case they are interpreted as
            ``(n_step, n_param)``. If 3-dimensional, the dimensions are
            interperted as ``(n_step, n_walker, n_param)``.
        c (Optional[float]): The step size for the window search. (default:
            ``5``)
        tol (Optional[float]): The minimum number of autocorrelation times
            needed to trust the estimate. (default: ``50``)
        quiet (Optional[bool]): This argument controls the behavior when the
            chain is too short. If ``True``, give a warning instead of raising
            an :class:`AutocorrError`. (default: ``False``)
        has_walkers (Optional[bool]): Whether the last axis should be
            interpreted as walkers or parameters if ``x`` has 2 dimensions.
            (default: ``True``)

    Returns:
        float or array: An estimate of the integrated autocorrelation time of
            the time series ``x``. Constant or non-finite walker series are
            excluded and reported through the convergence warning or error.

    Raises
        AutocorrError: If the autocorrelation time can't be reliably estimated
            from the chain and ``quiet`` is ``False``. This normally means
            that the chain is too short.

    """
    x = _as_3d(x, has_walkers=has_walkers)

    n_t, n_w, n_d = x.shape
    tau_est = np.empty(n_d)
    windows = np.empty(n_d, dtype=int)
    flag = np.zeros(n_d, dtype=bool)

    # Loop over parameters
    for d in range(n_d):
        f = np.zeros(n_t)
        n_valid = 0
        for k in range(n_w):
            series = x[:, k, d]
            if not np.all(np.isfinite(series)) or _is_constant(series):
                continue
            f += function_1d(series)
            n_valid += 1
        if n_valid == 0:
            tau_est[d] = np.nan
            windows[d] = n_t - 1
            flag[d] = True
            continue
        f /= n_valid
        taus = 2.0 * np.cumsum(f) - 1.0
        windows[d] = auto_window(taus, c)
        tau_est[d] = taus[windows[d]]
        flag[d] = (
            not np.isfinite(tau_est[d]) or tol * tau_est[d] > n_t
        )

    # Check convergence
    flag = np.logical_or(flag, ~np.isfinite(tau_est))

    # Warn or raise in the case of non-convergence
    if np.any(flag):
        msg = (
            "The chain is shorter than {0} times the integrated "
            "autocorrelation time for {1} parameter(s). Use this estimate "
            "with caution and run a longer chain!\n"
        ).format(tol, np.sum(flag))
        msg += "N/{0} = {1:.0f};\ntau: {2}".format(tol, n_t / tol, tau_est)
        if not quiet:
            raise AutocorrError(tau_est, msg)
        logger.warning(msg)

    return tau_est


class AutocorrError(Exception):
    """Raised if the chain is too short to estimate an autocorrelation time.

    The current estimate of the autocorrelation time can be accessed via the
    ``tau`` attribute of this exception.

    """

    def __init__(self, tau, *args, **kwargs):
        self.tau = tau
        super(AutocorrError, self).__init__(*args, **kwargs)
