import numpy as np
import pandas as pd
from scipy.stats.distributions import chi2, norm

from statsmodels.graphics import utils
from statsmodels.tools.validation import string_like


def _calc_survfunc_right(time, status, weights=None, entry=None, compress=True,
                         retall=True):
    """
    Calculate the survival function and its standard error for a
    single group

    Parameters
    ----------
    time : array_like
        An array of times (censoring times or event times)
    status : array_like
        Status at the event time, status==1 is the 'event'
        (e.g., death, failure), meaning that the event occurs at the
        given value in `time`; status==0 indicates that censoring
        has occurred, meaning that the event occurs after the given
        value in `time`.
    weights : array_like, optional
        Optional frequency weights
    entry : array_like, optional
        An array of entry times for handling left truncation (the
        subject is not in the risk set on or before the entry time)
    compress : bool, optional
        If True, only times at which an event occurred are retained
        in the returned arrays.
    retall : bool, optional
        If True, all computed results (including the standard
        error) are returned.  If False, only `sp`, `utime`, `rtime`,
        `n`, and `d` are returned.

    Returns
    -------
    sp : ndarray
        The estimated survival probabilities
    se : ndarray
        The standard errors for the values in `sp`.  Only returned
        if `retall` is True.
    utime : ndarray
        The unique times at which the survival function is estimated
    rtime : ndarray
        The rank (0, 1, 2, ...) of each observed time among the
        unique times
    n : ndarray
        The size of the risk set just prior to each time in `utime`
    d : ndarray
        The number of events at each time in `utime`
    """

    # Convert the unique times to ranks (0, 1, 2, ...)
    if entry is None:
        utime, rtime = np.unique(time, return_inverse=True)
    else:
        tx = np.concatenate((time, entry))
        utime, rtime = np.unique(tx, return_inverse=True)
        rtime = rtime[0:len(time)]

    # Number of deaths at each unique time.
    ml = len(utime)
    if weights is None:
        d = np.bincount(rtime, weights=status, minlength=ml)
    else:
        d = np.bincount(rtime, weights=status*weights, minlength=ml)

    # Size of risk set just prior to each event time.
    if weights is None:
        n = np.bincount(rtime, minlength=ml)
    else:
        n = np.bincount(rtime, weights=weights, minlength=ml)
    if entry is not None:
        n = np.cumsum(n) - n
        rentry = np.searchsorted(utime, entry, side="left")
        if weights is None:
            n0 = np.bincount(rentry, minlength=ml)
        else:
            n0 = np.bincount(rentry, weights=weights, minlength=ml)
        n0 = np.cumsum(n0) - n0
        n = n0 - n
    else:
        n = np.cumsum(n[::-1])[::-1]

    # Only retain times where an event occurred.
    if compress:
        ii = np.flatnonzero(d > 0)
        d = d[ii]
        n = n[ii]
        utime = utime[ii]

    # The survival function probabilities.  Everyone at risk fails when n
    # equals d. With fractional weights and entry times n is a difference of
    # cumulative sums and equals d only up to rounding.
    sp = 1 - d / n.astype(np.float64)
    ii = (sp < 1e-16) | np.isclose(n, d, rtol=1e-12, atol=0)
    sp[ii] = 1e-16
    sp = np.log(sp)
    sp = np.cumsum(sp)
    sp = np.exp(sp)
    sp[ii] = 0

    if not retall:
        return sp, utime, rtime, n, d

    # Standard errors, Greenwood's formula.  With frequency weights n and d
    # are weighted counts, so integer weights give the standard errors of
    # the data with each row repeated by its weight.
    denom = n * (n - d)
    denom = np.clip(denom, 1e-12, np.inf)
    se = d / denom.astype(np.float64)
    se[ii | (n == 0)] = np.nan
    se = np.cumsum(se)
    se = np.sqrt(se)
    locs = np.isfinite(se) | (sp != 0)
    se[locs] *= sp[locs]
    se[~locs] = np.nan

    return sp, se, utime, rtime, n, d


def _compact_cause_codes(status):
    """Map observed positive event codes to compact curve indices.

    The original codes are returned in ascending order.  Compact indices
    are -1 for censored or otherwise non-positive status values.
    """
    status = np.asarray(status)
    codes, inverse = np.unique(status, return_inverse=True)
    observed = codes > 0
    cause_codes = codes[observed]

    code_to_cause = np.full(codes.shape, -1, dtype=np.intp)
    code_to_cause[observed] = np.arange(cause_codes.size, dtype=np.intp)
    cause_index = code_to_cause[inverse]
    return cause_codes, cause_index


def _calc_incidence_right(time, status, weights=None):
    """
    Calculate the cumulative incidence function and its standard error

    Parameters
    ----------
    time : array_like
        An array of times (censoring times or event times)
    status : array_like
        Event statuses at the observed times.  Zero indicates censoring;
        positive integer values identify competing causes.  Only the
        positive codes that occur are returned, in ascending order.
    weights : array_like, optional
        Optional frequency weights

    Returns
    -------
    ip : list of ndarray
        ip[k] contains the estimated cumulative incidence rates for
        cause_codes[k].
    se : list of ndarray or None
        The standard errors for the values in ip.  None if weights is
        provided.
    utime : ndarray
        The unique times at which the incidence rates are estimated
    cause_codes : ndarray
        The original positive event codes corresponding in order to ip
        and se.
    """

    time = np.asarray(time)
    status = np.asarray(status)
    cause_codes, cause_index = _compact_cause_codes(status)
    n_causes = cause_codes.size
    event_mask = cause_index >= 0

    # Calculate the all-cause survival function.
    all_cause_status = event_mask.astype(np.float64)
    sp, utime, rtime, n_risk, _ = _calc_survfunc_right(
        time, all_cause_status, weights, compress=False, retall=False
    )
    n_times = utime.size

    # Count all causes in one flattened bincount.  Sparse original codes are
    # never used as bin indices or as the number of returned curves.
    cause_bins = cause_index[event_mask] * n_times + rtime[event_mask]
    if weights is None:
        cause_counts = np.bincount(
            cause_bins, minlength=n_causes * n_times
        )
    else:
        weights = np.asarray(weights)
        cause_counts = np.bincount(
            cause_bins,
            weights=weights[event_mask],
            minlength=n_causes * n_times,
        )
    cause_counts = cause_counts.reshape(n_causes, n_times).astype(
        np.float64, copy=False
    )
    d = [cause_counts[k] for k in range(n_causes)]
    da = cause_counts.sum(axis=0)

    # The cumulative incidence function probabilities.
    sp0 = np.r_[1.0, sp[:-1]] / n_risk
    ip = [np.cumsum(sp0 * d[k]) for k in range(n_causes)]

    # The standard error of the cumulative incidence function.
    if weights is not None:
        return ip, None, utime, cause_codes

    # At a time when every member of the risk set fails, the Greenwood
    # total-event increment has a zero denominator.  Its endpoint term
    # cancels in the cumulative variance decomposition because the current
    # and accumulated CIF values are equal at that same time.  Use a finite
    # zero increment for that terminal self term rather than propagating NaN.
    total_ra = np.zeros(n_times, dtype=np.float64)
    has_remaining_risk = n_risk > da
    total_ra[has_remaining_risk] = da[has_remaining_risk] / (
        n_risk[has_remaining_risk]
        * (n_risk[has_remaining_risk] - da[has_remaining_risk])
    )
    se = []
    for k in range(n_causes):
        cif = ip[k]
        dk = d[k]
        v = cif**2 * np.cumsum(total_ra)
        v -= 2 * cif * np.cumsum(cif * total_ra)
        v += np.cumsum(cif**2 * total_ra)

        ra = (n_risk - dk) * dk / n_risk
        v += np.cumsum(sp0**2 * ra)

        ra = sp0 * dk / n_risk
        v -= 2 * cif * np.cumsum(ra)
        v += 2 * np.cumsum(cif * ra)

        se.append(np.sqrt(np.maximum(v, 0.0)))

    return ip, se, utime, cause_codes


def _checkargs(time, status, entry, freq_weights, exog):

    if len(time) != len(status):
        raise ValueError("time and status must have the same length")

    if entry is not None and (len(entry) != len(time)):
        msg = "entry times and event times must have the same length"
        raise ValueError(msg)

    if entry is not None and np.any(entry >= time):
        msg = "Entry times must not occur on or after event times"
        raise ValueError(msg)

    if freq_weights is not None and (len(freq_weights) != len(time)):
        raise ValueError("weights, time and status must have the same length")

    if exog is not None and (exog.shape[0] != len(time)):
        raise ValueError("the rows of exog should align with time")


class CumIncidenceRight:
    """
    Estimation and inference for a cumulative incidence function

    If J = 1, 2, ... indicates the event type, the cumulative
    incidence function for cause j is:

    I(t, j) = P(T <= t and J=j)

    Only right censoring is supported.  If frequency weights are provided,
    the point estimate is returned without a standard error.

    Parameters
    ----------
    time : array_like
        An array of times (censoring times or event times)
    status : array_like
        Event status at each time.  Zero indicates censoring.  Positive
        integer codes identify competing causes.  Only positive codes that
        occur are returned, in ascending order, and cause_codes preserves
        the original codes in the same order as the returned curves.  Sparse
        codes such as 1, 67, and 241 do not create additional zero curves.
    title : str, optional
        Optional title used for plots and summary output.
    freq_weights : array_like, optional
        Optional frequency weights
    exog : array_like, optional
        Optional, if present used to account for violation of
        independent censoring.
    bw_factor : float, optional
        Band-width multiplier for kernel-based estimation.  Only
        used if exog is provided.
    dimred : bool, optional
        If True, proportional hazards regression models are used to
        reduce exog to two columns by predicting overall events and
        censoring in two separate models.  If False, exog is used
        directly for calculating kernel weights without dimension
        reduction.

    Attributes
    ----------
    times : ndarray
        The distinct times at which the incidence rates are estimated
    cinc : list of ndarray
        cinc[k] contains the estimated cumulative incidence rates for
        cause_codes[k].
    cinc_se : list of ndarray or None
        The standard errors for the values in cinc.  Not available when
        exog and/or frequency weights are provided.
    cause_codes : ndarray
        The original positive event codes corresponding in order to
        cinc and cinc_se.  Only codes observed in status are included and
        they are sorted in ascending order.
    event_codes : ndarray
        An alias for cause_codes.

    Notes
    -----
    When exog is provided, a local estimate of the cumulative incidence
    rate around each point is provided, and these are averaged to
    produce an estimate of the marginal cumulative incidence
    functions.  The procedure is analogous to that described in Zeng
    (2004) for estimation of the marginal survival function.  The
    approach removes bias resulting from dependent censoring when the
    censoring becomes independent conditioned on the columns of exog.

    References
    ----------
    The Stata stcompet procedure:
        http://www.stata-journal.com/sjpdf.html?articlenum=st0059

    Dinse, G. E. and M. G. Larson. 1986. A note on semi-Markov models
    for partially censored data. Biometrika 73: 379-386.

    Marubini, E. and M. G. Valsecchi. 1995. Analysing Survival Data
    from Clinical Trials and Observational Studies. Chichester, UK:
    John Wiley & Sons.

    D. Zeng (2004).  Estimating marginal survival function by
    adjusting for dependent censoring using many covariates.  Annals
    of Statistics 32:4.
    https://arxiv.org/pdf/math/0409180.pdf

    .. versionchanged:: 0.16.0

       Sparse positive event codes are compacted to the codes that are
       actually observed instead of returning a curve for every integer
       through the largest code.  The original codes are available in
       cause_codes in curve order.  The cumulative incidence standard error
       is finite at the final time when the entire last risk set exits at
       the same time.
    """

    def __init__(
            self,
            time,
            status,
            title=None,
            freq_weights=None,
            exog=None,
            bw_factor=1.,
            dimred=True
    ):

        _checkargs(time, status, None, freq_weights, None)
        time = self.time = np.asarray(time)
        status = self.status = np.asarray(status)
        if freq_weights is not None:
            freq_weights = self.freq_weights = np.asarray(freq_weights)
        self.title = "" if not title else title

        if exog is not None:
            from ._kernel_estimates import _kernel_cumincidence
            exog = self.exog = np.asarray(exog)
            nobs = exog.shape[0]
            kw = nobs**(-1/3.0) * bw_factor

            def kfunc(x):
                return np.exp(-x ** 2 / kw ** 2).sum(1)

            x = _kernel_cumincidence(time, status, exog, kfunc, freq_weights,
                                     dimred)
            self.times = x[0]
            self.cinc = x[1]
            self.cinc_se = np.full_like(x[1], np.nan)
            self.cause_codes, _ = _compact_cause_codes(status)
            self.event_codes = self.cause_codes
            return

        x = _calc_incidence_right(time, status, freq_weights)
        self.cinc = x[0]
        self.cinc_se = x[1]
        self.times = x[2]
        self.cause_codes = x[3]
        self.event_codes = self.cause_codes


class SurvfuncRight:
    """
    Estimation and inference for a survival function

    The survival function S(t) = P(T > t) is the probability that an
    event time T is greater than t.

    This class currently only supports right censoring.

    Parameters
    ----------
    time : array_like
        An array of times (censoring times or event times)
    status : array_like
        Status at the event time, status==1 is the 'event'
        (e.g., death, failure), meaning that the event
        occurs at the given value in `time`; status==0
        indicates that censoring has occurred, meaning that
        the event occurs after the given value in `time`.
    entry : array_like, optional
        An array of entry times for handling left truncation (the
        subject is not in the risk set on or before the entry time)
    title : str, optional
        Optional title used for plots and summary output.
    freq_weights : array_like, optional
        Optional frequency weights
    exog : array_like, optional
        Optional, if present used to account for violation of
        independent censoring.
    bw_factor : float, optional
        Band-width multiplier for kernel-based estimation.  Only used
        if exog is provided.

    Attributes
    ----------
    surv_prob : ndarray
        The estimated value of the survivor function at each time
        point in `surv_times`.
    surv_prob_se : ndarray
        The standard errors for the values in `surv_prob`, from Greenwood's
        formula.  Not available if exog is provided.

        .. versionchanged:: 0.16.0

           With ``freq_weights``, Greenwood's formula is used with the
           weighted counts, as without weights.  Previously Tsiatis'
           standard error of the cumulative hazard, which is on the log
           scale, was returned.

           At a time when everyone at risk fails the standard error is NaN
           and the survival probability 0, also if rounding makes the
           weighted counts of the risk set and of the events differ
           (fractional weights with ``entry``).
    surv_times : ndarray
        The points where the survival function changes.
    n_risk : ndarray
        The number of subjects at risk just before each time value in
        `surv_times`.  Not available if exog is provided.
    n_events : ndarray
        The number of events (e.g., deaths) that occur at each point
        in `surv_times`.  Not available if exog is provided.

    Notes
    -----
    If exog is None, the standard Kaplan-Meier estimator is used.  If
    exog is not None, a local estimate of the marginal survival
    function around each point is constructed, and these are then
    averaged.  This procedure gives an estimate of the marginal
    survival function that accounts for dependent censoring as long as
    the censoring becomes independent when conditioning on the
    covariates in exog.  See Zeng et al. (2004) for details.

    References
    ----------
    D. Zeng (2004).  Estimating marginal survival function by
    adjusting for dependent censoring using many covariates.  Annals
    of Statistics 32:4.
    https://arxiv.org/pdf/math/0409180.pdf
    """

    def __init__(self, time, status, entry=None, title=None,
                 freq_weights=None, exog=None, bw_factor=1.):

        _checkargs(time, status, entry, freq_weights, exog)
        time = self.time = np.asarray(time)
        status = self.status = np.asarray(status)
        self.freq_weights = None
        if freq_weights is not None:
            freq_weights = self.freq_weights = np.asarray(freq_weights)

        if entry is not None:
            entry = self.entry = np.asarray(entry)

        self.title = "" if not title else title
        if exog is not None:
            if entry is not None:
                raise ValueError("exog and entry cannot both be present")
            from ._kernel_estimates import _kernel_survfunc
            exog = self.exog = np.asarray(exog)
            nobs = exog.shape[0]
            kw = nobs**(-1/3.0) * bw_factor

            def kfunc(x):
                return np.exp(-x ** 2 / kw ** 2).sum(1)

            x = _kernel_survfunc(time, status, exog, kfunc, freq_weights)
            self.surv_prob = x[0]
            self.surv_times = x[1]
            self.surv_prob_se = np.full(x[1].shape, np.nan)
            self.n_risk = np.full(x[1].shape, np.nan)
            self.n_events = np.full(x[1].shape, np.nan)

            return

        x = _calc_survfunc_right(time, status, weights=freq_weights,
                                 entry=entry)

        self.surv_prob = x[0]
        self.surv_prob_se = x[1]
        self.surv_times = x[2]
        self.n_risk = x[4]
        self.n_events = x[5]

    def plot(self, ax=None):
        """
        Plot the survival function

        Parameters
        ----------
        ax : AxesSubplot, optional
            An axes on which to draw the graph.  If None, new
            figure and axes objects are created.

        Returns
        -------
        Figure
            The figure on which the plot is drawn.

        Examples
        --------
        Change the line color:

        >>> import statsmodels.api as sm
        >>> data = sm.datasets.get_rdataset("flchain", "survival").data
        >>> df = data.loc[data.sex == "F", :]
        >>> sf = sm.SurvfuncRight(df["futime"], df["death"])
        >>> fig = sf.plot()
        >>> ax = fig.get_axes()[0]
        >>> li = ax.get_lines()
        >>> li[0].set_color('purple')
        >>> li[1].set_color('purple')

        Do not show the censoring points:

        >>> fig = sf.plot()
        >>> ax = fig.get_axes()[0]
        >>> li = ax.get_lines()
        >>> li[1].set_visible(False)
        """

        return plot_survfunc(self, ax)

    def quantile(self, p):
        """
        Estimated quantile of a survival distribution

        Parameters
        ----------
        p : float
            The probability point at which the quantile
            is determined.

        Returns
        -------
        float
            The estimated quantile.  It is nan if the survival function
            does not get below 1 - `p`.

        Notes
        -----
        The quantile is the first event time at which the estimated
        survival probability is less than 1 - `p`.  Values within an
        absolute tolerance of ``sqrt(eps)``, about 1.5e-8, of 1 - `p` are
        treated as equal to 1 - `p`.  If the estimated survival function
        equals 1 - `p` at an event time, for example 1/2 at the sixth of
        12 distinct uncensored event times for ``p=0.5``, that time is not
        the quantile and the next event time is returned.  R
        (``survival::quantile.survfit``) returns the midpoint of the two
        event times in this case.  For the uncensored times 1, ..., 12
        and ``p=0.5`` the median is 7 here and 6.5 in R.  The result is
        nan if the survival function never gets below 1 - `p`, for example
        if all observations after the last time at which the curve is above
        1 - `p` are censored.

        .. versionchanged:: 0.16.0

           Survival probabilities that equal 1 - `p` up to rounding error
           are treated as equal.  Previously the result could depend on the
           floating point rounding of the estimated survival probability.
        """

        # The survival probabilities are computed as exp(cumsum(log(...))),
        # so a value that is exactly 1 - p (e.g. a Kaplan-Meier value of 1/2)
        # may be stored slightly below it.  The tolerance makes the strict
        # inequality independent of that rounding; it is the default
        # tolerance of R's quantile.survfit.  The rounding error is about
        # 1e-15 (3e-15 for 1e5 observations) so the tolerance is much larger
        # and could hide a genuine deficit smaller than it.  In exact
        # arithmetic checks this occurred only with frequency weights that
        # sum to 1e8 or more.  R returns the midpoint of the two event times
        # at an exact tie, here the next event time is used.
        tol = np.sqrt(np.finfo(float).eps)
        ii = np.flatnonzero(self.surv_prob < 1 - p - tol)

        if len(ii) == 0:
            return np.nan

        return self.surv_times[ii[0]]

    def quantile_ci(self, p, alpha=0.05, method="cloglog"):
        """
        Returns a confidence interval for a survival quantile

        Parameters
        ----------
        p : float
            The probability point for which a confidence interval is
            determined.
        alpha : float, optional
            The confidence interval has nominal coverage probability
            1 - `alpha`.
        method : {"cloglog", "linear", "log", "logit", "asinsqrt"}, optional
            Function to use for g-transformation.

        Returns
        -------
        lb : float
            The lower confidence limit.
        ub : float
            The upper confidence limit.

        Notes
        -----
        The confidence interval is obtained by inverting Z-tests.  The
        limits of the confidence interval will always be observed
        event times.

        References
        ----------
        The method is based on the approach used in SAS, documented here:

          http://support.sas.com/documentation/cdl/en/statug/68162/HTML/default/viewer.htm#statug_lifetest_details03.htm
        """

        tr = norm.ppf(1 - alpha / 2)

        method = string_like(
            method,
            "method",
            options=("cloglog", "linear", "log", "logit", "asinsqrt"),
        )
        if method == "cloglog":

            def g(x):
                return np.log(-np.log(x))

            def gprime(x):
                return -1 / (x * np.log(x))
        elif method == "linear":

            def g(x):
                return x

            def gprime(x):
                return 1
        elif method == "log":
            g = np.log

            def gprime(x):
                return 1 / x
        elif method == "logit":

            def g(x):
                return np.log(x / (1 - x))

            def gprime(x):
                return 1 / (x * (1 - x))
        else:  # method == "asinsqrt"

            def g(x):
                return np.arcsin(np.sqrt(x))

            def gprime(x):
                return 1 / (2 * np.sqrt(x) * np.sqrt(1 - x))

        r = g(self.surv_prob) - g(1 - p)
        r /= (gprime(self.surv_prob) * self.surv_prob_se)

        ii = np.flatnonzero(np.abs(r) <= tr)
        if len(ii) == 0:
            return np.nan, np.nan

        lb = self.surv_times[ii[0]]

        if ii[-1] == len(self.surv_times) - 1:
            ub = np.inf
        else:
            ub = self.surv_times[ii[-1] + 1]

        return lb, ub

    def summary(self):
        """
        Return a summary of the estimated survival function

        The summary is a dataframe containing the unique event times,
        estimated survival function values, and related quantities.

        Returns
        -------
        DataFrame
            A dataframe containing the unique event times, estimated
            survival function values, and related quantities.
        """

        df = pd.DataFrame(index=self.surv_times)
        df.index.name = "Time"
        df["Surv prob"] = self.surv_prob
        df["Surv prob SE"] = self.surv_prob_se
        df["num at risk"] = self.n_risk
        df["num events"] = self.n_events

        return df

    def simultaneous_cb(self, alpha=0.05, method="hw", transform="log"):
        """
        Returns a simultaneous confidence band for the survival function

        Parameters
        ----------
        alpha : float, optional
            `1 - alpha` is the desired simultaneous coverage
            probability for the confidence region.  Currently alpha
            must be set to 0.05, giving 95% simultaneous intervals.
        method : {"hw"}, optional
            The method used to produce the simultaneous confidence
            band.  Only the Hall-Wellner (hw) method is currently
            implemented.
        transform : {"log", "arcsin"}, optional
            The transform used to produce the interval (note that
            the returned interval is on the survival probability
            scale regardless of which transform is used).

        Returns
        -------
        lcb : ndarray
            The lower confidence limits corresponding to the points
            in `surv_times`.
        ucb : ndarray
            The upper confidence limits corresponding to the points
            in `surv_times`.

        Notes
        -----
        The band follows Hall and Wellner (1980) and Klein and
        Moeschberger (2003), eqs. 4.4.4-4.4.5, with the total sample size
        ``n`` (the sum of ``freq_weights`` if given), the Greenwood
        variance and the critical value 1.3581.  It agrees with the
        Hall-Wellner helper functions of the R package ``km.ci`` at
        ``k = 1.3581``.  ``km.ci(..., method="loghall")`` uses a critical
        value that depends on the range of times covered by the band
        (1.3364 for the ``bmt`` ALL group), so its limits differ slightly.

        With left truncation (``entry`` is given), ``n`` is still the
        number of records (the sum of ``freq_weights`` if given), which
        includes subjects that enter after the early event times, and not
        the number at risk at any time.

        .. versionchanged:: 0.16.0

           The band uses the total sample size ``n`` instead of the number
           at risk at each time, and the Greenwood variance also when
           ``freq_weights`` are given. All limits change.
        """

        _ = string_like(method, "method", options=("hw",))

        if alpha != 0.05:
            raise ValueError("alpha must be set to 0.05")

        transform = string_like(transform, "transform", options=("log", "arcsin"))
        # Greenwood sum, (surv_prob_se / surv_prob)**2.
        n_risk = np.asarray(self.n_risk, dtype=np.float64)
        n_events = np.asarray(self.n_events, dtype=np.float64)
        with np.errstate(divide="ignore", invalid="ignore"):
            s2 = n_events / (n_risk * (n_risk - n_events))
        s2[(n_risk == n_events) | (n_risk == 0)] = np.nan
        s2 = np.cumsum(s2)
        # Hall and Wellner (1980); Klein and Moeschberger (2003), eqs.
        # 4.4.3-4.4.5: ``n`` is the total sample size, not the number at
        # risk at each time point.
        freq_weights = self.freq_weights
        if freq_weights is not None:
            nn = float(np.sum(freq_weights))
        else:
            nn = float(len(self.time))
        if transform == "log":
            denom = np.sqrt(nn) * np.log(self.surv_prob)
            theta = 1.3581 * (1 + nn * s2) / denom
            theta = np.exp(theta)
            lcb = self.surv_prob**(1/theta)
            ucb = self.surv_prob**theta
        else:  # transform == "arcsin"
            k = 1.3581
            k *= (1 + nn * s2) / (2 * np.sqrt(nn))
            k *= np.sqrt(self.surv_prob / (1 - self.surv_prob))
            f = np.arcsin(np.sqrt(self.surv_prob))
            v = np.clip(f - k, 0, np.inf)
            lcb = np.sin(v)**2
            v = np.clip(f + k, -np.inf, np.pi/2)
            ucb = np.sin(v)**2

        return lcb, ucb


def survdiff(time, status, group, weight_type=None, strata=None,
             entry=None, **kwargs):
    """
    Test for the equality of two survival distributions

    Parameters
    ----------
    time : array_like
        The event or censoring times.
    status : array_like
        The censoring status variable, status=1 indicates that the
        event occurred, status=0 indicates that the observation was
        censored.
    group : array_like
        Indicators of the two groups
    weight_type : str, optional
        The following weight types are implemented:

        - None (default) : logrank test
        - "fh" : Fleming-Harrington, weights by S^(fh_p), requires exponent
          fh_p to be provided as keyword argument; the weights are derived
          from S defined at the previous event time, and the first weight
          is always 1.
        - gb : Gehan-Breslow, weights by the number at risk
        - tw : Tarone-Ware, weights by the square root of the number at risk

    strata : array_like, optional
        Optional stratum indicators for a stratified test
    entry : array_like, optional
        Entry times to handle left truncation. The subject is not in
        the risk set on or before the entry time.

    Returns
    -------
    chisq : float
        The chi-square (1 degree of freedom) distributed test
        statistic value
    pvalue : float
        The p-value for the chi^2 test
    """

    time = np.asarray(time)
    status = np.asarray(status)
    group = np.asarray(group)

    gr = np.unique(group)

    if strata is None:
        obs, var = _survdiff(time, status, group, weight_type, gr,
                             entry, **kwargs)
    else:
        strata = np.asarray(strata)
        stu = np.unique(strata)
        obs, var = 0., 0.
        for st in stu:
            # could be more efficient?
            ii = (strata == st)
            obs1, var1 = _survdiff(time[ii], status[ii], group[ii],
                                   weight_type, gr, entry, **kwargs)
            obs += obs1
            var += var1

    chisq = obs.dot(np.linalg.solve(var, obs))  # (O - E).T * V^(-1) * (O - E)
    # 1 - chi2.cdf(chisq, df) loses the upper tail to cancellation
    pvalue = chi2.sf(chisq, len(gr)-1)

    return chisq, pvalue


def _survdiff(time, status, group, weight_type, gr, entry=None,
              **kwargs):
    # logrank test for one stratum
    # calculations based on https://web.stanford.edu/~lutian/coursepdf/unit6.pdf
    # formula for variance better to take from https://web.stanford.edu/~lutian/coursepdf/survweek3.pdf

    # Get the unique times.
    if entry is None:
        utimes, rtimes = np.unique(time, return_inverse=True)
    else:
        utimes, rtimes = np.unique(np.concatenate((time, entry)),
                                   return_inverse=True)
        rtimes = rtimes[0:len(time)]

    # Split entry times by group if present (should use pandas groupby)
    tse = [(gr_i, None) for gr_i in gr]
    if entry is not None:
        for k, _ in enumerate(gr):
            ii = (group == gr[k])
            entry1 = entry[ii]
            tse[k] = (gr[k], entry1)

    # Event count and risk set size at each time point, per group and overall.
    # TODO: should use Pandas groupby
    nrisk, obsv = [], []
    ml = len(utimes)
    for g, entry0 in tse:

        mk = (group == g)
        n = np.bincount(rtimes, weights=mk, minlength=ml)

        ob = np.bincount(rtimes, weights=status*mk, minlength=ml)
        obsv.append(ob)

        if entry is not None:
            n = np.cumsum(n) - n
            rentry = np.searchsorted(utimes, entry0, side="left")
            n0 = np.bincount(rentry, minlength=ml)
            n0 = np.cumsum(n0) - n0
            nr = n0 - n
        else:
            nr = np.cumsum(n[::-1])[::-1]

        nrisk.append(nr)

    obs = sum(obsv)
    nrisk_tot = sum(nrisk)
    ix = np.flatnonzero(nrisk_tot > 1)

    weights = None
    if weight_type is not None:
        weight_type = weight_type.lower()
        if weight_type == "gb":
            weights = nrisk_tot
        elif weight_type == "tw":
            weights = np.sqrt(nrisk_tot)
        elif weight_type == "fh":
            if "fh_p" not in kwargs:
                msg = "weight_type type 'fh' requires specification of fh_p"
                raise ValueError(msg)
            fh_p = kwargs["fh_p"]
            # Calculate the survivor function directly to avoid the
            # overhead of creating a SurvfuncRight object
            sp = 1 - obs / nrisk_tot.astype(np.float64)
            sp = np.log(sp)
            sp = np.cumsum(sp)
            sp = np.exp(sp)
            weights = sp**fh_p
            weights = np.roll(weights, 1)
            weights[0] = 1
        else:
            raise ValueError("weight_type not implemented")

    dfs = len(gr) - 1
    r = np.vstack(nrisk) / np.clip(nrisk_tot, 1e-10, np.inf)[None, :]  # each line is timeseries of r's. line per group

    # The variance of event counts in each group.
    groups_oe = []
    groups_var = []

    var_denom = nrisk_tot - 1
    var_denom = np.clip(var_denom, 1e-10, np.inf)

    # use the first group as a reference
    for g in range(1, dfs+1):
        # Difference between observed and  expected number of events in the group # g
        oe = obsv[g] - r[g]*obs

        # build one row of the dfs x dfs variance matrix
        var_tensor_part = r[1:, :].T * (np.eye(1, dfs, g-1).ravel() - r[g, :, None])  # r*(1 - r) in multidim
        var_scalar_part = obs * (nrisk_tot - obs) / var_denom
        var = var_tensor_part * var_scalar_part[:, None]

        if weights is not None:
            oe = weights * oe
            var = (weights**2)[:, None] * var

        # sum over times and store
        groups_oe.append(oe[ix].sum())
        groups_var.append(var[ix].sum(axis=0))

    obs_vec = np.hstack(groups_oe)
    var_mat = np.vstack(groups_var)

    return obs_vec, var_mat


def plot_survfunc(survfuncs, ax=None):
    """
    Plot one or more survivor functions

    Parameters
    ----------
    survfuncs : SurvfuncRight or list of SurvfuncRight
        A single SurvfuncRight object, or a list of SurvfuncRight
        objects that are plotted together.
    ax : AxesSubplot, optional
        An axes on which to draw the graph.  If None, new figure
        and axes objects are created.

    Returns
    -------
    Figure
        A figure instance on which the plot was drawn.

    Examples
    --------
    Add a legend:

    >>> import statsmodels.api as sm
    >>> from statsmodels.duration.survfunc import plot_survfunc
    >>> data = sm.datasets.get_rdataset("flchain", "survival").data
    >>> df = data.loc[data.sex == "F", :]
    >>> sf0 = sm.SurvfuncRight(df["futime"], df["death"])
    >>> sf1 = sm.SurvfuncRight(3.0 * df["futime"], df["death"])
    >>> fig = plot_survfunc([sf0, sf1])
    >>> ax = fig.get_axes()[0]
    >>> ax.set_position([0.1, 0.1, 0.64, 0.8])
    >>> ha, lb = ax.get_legend_handles_labels()
    >>> leg = fig.legend((ha[0], ha[1]), (lb[0], lb[1]), loc='center right')

    Change the line colors:

    >>> fig = plot_survfunc([sf0, sf1])
    >>> ax = fig.get_axes()[0]
    >>> ax.set_position([0.1, 0.1, 0.64, 0.8])
    >>> ha, lb = ax.get_legend_handles_labels()
    >>> ha[0].set_color('purple')
    >>> ha[1].set_color('orange')
    """

    fig, ax = utils.create_mpl_ax(ax)

    # If we have only a single survival function to plot, put it into
    # a list.
    try:
        assert type(survfuncs[0]) is SurvfuncRight
    except TypeError:
        survfuncs = [survfuncs]

    for gx, sf in enumerate(survfuncs):

        # The estimated survival function does not include a point at
        # time 0, include it here for plotting.
        surv_times = np.concatenate(([0], sf.surv_times))
        surv_prob = np.concatenate(([1], sf.surv_prob))

        # If the final times are censoring times they are not included
        # in the survival function so we add them here
        mxt = max(sf.time)
        if mxt > surv_times[-1]:
            surv_times = np.concatenate((surv_times, [mxt]))
            surv_prob = np.concatenate((surv_prob, [surv_prob[-1]]))

        label = getattr(sf, "title", f"Group {gx + 1:d}")

        li, = ax.step(surv_times, surv_prob, "-", label=label, lw=2,
                      where="post")

        # Plot the censored points.
        ii = np.flatnonzero(np.logical_not(sf.status))
        ti = np.unique(sf.time[ii])
        jj = np.searchsorted(surv_times, ti) - 1
        sp = surv_prob[jj]
        ax.plot(ti, sp, "+", ms=12, color=li.get_color(),
                label=label + " points")

    ax.set_ylim(0, 1.01)

    return fig
