# -*- coding: utf-8 -*-
"""Copyright 2015 Roger R Labbe Jr.

FilterPy library.
http://github.com/rlabbe/filterpy

Documentation at:
https://filterpy.readthedocs.org

Supporting book at:
https://github.com/rlabbe/Kalman-and-Bayesian-Filters-in-Python

This is licensed under an MIT license. See the readme.MD file
for more information.
"""


from __future__ import (absolute_import, division, print_function,
                        unicode_literals)

import numpy as np


class BatchUpdateResult(tuple):
    """Result returned by :func:`batch_update`.

    Attributes
    ----------

    posterior : ndarray
        Posterior probabilities. Rows without a feasible position contain
        NaN instead of a probability distribution.

    valid : ndarray, bool
        ``True`` for rows that form a normalized posterior and ``False``
        for rows whose prior and likelihood have no positive intersection.
    """

    __slots__ = ()

    def __new__(cls, posterior, valid):
        return tuple.__new__(cls, (posterior, valid))

    @property
    def posterior(self):
        return self[0]

    @property
    def valid(self):
        return self[1]

    @property
    def status(self):
        return np.where(self[1], 'valid', 'no_solution')


def normalize(pdf):
    """Normalize distribution `pdf` in-place so it sums to 1.0.

    Returns pdf for convienence, so you can write things like:

    >>> kernel = normalize(randn(7))

    Parameters
    ----------

    pdf : ndarray
        discrete distribution that needs to be converted to a pdf. Converted
        in-place, i.e., this is modified.

    Returns
    -------

    pdf : ndarray
        The converted pdf.
    """

    pdf /= sum(np.asarray(pdf, dtype=float))
    return pdf


def update(likelihood, prior):
    """ Computes the posterior of a discrete random variable given a
    discrete likelihood and prior. In a typical application the likelihood
    will be the likelihood of a measurement matching your current environment,
    and the prior comes from discrete_bayes.predict().

    Parameters
    ----------

    likelihood : ndarray, dtype=flaot
         array of likelihood values

    prior : ndarray, dtype=flaot
        prior pdf.

    Returns
    -------

    posterior : ndarray, dtype=float
        Returns array representing the posterior.


    Examples
    --------
    .. code-block:: Python

        # self driving car. Sensor returns values that can be equated to positions
        # on the road. A real likelihood compuation would be much more complicated
        # than this example.

        likelihood = np.ones(len(road))
        likelihood[road==z] *= scale_factor

        prior = predict(posterior, velocity, kernel)
        posterior = update(likelihood, prior)
    """

    posterior = prior * likelihood
    return normalize(posterior)


def batch_update(likelihood, prior, out=None):
    """Bayesian update for a batch of independent discrete variables.

    Each row is updated independently, so batching or reordering rows does
    not change any device's posterior. Rows whose evidence is zero return a
    row of NaN with ``valid[i] == False``; surrounding rows are still
    updated normally.

    Parameters
    ----------

    likelihood : array_like, shape (n_devices, n_positions)
        Non-negative, finite likelihood of each position for each device.

    prior : array_like, shape (n_devices, n_positions)
        Non-negative, finite prior probability of each position for each
        device. Strict zeros are supported in either array.

    out : ndarray, optional
        Float64 array into which posterior probabilities are written. It
        must not alias either input array.

    Returns
    -------

    result : BatchUpdateResult
        Named tuple of ``(posterior, valid)``. A posterior row contains
        NaN only when that device has no feasible position.
    """

    likelihood = np.asarray(likelihood)
    prior = np.asarray(prior)

    if likelihood.ndim != 2 or prior.ndim != 2:
        raise ValueError('likelihood and prior must be two-dimensional')
    if likelihood.shape != prior.shape:
        raise ValueError('likelihood and prior must have the same shape')

    n_devices, n_positions = likelihood.shape
    if out is None:
        posterior = np.empty((n_devices, n_positions), dtype=np.float64)
    else:
        posterior = np.asarray(out)
        if posterior.shape != likelihood.shape:
            raise ValueError('out has the wrong shape')
        if posterior.dtype != np.float64:
            raise ValueError('out must have a float64 dtype')
        if (np.shares_memory(posterior, likelihood) or
                np.shares_memory(posterior, prior)):
            raise ValueError('out must not alias likelihood or prior')

    np.multiply(likelihood, prior, out=posterior,
                dtype=np.float64, casting='unsafe')
    evidence = posterior.sum(axis=1)
    valid = evidence > 0.0
    evidence[~valid] = 1.0
    posterior /= evidence[:, np.newaxis]

    special_rows = np.flatnonzero(~valid)
    if special_rows.size:
        prior_special = prior[special_rows]
        likelihood_special = likelihood[special_rows]
        common = np.empty_like(prior_special, dtype=bool)
        np.greater(prior_special, 0.0, out=common)
        np.logical_and(common, likelihood_special > 0.0, out=common)
        has_common = common.any(axis=1)
        no_solution_rows = special_rows[~has_common]
        valid[no_solution_rows] = False
        posterior[no_solution_rows] = np.nan

        underflow_indices = np.flatnonzero(has_common)
        if underflow_indices.size:
            tiny_prior = prior_special[underflow_indices]
            tiny_likelihood = likelihood_special[underflow_indices]
            tiny_workspace = np.empty_like(prior_special, dtype=np.float64)
            tiny_workspace = tiny_workspace[:underflow_indices.size]

            with np.errstate(divide='ignore', invalid='ignore'):
                np.log(tiny_prior, out=tiny_workspace)
                np.log(tiny_likelihood, out=tiny_prior)
                np.add(tiny_workspace, tiny_prior, out=tiny_workspace)

            row_max = tiny_workspace.max(axis=1, keepdims=True)
            np.subtract(tiny_workspace, row_max, out=tiny_workspace)
            np.exp(tiny_workspace, out=tiny_workspace)
            row_sum = tiny_workspace.sum(axis=1, keepdims=True)
            np.divide(tiny_workspace, row_sum, out=tiny_workspace)
            recovered_rows = special_rows[underflow_indices]
            valid[recovered_rows] = True
            posterior[recovered_rows] = tiny_workspace

    return BatchUpdateResult(posterior, valid)


update_batch = batch_update


def predict(pdf, offset, kernel, mode='wrap', cval=0.):
    """ Performs the discrete Bayes filter prediction step, generating
    the prior.

    `pdf` is a discrete probability distribution expressing our initial
    belief.

    `offset` is an integer specifying how much we want to move to the right
    (negative values means move to the left)

    We assume there is some noise in that offset, which we express in `kernel`.
    For example, if offset=3 and kernel=[.1, .7., .2], that means we think
    there is a 70% chance of moving right by 3, a 10% chance of moving 2
    spaces, and a 20% chance of moving by 4.

    It returns the resulting distribution.

    If `mode='wrap'`, then the probability distribution is wrapped around
    the array.

    If `mode='constant'`, or any other value the pdf is shifted, with `cval`
    used to fill in missing elements.

    Examples
    --------
    .. code-block:: Python

        belief = [.05, .05, .05, .05, .55, .05, .05, .05, .05, .05]
        prior = predict(belief, offset=2, kernel=[.1, .8, .1])
    """

    if mode == 'wrap':
        from scipy.ndimage import convolve
        return convolve(np.roll(pdf, offset), kernel, mode='wrap')

    from scipy.ndimage import convolve, shift
    return convolve(shift(pdf, offset, cval=cval), kernel,
                    cval=cval, mode='constant')
