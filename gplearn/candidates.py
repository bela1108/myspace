"""Batch scoring and ranking of regression candidate predictions.

The functions in this module evaluate a matrix of candidate predictions against
one target vector. They keep the sample validity mask, sample weights and
candidate identifiers fixed, so that scores and ranks do not depend on input
units or on the order in which samples are supplied.
"""

# License: BSD 3 clause

from dataclasses import dataclass

import numpy as np
from scipy.stats import rankdata

__all__ = ['CandidateAccumulator', 'CandidateRanking', 'rank_candidates']

STATUS_OK = 'ok'
STATUS_NO_VALID_SAMPLES = 'no_valid_samples'
STATUS_CONSTANT_TARGET = 'constant_target'
STATUS_CONSTANT_PREDICTION = 'constant_prediction'
STATUS_NONFINITE_PREDICTION = 'nonfinite_prediction'
STATUS_UNDEFINED = 'undefined'


@dataclass(frozen=True)
class CandidateRanking:
    """Scores and ranks for a batch of candidate predictions.

    Attributes
    ----------
    candidate_ids : ndarray
        The identifier supplied for each candidate column.

    scores : ndarray
        Ranking score for each candidate. By default this is the absolute
        correlation, matching :mod:`gplearn.fitness`. It is ``nan`` for
        candidates whose status is not ``'ok'``.

    signed_scores : ndarray
        The signed correlation, or ``nan`` when it is undefined.

    ranks : ndarray
        One-based ranks, with the best candidate ranked first. Candidates
        with a non-``'ok'`` status receive rank zero.

    statuses : ndarray
        One status string per candidate. ``'constant_target'`` and
        ``'constant_prediction'`` identify cases with no discriminative
        variance instead of silently treating them as a zero score.

    order : ndarray
        Candidate positions in best-first order. Non-``'ok'`` candidates are
        placed after ranked candidates in their original order.
    """

    candidate_ids: np.ndarray
    scores: np.ndarray
    signed_scores: np.ndarray
    ranks: np.ndarray
    statuses: np.ndarray
    order: np.ndarray

    @property
    def valid(self):
        """Boolean mask of candidates with a discriminative correlation."""
        return self.statuses == STATUS_OK

    @property
    def ordered_candidate_ids(self):
        """Candidate identifiers in best-first order."""
        return self.candidate_ids[self.order]

    def as_dict(self):
        """Return the result as a dictionary of arrays."""
        return {
            'candidate_ids': self.candidate_ids,
            'scores': self.scores,
            'signed_scores': self.signed_scores,
            'ranks': self.ranks,
            'statuses': self.statuses,
            'order': self.order,
        }


class _PearsonState(object):
    """Mergeable weighted moments in independently normalised coordinates."""

    def __init__(self, n_candidates):
        self.n_candidates = n_candidates
        self.weight_scale = 0.
        self.weight_sum = 0.
        self.mean_y = 0.
        self.m2_y = 0.
        self.scale_y = 1.
        self.anchor_y = 0.
        self.mean_x = np.zeros(n_candidates)
        self.m2_x = np.zeros(n_candidates)
        self.c_xy = np.zeros(n_candidates)
        self.scale_x = np.ones(n_candidates)
        self.anchor_x = np.zeros(n_candidates)

    def update(self, y, predictions, weights):
        if y.size == 0:
            return self

        weight_scale = np.max(weights)
        weights = weights / weight_scale
        weight_sum = np.sum(weights)

        y_scale = np.max(np.abs(y))
        if y_scale == 0:
            y_scale = 1.
        x_scale = np.max(np.abs(predictions), axis=0)
        x_scale = np.where(x_scale == 0, 1., x_scale)

        anchor_y = y[0]
        y = y / y_scale - anchor_y / y_scale
        anchor_x = predictions[0].copy()
        predictions = predictions / x_scale - anchor_x / x_scale

        mean_y = np.dot(weights, y) / weight_sum
        mean_x = np.dot(weights, predictions) / weight_sum
        y -= mean_y
        predictions -= mean_x

        m2_y = np.dot(weights, y * y)
        m2_x = np.einsum('ij,ij,i->j', predictions, predictions, weights,
                         optimize=True)
        predictions *= weights[:, None]
        c_xy = np.dot(y, predictions)

        chunk = _PearsonState(self.n_candidates)
        chunk.weight_scale = weight_scale
        chunk.weight_sum = weight_sum
        chunk.mean_y = mean_y
        chunk.m2_y = m2_y
        chunk.scale_y = y_scale
        chunk.anchor_y = anchor_y
        chunk.mean_x = mean_x
        chunk.m2_x = m2_x
        chunk.c_xy = c_xy
        chunk.scale_x = x_scale
        chunk.anchor_x = anchor_x
        return self._merge(chunk)

    def _merge(self, other):
        if self.weight_sum == 0:
            return other
        if other.weight_sum == 0:
            return self

        weight_scale = max(self.weight_scale, other.weight_scale)
        factor_self = self.weight_scale / weight_scale
        factor_other = other.weight_scale / weight_scale
        weight_self = self.weight_sum * factor_self
        weight_other = other.weight_sum * factor_other
        weight_sum = weight_self + weight_other

        scale_y = max(self.scale_y, other.scale_y)
        scale_x = np.maximum(self.scale_x, other.scale_x)
        if weight_self >= weight_other:
            anchor_y = self.anchor_y
            anchor_x = self.anchor_x.copy()
        else:
            anchor_y = other.anchor_y
            anchor_x = other.anchor_x.copy()

        mean_y_self = (self.mean_y * self.scale_y +
                       self.anchor_y - anchor_y) / scale_y
        mean_y_other = (other.mean_y * other.scale_y +
                        other.anchor_y - anchor_y) / scale_y
        mean_x_self = (self.mean_x * self.scale_x +
                       self.anchor_x - anchor_x) / scale_x
        mean_x_other = (other.mean_x * other.scale_x +
                        other.anchor_x - anchor_x) / scale_x
        delta_y = mean_y_other - mean_y_self
        delta_x = mean_x_other - mean_x_self

        merged = _PearsonState(self.n_candidates)
        merged.weight_scale = weight_scale
        merged.weight_sum = weight_sum
        merged.mean_y = mean_y_self + delta_y * weight_other / weight_sum
        merged.mean_x = mean_x_self + delta_x * weight_other / weight_sum
        merged.m2_y = (self.m2_y * factor_self * (self.scale_y / scale_y) ** 2 +
                       other.m2_y * factor_other *
                       (other.scale_y / scale_y) ** 2 +
                       delta_y ** 2 * weight_self * weight_other / weight_sum)
        merged.m2_x = (self.m2_x * factor_self * (self.scale_x / scale_x) ** 2 +
                       other.m2_x * factor_other *
                       (other.scale_x / scale_x) ** 2 +
                       delta_x ** 2 * weight_self * weight_other / weight_sum)
        merged.c_xy = (self.c_xy * factor_self *
                       (self.scale_x / scale_x) *
                       (self.scale_y / scale_y) +
                       other.c_xy * factor_other *
                       (other.scale_x / scale_x) *
                       (other.scale_y / scale_y) +
                       delta_x * delta_y * weight_self * weight_other /
                       weight_sum)
        merged.scale_y = scale_y
        merged.scale_x = scale_x
        merged.anchor_y = anchor_y
        merged.anchor_x = anchor_x
        return merged


class CandidateAccumulator(object):
    """Accumulate candidate scores over one or more validation chunks.

    ``update`` consumes a chunk and ``merge`` combines two accumulators. The
    final scores and ranks are the same, up to floating point round-off, as if
    all chunks had been scored in one call.

    Parameters
    ----------
    n_candidates : int, optional
        Number of candidate columns. It may be inferred from the first chunk.

    candidate_ids : sequence, optional
        Stable identifiers for the candidates. Defaults to column positions.

    metric : {'pearson', 'spearman'}, optional (default='pearson')
        Correlation metric to accumulate.

    absolute : bool, optional (default=True)
        Rank by the absolute correlation. Set to ``False`` to rank by signed
        correlation.
    """

    def __init__(self, n_candidates=None, *, candidate_ids=None,
                 metric='pearson', absolute=True):
        if metric not in ('pearson', 'spearman'):
            raise ValueError("metric must be 'pearson' or 'spearman', got %r"
                             % (metric,))
        if not isinstance(absolute, bool):
            raise ValueError('absolute must be bool, got %s' %
                             type(absolute))
        self.metric = metric
        self.absolute = absolute
        self.n_candidates = _check_n_candidates(n_candidates)
        self.candidate_ids = _check_candidate_ids(candidate_ids,
                                                  self.n_candidates)
        self._state = None
        self._chunks = []
        self._invalid = np.zeros(self.n_candidates or 0, dtype=bool)

    def update(self, y_true, y_pred, *, sample_weight=None, valid_mask=None):
        """Add a validation chunk and return ``self``."""
        y_true, y_pred, weights, valid_mask = _check_inputs(
            y_true, y_pred, sample_weight, valid_mask,
            n_candidates=self.n_candidates)

        if self.n_candidates is None:
            self.n_candidates = y_pred.shape[1]
            self.candidate_ids = _check_candidate_ids(None,
                                                      self.n_candidates)
            self._invalid = np.zeros(self.n_candidates, dtype=bool)
        elif y_pred.shape[1] != self.n_candidates:
            raise ValueError('y_pred has %d candidates, expected %d.' %
                             (y_pred.shape[1], self.n_candidates))

        valid = valid_mask & np.isfinite(y_true) & np.isfinite(weights)
        valid &= weights > 0
        if not np.any(valid):
            return self

        y_chunk = y_true[valid]
        pred_chunk = y_pred[valid]
        weight_chunk = weights[valid]
        finite = np.all(np.isfinite(pred_chunk), axis=0)
        self._invalid |= ~finite
        if not np.all(finite):
            pred_chunk = np.where(np.isfinite(pred_chunk), pred_chunk, 0.)

        if self.metric == 'spearman':
            self._chunks.append((y_chunk, pred_chunk, weight_chunk))
            return self

        if self._state is None:
            self._state = _PearsonState(self.n_candidates)
        self._state = self._state.update(y_chunk, pred_chunk, weight_chunk)
        return self

    def merge(self, other):
        """Merge another accumulator into this one and return ``self``."""
        if not isinstance(other, CandidateAccumulator):
            raise TypeError('other must be a CandidateAccumulator.')
        if self.metric != other.metric:
            raise ValueError('Cannot merge accumulators with different metrics.')
        if self.absolute != other.absolute:
            raise ValueError('Cannot merge accumulators with different '
                             'absolute settings.')
        if (self.n_candidates is not None and other.n_candidates is not None and
                self.n_candidates != other.n_candidates):
            raise ValueError('Cannot merge accumulators with different '
                             'candidate counts.')
        if (self.candidate_ids is not None and other.candidate_ids is not None
                and not np.array_equal(self.candidate_ids,
                                       other.candidate_ids)):
            raise ValueError('Cannot merge accumulators with different '
                             'candidate IDs.')

        if self.n_candidates is None:
            self.n_candidates = other.n_candidates
            self.candidate_ids = other.candidate_ids
            self._invalid = other._invalid.copy()
        else:
            self._invalid |= other._invalid[:self.n_candidates]

        if self.metric == 'spearman':
            self._chunks.extend(other._chunks)
        elif other._state is not None:
            if self._state is None:
                self._state = other._state
            else:
                self._state = self._state._merge(other._state)
        return self

    def finalize(self):
        """Return a :class:`CandidateRanking` for the accumulated chunks."""
        if self.n_candidates is None:
            raise ValueError('No validation data has been supplied.')

        if self.metric == 'spearman':
            state = self._spearman_state()
        else:
            state = self._state
        return _finalize(state, self.candidate_ids, self._invalid,
                         self.absolute)

    def _spearman_state(self):
        if not self._chunks:
            return None
        y_true = np.concatenate([chunk[0] for chunk in self._chunks])
        y_pred = np.concatenate([chunk[1] for chunk in self._chunks], axis=0)
        weights = np.concatenate([chunk[2] for chunk in self._chunks])
        ranked_pred = rankdata(y_pred, axis=0)
        ranked_y = rankdata(y_true)
        state = _PearsonState(self.n_candidates)
        return state.update(ranked_y, ranked_pred, weights)


def rank_candidates(y_true, y_pred, *, candidate_ids=None, sample_weight=None,
                    valid_mask=None, metric='pearson', chunk_size=None,
                    absolute=True):
    """Score and rank a batch of regression candidate predictions.

    Parameters
    ----------
    y_true : array-like of shape (n_samples,)
        Validation target.

    y_pred : array-like of shape (n_samples, n_candidates) or (n_samples,)
        Candidate predictions. A one-dimensional input is treated as one
        candidate.

    candidate_ids : sequence of length n_candidates, optional
        Stable candidate identifiers. They are preserved in the result and in
        a split/merge workflow.

    sample_weight : array-like of shape (n_samples,), optional
        Non-negative sample weights. Zero-weight samples are excluded.

    valid_mask : array-like of bool of shape (n_samples,), optional
        Fixed sample validity mask. Samples outside the mask are ignored for
        every candidate.

    metric : {'pearson', 'spearman'}, optional (default='pearson')
        Correlation metric. Both are invariant to positive rescaling and to
        translation of the predictions.

    chunk_size : int, optional
        Split the samples into chunks internally. The accumulated result is
        equivalent to scoring the complete validation set at once.

    absolute : bool, optional (default=True)
        Rank by absolute correlation. Set to ``False`` to rank by signed
        correlation.

    Returns
    -------
    ranking : CandidateRanking
    """
    y_true, y_pred, weights, valid_mask = _check_inputs(
        y_true, y_pred, sample_weight, valid_mask)
    n_candidates = y_pred.shape[1]
    accumulator = CandidateAccumulator(
        n_candidates, candidate_ids=candidate_ids, metric=metric,
        absolute=absolute)

    if chunk_size is None:
        accumulator.update(y_true, y_pred, sample_weight=weights,
                           valid_mask=valid_mask)
    else:
        if not isinstance(chunk_size, (int, np.integer)) or chunk_size < 1:
            raise ValueError('chunk_size must be a positive integer.')
        for start in range(0, y_true.shape[0], chunk_size):
            stop = start + chunk_size
            accumulator.update(y_true[start:stop], y_pred[start:stop],
                               sample_weight=weights[start:stop],
                               valid_mask=valid_mask[start:stop])
    return accumulator.finalize()


def _finalize(state, candidate_ids, invalid, absolute):
    n_candidates = candidate_ids.shape[0]
    scores = np.full(n_candidates, np.nan)
    signed_scores = np.full(n_candidates, np.nan)
    statuses = np.full(n_candidates, STATUS_NO_VALID_SAMPLES, dtype=object)

    if state is None or state.weight_sum <= 0:
        ranks = np.zeros(n_candidates, dtype=int)
        return CandidateRanking(candidate_ids, scores, signed_scores, ranks,
                                statuses.astype(str),
                                np.arange(n_candidates))

    if state.m2_y <= 0:
        statuses[:] = STATUS_CONSTANT_TARGET
    else:
        denominator = np.sqrt(state.m2_x * state.m2_y)
        with np.errstate(divide='ignore', invalid='ignore'):
            signed = state.c_xy / denominator
        usable = ~invalid & np.isfinite(signed) & (state.m2_x > 0)
        statuses[invalid] = STATUS_NONFINITE_PREDICTION
        statuses[~invalid & (state.m2_x <= 0)] = STATUS_CONSTANT_PREDICTION
        statuses[~invalid & (state.m2_x > 0) & ~np.isfinite(signed)] = \
            STATUS_UNDEFINED
        signed_scores[usable] = np.clip(signed[usable], -1., 1.)
        scores[usable] = np.abs(signed_scores[usable])
        if not absolute:
            scores[usable] = signed_scores[usable]
        statuses[usable] = STATUS_OK

    ranked = np.flatnonzero(np.isfinite(scores))
    unranked = np.flatnonzero(~np.isfinite(scores))
    ranked_order = ranked[np.argsort(-scores[ranked], kind='stable')]
    order = np.concatenate([ranked_order, unranked])
    ranks = np.zeros(n_candidates, dtype=int)
    ranks[ranked_order] = np.arange(1, ranked_order.size + 1)
    return CandidateRanking(candidate_ids, scores, signed_scores, ranks,
                            statuses.astype(str), order)


def _check_n_candidates(n_candidates):
    if n_candidates is None:
        return None
    if not isinstance(n_candidates, (int, np.integer)) or n_candidates < 1:
        raise ValueError('n_candidates must be a positive integer.')
    return int(n_candidates)


def _check_candidate_ids(candidate_ids, n_candidates):
    if candidate_ids is None:
        if n_candidates is None:
            return None
        return np.arange(n_candidates, dtype=object)
    ids = np.asarray(candidate_ids, dtype=object)
    if ids.ndim != 1:
        raise ValueError('candidate_ids must be one-dimensional.')
    if n_candidates is not None and ids.shape[0] != n_candidates:
        raise ValueError('candidate_ids has %d entries, expected %d.' %
                         (ids.shape[0], n_candidates))
    if np.unique(ids).shape[0] != ids.shape[0]:
        raise ValueError('candidate_ids must be unique.')
    return ids


def _check_inputs(y_true, y_pred, sample_weight, valid_mask,
                  n_candidates=None):
    y_true = np.asarray(y_true, dtype=float)
    y_pred = np.asarray(y_pred, dtype=float)
    if y_true.ndim == 2 and y_true.shape[1] == 1:
        y_true = y_true[:, 0]
    if y_true.ndim != 1:
        raise ValueError('y_true must be one-dimensional.')
    if y_pred.ndim == 1:
        y_pred = y_pred[:, None]
    if y_pred.ndim != 2:
        raise ValueError('y_pred must be one- or two-dimensional.')
    if y_true.shape[0] != y_pred.shape[0]:
        raise ValueError('y_true and y_pred have different numbers of '
                         'samples.')
    if n_candidates is not None and y_pred.shape[1] != n_candidates:
        raise ValueError('y_pred has %d candidates, expected %d.' %
                         (y_pred.shape[1], n_candidates))

    n_samples = y_true.shape[0]
    if sample_weight is None:
        weights = np.ones(n_samples)
    else:
        weights = np.asarray(sample_weight, dtype=float)
        if weights.shape != (n_samples,):
            raise ValueError('sample_weight must have shape (n_samples,).')
        if not np.all(np.isfinite(weights)) or np.any(weights < 0):
            raise ValueError('sample_weight must be finite and non-negative.')

    if valid_mask is None:
        valid_mask = np.ones(n_samples, dtype=bool)
    else:
        valid_mask = np.asarray(valid_mask)
        if valid_mask.shape != (n_samples,):
            raise ValueError('valid_mask must have shape (n_samples,).')
        valid_mask = valid_mask.astype(bool)
    return y_true, y_pred, weights, valid_mask
