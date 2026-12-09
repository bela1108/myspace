"""Row-identity aligned consumption for training matrices.

A training pipeline often reads a design matrix, response, and weights from
separate sources.  Each source may discard missing rows before the pieces are
combined.  Positional ``zip`` or a pandas index join then associates the
wrong rows whenever business keys are repeated or the sources have different
surviving row sets.

This module uses the caller's stable, unique row IDs as the only join key.
Business indexes are retained for diagnostics but are never used for
alignment.  Rows are processed in fixed-size windows, and formula transforms
are evaluated after the identity intersection so that missing values created
by a transform remove only their own sample.
"""

from collections.abc import Mapping

import numpy as np

from patsy import PatsyError
from patsy.build import build_design_matrices
from patsy.highlevel import dmatrices
from patsy.missing import NAAction
from patsy.util import have_pandas

if have_pandas:
    import pandas

__all__ = [
    "RowAlignmentError",
    "RowIssue",
    "RowSource",
    "AlignedBatch",
    "AlignedTrainingData",
    "RowAlignmentAudit",
    "iter_aligned_batches",
    "align_row_sources",
    "align_training_data",
]


class RowAlignmentError(PatsyError):
    """Raised when training sources cannot be aligned by stable row IDs."""


def _json_safe(value):
    if isinstance(value, np.generic):
        return value.item()
    if isinstance(value, np.ndarray):
        return value.tolist()
    return value


class RowIssue(object):
    """One excluded or ambiguous row, with enough coordinates to trace it."""

    __slots__ = (
        "row_id",
        "stage",
        "reason",
        "source",
        "source_position",
        "business_id",
        "window_index",
        "detail",
    )

    def __init__(
        self,
        row_id,
        stage,
        reason,
        source=None,
        source_position=None,
        business_id=None,
        window_index=None,
        detail=None,
    ):
        self.row_id = row_id
        self.stage = stage
        self.reason = reason
        self.source = source
        self.source_position = source_position
        self.business_id = business_id
        self.window_index = window_index
        self.detail = detail

    def to_dict(self):
        return {name: _json_safe(getattr(self, name)) for name in self.__slots__}

    def __repr__(self):
        return ("RowIssue(row_id={!r}, stage={!r}, reason={!r}, source={!r})").format(
            self.row_id, self.stage, self.reason, self.source
        )


class RowAlignmentAudit(object):
    """Collects :class:`RowIssue` objects delivered through an issue sink."""

    def __init__(self):
        self.issues = []

    def record(self, issues):
        self.issues.extend(issues)

    def to_dicts(self):
        return [issue.to_dict() for issue in self.issues]


class AlignedBatch(object):
    """One window of rows whose design, response, weights, and IDs agree."""

    __slots__ = (
        "window_index",
        "row_ids",
        "business_ids",
        "design",
        "response",
        "weights",
        "issues",
        "response_design_info",
        "design_info",
    )

    def __init__(
        self,
        window_index,
        row_ids,
        business_ids,
        design,
        response,
        weights,
        issues=(),
        response_design_info=None,
        design_info=None,
    ):
        self.window_index = window_index
        self.row_ids = np.asarray(row_ids)
        self.business_ids = None if business_ids is None else np.asarray(business_ids)
        self.design = design
        self.response = response
        self.weights = np.asarray(weights)
        self.issues = tuple(issues)
        self.response_design_info = response_design_info
        self.design_info = design_info

    def __len__(self):
        return int(self.row_ids.shape[0])


class AlignedTrainingData(object):
    """Materialized result from consuming all aligned windows."""

    __slots__ = (
        "row_ids",
        "business_ids",
        "design",
        "response",
        "weights",
        "issues",
        "response_design_info",
        "design_info",
    )

    def __init__(
        self,
        row_ids,
        business_ids,
        design,
        response,
        weights,
        issues,
        response_design_info=None,
        design_info=None,
    ):
        self.row_ids = np.asarray(row_ids)
        self.business_ids = None if business_ids is None else np.asarray(business_ids)
        self.design = design
        self.response = response
        self.weights = np.asarray(weights)
        self.issues = tuple(issues)
        self.response_design_info = response_design_info
        self.design_info = design_info

    @classmethod
    def from_batches(cls, batches):
        batches = tuple(batches)
        if not batches:
            return cls(
                np.empty(0),
                None,
                np.empty((0, 0)),
                np.empty((0, 1)),
                np.empty(0),
                (),
            )
        row_ids = np.concatenate([batch.row_ids for batch in batches])
        business_parts = [
            batch.business_ids for batch in batches if batch.business_ids is not None
        ]
        business_ids = np.concatenate(business_parts) if business_parts else None
        design = np.concatenate([np.asarray(batch.design) for batch in batches], axis=0)
        response = np.concatenate(
            [np.asarray(batch.response) for batch in batches], axis=0
        )
        weights = np.concatenate([batch.weights for batch in batches], axis=0)
        issues = tuple(issue for batch in batches for issue in batch.issues)
        return cls(
            row_ids,
            business_ids,
            design,
            response,
            weights,
            issues,
            batches[0].response_design_info,
            batches[0].design_info,
        )


def _as_id_array(values, name):
    array = np.asarray(values)
    if array.ndim != 1:
        raise RowAlignmentError(
            "{name} must be one-dimensional, got shape {shape}".format(
                name=name, shape=array.shape
            )
        )
    return array


def _data_row_count(data):
    if have_pandas and isinstance(data, (pandas.DataFrame, pandas.Series)):
        return len(data)
    if isinstance(data, Mapping):
        for value in data.values():
            return int(np.asarray(value).shape[0])
    return int(np.asarray(data).shape[0])


def _missing_array_mask(array):
    array = np.asarray(array)
    if array.dtype.kind in ("f", "c"):
        mask = np.isnan(array)
    elif have_pandas:
        mask = np.asarray(pandas.isna(array))
    else:
        mask = np.array(
            [
                value is None or (isinstance(value, float) and np.isnan(value))
                for value in array.flat
            ],
            dtype=bool,
        )
        if array.ndim == 2:
            mask = mask.reshape(array.shape)
    if mask.ndim == 2:
        mask = np.any(mask, axis=1)
    return np.asarray(mask, dtype=bool)


def _source_missing_mask(data):
    if have_pandas and isinstance(data, pandas.DataFrame):
        return np.asarray(pandas.isna(data)).any(axis=1)
    if have_pandas and isinstance(data, pandas.Series):
        return np.asarray(pandas.isna(data))
    if isinstance(data, Mapping):
        masks = [_missing_array_mask(value) for value in data.values()]
        if not masks:
            return np.zeros(0, dtype=bool)
        result = masks[0].copy()
        for mask in masks[1:]:
            result |= mask
        return result
    return _missing_array_mask(data)


def _take_rows(data, positions):
    if have_pandas and isinstance(data, pandas.DataFrame):
        return data.iloc[positions]
    if have_pandas and isinstance(data, pandas.Series):
        return data.iloc[positions]
    if isinstance(data, Mapping):
        return {key: _take_rows(value, positions) for key, value in data.items()}
    return np.asarray(data)[positions]


def _column_arrays(data, default_name):
    if have_pandas and isinstance(data, pandas.DataFrame):
        return {str(column): np.asarray(data[column]) for column in data.columns}
    if isinstance(data, Mapping):
        return {str(key): np.asarray(value) for key, value in data.items()}
    if have_pandas and isinstance(data, pandas.Series):
        name = data.name if data.name is not None else default_name
        return {str(name): np.asarray(data)}
    array = np.asarray(data)
    if array.ndim == 1:
        return {default_name: array}
    return {
        "column_{index}".format(index=index): array[:, index]
        for index in range(array.shape[1])
    }


def _as_one_dimensional(values):
    array = np.asarray(values)
    if array.ndim == 2 and array.shape[1] == 1:
        array = array[:, 0]
    if array.ndim != 1:
        raise RowAlignmentError(
            "weights and responses must be one-dimensional, got shape {}".format(
                array.shape
            )
        )
    return array


class RowSource(object):
    """A separately read source with unique stable row IDs.

    ``data`` may be a NumPy array, pandas object, or mapping of column
    arrays.  ``row_ids`` are the true sample identities.  A repeated
    business key may be supplied as ``business_ids`` for diagnostics, but it
    is never used for joining.
    """

    def __init__(self, data, row_ids, name="source", business_ids=None):
        self.name = str(name)
        self.data = data
        self.row_ids = _as_id_array(row_ids, "row_ids")
        row_count = _data_row_count(data)
        if self.row_ids.shape[0] != row_count:
            raise RowAlignmentError(
                "source {name!r} has {rows} data rows but {ids} row IDs".format(
                    name=self.name, rows=row_count, ids=self.row_ids.shape[0]
                )
            )
        self.business_ids = None
        if business_ids is not None:
            self.business_ids = _as_id_array(business_ids, "business_ids")
            if self.business_ids.shape[0] != row_count:
                raise RowAlignmentError(
                    "source {name!r} has {rows} data rows but {ids} business "
                    "IDs".format(
                        name=self.name,
                        rows=row_count,
                        ids=self.business_ids.shape[0],
                    )
                )
        unique_ids = np.unique(self.row_ids)
        if unique_ids.shape[0] != self.row_ids.shape[0]:
            raise RowAlignmentError(
                "source {name!r} has duplicate true row IDs; use the unique "
                "source row identity instead of a repeated business index".format(
                    name=self.name
                )
            )
        self._order = np.argsort(self.row_ids, kind="stable")
        self._sorted_ids = self.row_ids[self._order]
        self._missing_mask = None

    @property
    def row_count(self):
        return int(self.row_ids.shape[0])

    def locate(self, requested_ids):
        """Map requested IDs to positions in this source.

        Returns ``(positions, found)``.  Unfound positions are ``-1``.
        """
        requested = np.asarray(requested_ids)
        slots = np.searchsorted(self._sorted_ids, requested)
        found = np.zeros(requested.shape[0], dtype=bool)
        valid_slots = slots < self._sorted_ids.shape[0]
        found[valid_slots] = (
            self._sorted_ids[slots[valid_slots]] == requested[valid_slots]
        )
        positions = np.full(requested.shape[0], -1, dtype=np.intp)
        positions[found] = self._order[slots[found]]
        return positions, found

    def missing_mask(self):
        if self._missing_mask is None:
            self._missing_mask = _source_missing_mask(self.data)
        return self._missing_mask

    def take(self, positions):
        return _take_rows(self.data, positions)


class _FormulaNAAction(NAAction):
    def __init__(self):
        super(_FormulaNAAction, self).__init__(on_NA="drop", NA_types=("None", "NaN"))
        self.total_mask = None

    def handle_NA(self, values, is_NAs, origins):
        if is_NAs:
            masks = [np.asarray(mask, dtype=bool) for mask in is_NAs]
            self.total_mask = np.logical_or.reduce(masks)
        return super(_FormulaNAAction, self).handle_NA(values, is_NAs, origins)


def _as_source(value, role):
    if isinstance(value, RowSource):
        return value
    if isinstance(value, tuple) and len(value) == 2:
        data, row_ids = value
        return RowSource(data, row_ids, name=role)
    raise RowAlignmentError(
        "source {role!r} must be a RowSource or a (data, row_ids) tuple".format(
            role=role
        )
    )


def _emit_issues(issue_sink, issues):
    issues = tuple(issues)
    if issue_sink is not None and issues:
        issue_sink(issues)
    return issues


def iter_aligned_batches(
    sources,
    *,
    window_size=2000,
    order="source",
    formula=None,
    design_infos=None,
    response_name="y",
    return_type="matrix",
    issue_sink=None,
):
    """Yield aligned training windows in stable row-ID order.

    :arg sources: Mapping with ``"design"`` and ``"response"``
      :class:`RowSource` objects; ``"weights"`` is optional.
    :arg window_size: Maximum number of canonical design rows in a window.
    :arg order: ``"source"`` preserves the design source's read order; ``"id"``
      sorts canonical rows by their unique IDs.
    :arg formula: Optional patsy formula string.  When supplied, aligned raw
      columns are evaluated through patsy and rows made missing by the formula
      are removed.
    :arg design_infos: Optional ``(response_info, design_info)`` pair used to
      freeze formula metadata across windows and reference runs.
    :arg response_name: Name of the response column in a one-dimensional
      response source or mapping.
    :arg return_type: ``"matrix"`` or ``"dataframe"`` passed to patsy.
    :arg issue_sink: Optional callable receiving each window's tuple of
      :class:`RowIssue` records.
    """
    if (
        isinstance(window_size, bool)
        or not isinstance(window_size, (int, np.integer))
        or window_size <= 0
    ):
        raise ValueError("window_size must be a positive integer")
    if order not in ("source", "id"):
        raise ValueError("order must be 'source' or 'id', got {!r}".format(order))
    if (
        not isinstance(sources, Mapping)
        or "design" not in sources
        or "response" not in sources
    ):
        raise RowAlignmentError(
            "sources must contain 'design' and 'response' RowSource entries"
        )

    design = _as_source(sources["design"], "design")
    response = _as_source(sources["response"], "response")
    weights = (
        _as_source(sources["weights"], "weights")
        if "weights" in sources and sources["weights"] is not None
        else None
    )

    if order == "id":
        canonical_order = np.argsort(design.row_ids, kind="stable")
        canonical_ids = design.row_ids[canonical_order]
        canonical_positions = canonical_order.astype(np.intp, copy=False)
    else:
        canonical_ids = design.row_ids
        canonical_positions = np.arange(design.row_count, dtype=np.intp)

    if design_infos is not None:
        if isinstance(design_infos, (list, tuple)):
            formula_infos = list(design_infos)
        else:
            formula_infos = [design_infos]
        if len(formula_infos) != 2:
            raise RowAlignmentError(
                "formula_infos must be a (response_info, design_info) pair"
            )
    else:
        formula_infos = None

    total_windows = (design.row_count + int(window_size) - 1) // int(window_size)
    for window_index in range(total_windows):
        start = window_index * int(window_size)
        end = min(start + int(window_size), design.row_count)
        chunk_ids = canonical_ids[start:end]
        chunk_design_positions = canonical_positions[start:end]
        chunk_business = (
            design.business_ids[chunk_design_positions]
            if design.business_ids is not None
            else None
        )

        issues = []
        keep = np.ones(chunk_ids.shape[0], dtype=bool)

        design_missing = design.missing_mask()[chunk_design_positions]
        for local_index, is_missing in enumerate(design_missing):
            if is_missing:
                keep[local_index] = False
                issues.append(
                    RowIssue(
                        row_id=chunk_ids[local_index],
                        stage="design",
                        reason="missing_value",
                        source=design.name,
                        source_position=int(chunk_design_positions[local_index]),
                        business_id=None
                        if chunk_business is None
                        else chunk_business[local_index],
                        window_index=window_index,
                    )
                )

        response_positions, response_found = response.locate(chunk_ids)
        response_missing = np.zeros(chunk_ids.shape[0], dtype=bool)
        response_missing[response_found] = response.missing_mask()[
            response_positions[response_found]
        ]
        for local_index in range(chunk_ids.shape[0]):
            if not response_found[local_index]:
                keep[local_index] = False
                issues.append(
                    RowIssue(
                        row_id=chunk_ids[local_index],
                        stage="response",
                        reason="row_id_not_in_source",
                        source=response.name,
                        source_position=-1,
                        business_id=None
                        if chunk_business is None
                        else chunk_business[local_index],
                        window_index=window_index,
                    )
                )
            elif response_missing[local_index]:
                keep[local_index] = False
                issues.append(
                    RowIssue(
                        row_id=chunk_ids[local_index],
                        stage="response",
                        reason="missing_value",
                        source=response.name,
                        source_position=int(response_positions[local_index]),
                        business_id=None
                        if chunk_business is None
                        else chunk_business[local_index],
                        window_index=window_index,
                    )
                )

        weight_positions = None
        if weights is not None:
            weight_positions, weight_found = weights.locate(chunk_ids)
            weight_missing = np.zeros(chunk_ids.shape[0], dtype=bool)
            weight_missing[weight_found] = weights.missing_mask()[
                weight_positions[weight_found]
            ]
            for local_index in range(chunk_ids.shape[0]):
                if not weight_found[local_index]:
                    keep[local_index] = False
                    issues.append(
                        RowIssue(
                            row_id=chunk_ids[local_index],
                            stage="weights",
                            reason="row_id_not_in_source",
                            source=weights.name,
                            source_position=-1,
                            business_id=None
                            if chunk_business is None
                            else chunk_business[local_index],
                            window_index=window_index,
                        )
                    )
                elif weight_missing[local_index]:
                    keep[local_index] = False
                    issues.append(
                        RowIssue(
                            row_id=chunk_ids[local_index],
                            stage="weights",
                            reason="missing_value",
                            source=weights.name,
                            source_position=int(weight_positions[local_index]),
                            business_id=None
                            if chunk_business is None
                            else chunk_business[local_index],
                            window_index=window_index,
                        )
                    )

        kept = np.flatnonzero(keep)
        pre_ids = chunk_ids[kept]
        pre_design_positions = chunk_design_positions[kept]
        pre_response_positions = response_positions[kept]
        pre_weight_positions = (
            weight_positions[kept] if weight_positions is not None else None
        )
        pre_business = chunk_business[kept] if chunk_business is not None else None

        if pre_ids.shape[0] == 0:
            batch_issues = _emit_issues(issue_sink, issues)
            yield AlignedBatch(
                window_index,
                pre_ids,
                pre_business,
                np.empty((0, 0)),
                np.empty((0, 1)),
                np.empty(0),
                batch_issues,
            )
            continue

        if formula is None:
            batch_design = design.take(pre_design_positions)
            batch_response = response.take(pre_response_positions)
            if weights is None:
                batch_weights = np.ones(pre_ids.shape[0], dtype=float)
            else:
                batch_weights = _as_one_dimensional(weights.take(pre_weight_positions))
            batch_issues = _emit_issues(issue_sink, issues)
            yield AlignedBatch(
                window_index,
                pre_ids,
                pre_business,
                batch_design,
                batch_response,
                batch_weights,
                batch_issues,
            )
            continue

        formula_data = {}
        design_columns = _column_arrays(design.data, "design")
        for column_name, column_values in design_columns.items():
            formula_data[column_name] = np.asarray(column_values)[pre_design_positions]
        response_columns = _column_arrays(response.data, response_name)
        if response_name not in response_columns:
            if len(response_columns) == 1:
                response_name = next(iter(response_columns))
            else:
                raise RowAlignmentError(
                    "response source has no column {!r}".format(response_name)
                )
        formula_data[response_name] = response_columns[response_name][
            pre_response_positions
        ]

        recorder = _FormulaNAAction()
        if formula_infos is not None:
            matrices = build_design_matrices(
                formula_infos,
                formula_data,
                NA_action=recorder,
                return_type=return_type,
            )
            batch_response = matrices[0]
            batch_design = matrices[1]
        else:
            batch_response, batch_design = dmatrices(
                formula,
                formula_data,
                NA_action=recorder,
                return_type=return_type,
            )

        if recorder.total_mask is None:
            formula_good = np.ones(pre_ids.shape[0], dtype=bool)
        else:
            formula_good = ~recorder.total_mask
        formula_bad = np.flatnonzero(~formula_good)
        for local_index in formula_bad:
            issues.append(
                RowIssue(
                    row_id=pre_ids[local_index],
                    stage="formula",
                    reason="formula_missing",
                    source="formula",
                    source_position=int(pre_design_positions[local_index]),
                    business_id=None
                    if pre_business is None
                    else pre_business[local_index],
                    window_index=window_index,
                    detail="formula transformation produced missing values",
                )
            )

        output_ids = pre_ids[formula_good]
        output_business = (
            pre_business[formula_good] if pre_business is not None else None
        )
        if weights is None:
            batch_weights = np.ones(output_ids.shape[0], dtype=float)
        else:
            batch_weights = _as_one_dimensional(
                weights.take(pre_weight_positions[formula_good])
            )

        batch_issues = _emit_issues(issue_sink, issues)
        yield AlignedBatch(
            window_index,
            output_ids,
            output_business,
            batch_design,
            batch_response,
            batch_weights,
            batch_issues,
            getattr(batch_response, "design_info", None),
            getattr(batch_design, "design_info", None),
        )


align_row_sources = iter_aligned_batches


def align_training_data(sources, **kwargs):
    """Consume all windows and return one materialized :class:`AlignedTrainingData`."""
    batches = tuple(iter_aligned_batches(sources, **kwargs))
    return AlignedTrainingData.from_batches(batches)
