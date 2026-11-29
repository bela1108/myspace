"""
Offline evaluation of CVSS 3.1 environmental compensating controls.

The evaluator answers a deliberately narrow question: given a CVSS 3.1 vector,
an environmental score target, and up to eight controls which rewrite
environmental metrics, which combinations of controls actually reach the target
when their rewrites are applied together to the environment vector?

Single-control score deltas are not additive.  Every candidate combination is
therefore rendered back into a CVSS 3.1 vector and scored with :class:`CVSS3`
using the library's normal environmental calculation and rounding rules.
"""

from __future__ import unicode_literals

import argparse
import itertools
import json
import os
import sys
from decimal import Decimal as D
from decimal import InvalidOperation

try:
    from collections.abc import Mapping
except ImportError:  # pragma: no cover - Python 2 compatibility
    from collections import Mapping

from .constants3 import (
    ENVIRONMENTAL_METRICS,
    METRICS_ABBREVIATIONS,
    METRICS_VALUES,
    TEMPORAL_METRICS,
)
from .cvss3 import CVSS3
from .exceptions import (
    CVSS3ControlCycleError,
    CVSS3ControlMetricError,
    CVSS3ControlReferenceError,
    CVSS3ControlValidationError,
    CVSSError,
)

MAX_CONTROLS = 8

BASE_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
BASE_METRIC_SET = frozenset(BASE_METRICS)
ENVIRONMENTAL_METRIC_SET = frozenset(ENVIRONMENTAL_METRICS)
TEMPORAL_METRIC_SET = frozenset(TEMPORAL_METRICS)

_ID_KEYS = ("id", "control_id", "controlId", "key", "name", "label", "title")
_OVERRIDE_KEYS = (
    "overrides",
    "environment",
    "environmental",
    "metrics",
    "metric_overrides",
    "environment_overrides",
    "env_overrides",
    "environmental_metrics",
    "environmental_changes",
    "metric_changes",
    "rewrites",
    "changes",
    "modifies",
)
_REQUIRE_KEYS = (
    "requires",
    "prerequisites",
    "preconditions",
    "required_controls",
    "requires_controls",
    "requirements",
    "prereqs",
    "dependencies",
    "needs",
    "depends_on",
)
_EXCLUDE_KEYS = (
    "excludes",
    "exclusions",
    "exclude",
    "conflicts",
    "conflict",
    "conflicts_with",
    "incompatible",
    "incompatible_with",
    "mutually_exclusive",
)
_DESCRIPTION_KEYS = ("description", "summary", "details")


def _first_value(data, keys, default=None):
    for key in keys:
        if key in data:
            return data[key]
    return default


def _as_text(value):
    if isinstance(value, bytes):
        return value.decode("utf-8")
    return str(value)


def _normalize_id(value):
    if value is None:
        return None
    return _as_text(value)


def _as_refs(value):
    if value is None:
        return ()
    if isinstance(value, (str, bytes)):
        return (value,)
    try:
        return tuple(value)
    except TypeError:
        return (value,)


class _ControlTuple(tuple):
    """Tuple of controls which also compares equal to a sequence of ids."""

    def __eq__(self, other):
        if isinstance(other, (list, tuple)):
            if len(self) != len(other):
                return False
            return all(left == right for left, right in zip(self, other))
        return tuple.__eq__(self, other)

    def __ne__(self, other):
        result = self.__eq__(other)
        if result is NotImplemented:
            return result
        return not result

    __hash__ = tuple.__hash__


class Control(object):
    """A compensating control.

    Args:
        id (str): stable identifier used by prerequisite and exclusion lists.
        overrides (dict): environmental metric rewrites, for example
            ``{"MAV": "L", "MC": "L"}``.  Base and temporal metrics are not
            allowed.
        requires (iterable): identifiers of controls which must be selected too.
        excludes (iterable): identifiers of controls which cannot be selected
            together with this one.

    A plain mapping using the same field names can be passed anywhere a
    :class:`Control` is accepted.  The aliases ``metrics``, ``prerequisites``
    and ``exclusions`` are accepted as well.
    """

    def __init__(
        self,
        id=None,
        overrides=None,
        requires=None,
        excludes=None,
        name=None,
        description=None,
        **kwargs
    ):
        if isinstance(id, Mapping):
            data = dict(id)
            id = _first_value(data, _ID_KEYS)
            if name is None:
                name = _first_value(data, ("name", "label", "title"))
            if overrides is None:
                overrides = _first_value(data, _OVERRIDE_KEYS)
            if requires is None:
                requires = _first_value(data, _REQUIRE_KEYS)
            if excludes is None:
                excludes = _first_value(data, _EXCLUDE_KEYS)
            if description is None:
                description = _first_value(data, _DESCRIPTION_KEYS)
        else:
            data = dict(kwargs)
            if id is None:
                id = _first_value(data, _ID_KEYS)
            if name is None:
                name = _first_value(data, ("name", "label", "title"))
            if overrides is None:
                overrides = _first_value(data, _OVERRIDE_KEYS)
            if requires is None:
                requires = _first_value(data, _REQUIRE_KEYS)
            if excludes is None:
                excludes = _first_value(data, _EXCLUDE_KEYS)
            if description is None:
                description = _first_value(data, _DESCRIPTION_KEYS)

        if overrides is None:
            direct_overrides = {}
            for metric, value in data.items():
                normalized_metric = _as_text(metric).upper()
                if normalized_metric in ENVIRONMENTAL_METRIC_SET:
                    direct_overrides[normalized_metric] = value
            if direct_overrides:
                overrides = direct_overrides

        if id is None and name is not None:
            id = name

        self.id = _normalize_id(id)
        self.name = name if name is not None else self.id
        self.overrides = {} if overrides is None else overrides
        self.requires = _as_refs(requires)
        self.excludes = _as_refs(excludes)
        self.description = description
        self.metadata = data

    @classmethod
    def from_dict(cls, data):
        """Build a control from a JSON-compatible mapping."""
        return cls(data)

    @property
    def control_id(self):
        return self.id

    @property
    def metrics(self):
        return self.overrides

    @property
    def prerequisites(self):
        return self.requires

    @property
    def exclusions(self):
        return self.excludes

    def as_dict(self):
        data = {
            "id": self.id,
            "overrides": dict(self.overrides),
            "requires": list(self.requires),
            "excludes": list(self.excludes),
        }
        if self.description is not None:
            data["description"] = self.description
        return data

    def __eq__(self, other):
        if isinstance(other, Control):
            return self.id == other.id
        if isinstance(other, (str, bytes)):
            return self.id == _normalize_id(other)
        return NotImplemented

    def __ne__(self, other):
        result = self.__eq__(other)
        if result is NotImplemented:
            return result
        return not result

    def __hash__(self):
        return hash(self.id)

    def __str__(self):
        return self.id if self.id is not None else ""

    def __repr__(self):
        return "Control(id={0!r}, overrides={1!r}, requires={2!r}, excludes={3!r})".format(
            self.id,
            dict(self.overrides) if isinstance(self.overrides, Mapping) else self.overrides,
            tuple(self.requires),
            tuple(self.excludes),
        )


CompensatingControl = Control
ControlValidationError = CVSS3ControlValidationError
OfflineValidationError = CVSS3ControlValidationError
ControlCycleError = CVSS3ControlCycleError
ControlReferenceError = CVSS3ControlReferenceError
ControlMetricError = CVSS3ControlMetricError


class ControlCombination(object):
    """A minimal set of controls which reaches the requested target."""

    def __init__(self, controls, vector, score, base_score, overrides):
        self.controls = _ControlTuple(controls)
        self.control_ids = tuple(control.id for control in controls)
        self.ids = self.control_ids
        self.vector = vector
        self.environmental_score = float(score)
        self.score = self.environmental_score
        self.reduction = float(round(D(str(base_score)) - D(str(self.environmental_score)), 1))
        self.overrides = dict(overrides)
        self.metrics = self.overrides

    @property
    def control_objects(self):
        return self.controls

    def recompute(self):
        """Re-score the stored vector with the library's normal calculation."""
        return CVSS3(self.vector).scores()[2]

    def as_dict(self):
        return {
            "controls": list(self.control_ids),
            "control_ids": list(self.control_ids),
            "vector": self.vector,
            "environmental_score": self.environmental_score,
            "score": self.environmental_score,
            "reduction": self.reduction,
            "metrics": dict(self.overrides),
        }

    def __getitem__(self, key):
        if isinstance(key, (int, slice)):
            return self.control_ids[key]
        return self.as_dict()[key]

    def get(self, key, default=None):
        return self.as_dict().get(key, default)

    def __eq__(self, other):
        if isinstance(other, Mapping):
            return self.as_dict() == dict(other)
        if isinstance(other, ControlCombination):
            return self.control_ids == other.control_ids and self.vector == other.vector
        return NotImplemented

    def __ne__(self, other):
        result = self.__eq__(other)
        if result is NotImplemented:
            return result
        return not result

    def __hash__(self):
        return hash((self.control_ids, self.vector))

    def __repr__(self):
        return "ControlCombination(control_ids={0!r}, score={1!r}, vector={2!r})".format(
            self.control_ids, self.environmental_score, self.vector
        )


class ControlConflict(object):
    """A pair of controls which rewrite the same metric to different values."""

    def __init__(self, control_a, control_b, details):
        self.control_a = control_a
        self.control_b = control_b
        self.a = control_a
        self.b = control_b
        self.controls = _ControlTuple((control_a, control_b))
        self.control_ids = (control_a.id, control_b.id)
        self.ids = self.control_ids
        self.details = tuple(details)
        self.metrics = {}
        for metric, value_a, value_b in details:
            self.metrics[metric] = {control_a.id: value_a, control_b.id: value_b}

    @property
    def metric(self):
        if not self.details:
            return None
        return self.details[0][0]

    def as_dict(self):
        return {
            "controls": list(self.control_ids),
            "control_ids": list(self.control_ids),
            "metrics": self.metrics,
            "details": [
                {"metric": metric, self.control_a.id: value_a, self.control_b.id: value_b}
                for metric, value_a, value_b in self.details
            ],
        }

    def __getitem__(self, key):
        if isinstance(key, (int, slice)):
            return self.control_ids[key]
        return self.as_dict()[key]

    def get(self, key, default=None):
        return self.as_dict().get(key, default)

    def __eq__(self, other):
        if isinstance(other, Mapping):
            return self.as_dict() == dict(other)
        if isinstance(other, ControlConflict):
            return self.control_ids == other.control_ids and self.details == other.details
        return NotImplemented

    def __ne__(self, other):
        result = self.__eq__(other)
        if result is NotImplemented:
            return result
        return not result

    def __hash__(self):
        return hash((self.control_ids, self.details))

    def __repr__(self):
        return "ControlConflict(control_ids={0!r}, metrics={1!r})".format(
            self.control_ids, sorted(self.metrics)
        )


class OfflineAssessmentReport(object):
    """Result of :func:`evaluate_offline`."""

    def __init__(
        self, vector, base_vector, base_score, base_environmental_score, target_score,
        controls, minimal_combinations, conflicts
    ):
        self.vector = vector
        self.base_vector = base_vector
        self.base_score = base_score
        self.base_environmental_score = base_environmental_score
        self.target_score = target_score
        self.target = target_score
        self.controls = tuple(controls)
        self.minimal_combinations = list(minimal_combinations)
        self.conflicts = list(conflicts)

    @property
    def combinations(self):
        return self.minimal_combinations

    @property
    def minimal(self):
        return self.minimal_combinations

    @property
    def solutions(self):
        return self.minimal_combinations

    @property
    def minimal_solutions(self):
        return self.minimal_combinations

    @property
    def conflicting_pairs(self):
        return self.conflicts

    @property
    def metric_conflicts(self):
        return self.conflicts

    @property
    def has_solution(self):
        return bool(self.minimal_combinations)

    @property
    def no_controls_needed(self):
        return self.base_environmental_score <= self.target_score

    def as_dict(self):
        return {
            "vector": self.vector,
            "base_vector": self.base_vector,
            "base_score": self.base_score,
            "base_environmental_score": self.base_environmental_score,
            "target_score": self.target_score,
            "minimal_combinations": [item.as_dict() for item in self.minimal_combinations],
            "conflicts": [item.as_dict() for item in self.conflicts],
            "has_solution": self.has_solution,
        }

    def to_dict(self):
        return self.as_dict()

    def to_json(self, **kwargs):
        return json.dumps(self.as_dict(), **kwargs)

    def __getitem__(self, key):
        if isinstance(key, (int, slice)):
            return self.minimal_combinations[key]
        return self.as_dict()[key]

    def get(self, key, default=None):
        return self.as_dict().get(key, default)

    def __eq__(self, other):
        if isinstance(other, Mapping):
            return self.as_dict() == dict(other)
        if isinstance(other, OfflineAssessmentReport):
            return self.as_dict() == other.as_dict()
        return NotImplemented

    def __ne__(self, other):
        result = self.__eq__(other)
        if result is NotImplemented:
            return result
        return not result

    def __iter__(self):
        return iter(self.minimal_combinations)

    def __len__(self):
        return len(self.minimal_combinations)

    def __bool__(self):
        return True

    __nonzero__ = __bool__

    def __repr__(self):
        return "OfflineAssessmentReport(target={0!r}, combinations={1!r}, conflicts={2!r})".format(
            self.target_score, len(self.minimal_combinations), len(self.conflicts)
        )


def _looks_like_control_mapping(value):
    keys = set(value)
    if keys.intersection(_ID_KEYS + _OVERRIDE_KEYS + _REQUIRE_KEYS + _EXCLUDE_KEYS):
        return True
    return any(_as_text(key).upper() in ENVIRONMENTAL_METRIC_SET for key in keys)


def _coerce_control(value, index):
    if isinstance(value, Control):
        control = value
    elif isinstance(value, Mapping):
        control = Control(value)
    elif isinstance(value, (tuple, list)) and 2 <= len(value) <= 4:
        try:
            control = Control(*value)
        except TypeError:
            raise CVSS3ControlValidationError(
                "Control at position {0} is not a valid control tuple".format(index)
            )
    elif any(
        hasattr(value, attribute)
        for attribute in ("overrides", "metrics", "requires", "prerequisites", "excludes")
    ):
        data = {}
        for attribute in (
            "id",
            "control_id",
            "name",
            "overrides",
            "metrics",
            "requires",
            "prerequisites",
            "excludes",
            "exclusions",
            "description",
        ):
            if hasattr(value, attribute):
                data[attribute] = getattr(value, attribute)
        control = Control(data)
    else:
        raise CVSS3ControlValidationError(
            "Control at position {0} must be a Control or mapping, got {1}".format(
                index, type(value).__name__
            )
        )

    if control.id is None:
        control.id = "control-{0}".format(index)
    if control.name is None:
        control.name = control.id
    return control


def _coerce_controls(controls, max_controls):
    if controls is None:
        raise CVSS3ControlValidationError("A list of controls is required")

    if isinstance(controls, (str, bytes)):
        try:
            controls = json.loads(controls)
        except ValueError:
            raise CVSS3ControlValidationError("Controls must be an iterable of controls")

    if isinstance(controls, Control):
        items = [controls]
    elif isinstance(controls, Mapping):
        if _looks_like_control_mapping(controls):
            items = [controls]
        else:
            items = []
            for key, value in controls.items():
                if isinstance(value, Control):
                    control = value
                    if control.id is None:
                        control.id = _normalize_id(key)
                    items.append(control)
                elif isinstance(value, Mapping):
                    value = dict(value)
                    if _first_value(value, _ID_KEYS) is None:
                        value["id"] = _normalize_id(key)
                    items.append(value)
                else:
                    raise CVSS3ControlValidationError(
                        "Control mapping value for {0!r} is not a mapping or Control".format(key)
                    )
    else:
        try:
            items = list(controls)
        except TypeError:
            raise CVSS3ControlValidationError("Controls must be an iterable of controls")

    if max_controls is not None and len(items) > max_controls:
        raise CVSS3ControlValidationError(
            "At most {0} controls can be evaluated, got {1}".format(max_controls, len(items))
        )

    return [_coerce_control(item, index) for index, item in enumerate(items, 1)]


def _normalize_metric(metric, control):
    try:
        normalized = _as_text(metric).upper()
    except Exception:
        raise CVSS3ControlMetricError(
            'Control "{0}" has a non-string metric name {1!r}'.format(control.id, metric)
        )
    return normalized


def _normalize_metric_value(metric, value, control):
    if isinstance(value, bytes):
        value = value.decode("utf-8")
    if not isinstance(value, str):
        value = str(value)
    value = value.upper()
    if value not in METRICS_VALUES[metric]:
        raise CVSS3ControlMetricError(
            'Control "{0}" declares unknown value {1!r} for environmental metric {2}'.format(
                control.id, value, metric
            )
        )
    return value


def _normalize_overrides(control):
    if not isinstance(control.overrides, Mapping):
        try:
            control.overrides = dict(control.overrides)
        except (TypeError, ValueError):
            raise CVSS3ControlMetricError(
                'Control "{0}" overrides must be a mapping'.format(control.id)
            )

    normalized = {}
    for raw_metric, raw_value in control.overrides.items():
        metric = _normalize_metric(raw_metric, control)
        if metric in BASE_METRIC_SET:
            raise CVSS3ControlMetricError(
                'Control "{0}" cannot rewrite base metric {1}; only environmental metrics '
                "may be changed".format(control.id, metric)
            )
        if metric in TEMPORAL_METRIC_SET:
            raise CVSS3ControlMetricError(
                'Control "{0}" cannot rewrite temporal metric {1}; only environmental metrics '
                "may be changed".format(control.id, metric)
            )
        if metric not in ENVIRONMENTAL_METRIC_SET:
            raise CVSS3ControlMetricError(
                'Control "{0}" references unknown metric {1!r}'.format(control.id, raw_metric)
            )

        value = _normalize_metric_value(metric, raw_value, control)
        if metric in normalized and normalized[metric] != value:
            raise CVSS3ControlMetricError(
                'Control "{0}" rewrites metric {1} more than once with different values'.format(
                    control.id, metric
                )
            )
        normalized[metric] = value

    ordered = {}
    for metric in ENVIRONMENTAL_METRICS:
        if metric in normalized:
            ordered[metric] = normalized[metric]
    control.overrides = ordered


def _normalize_references(control):
    control.requires = tuple(_normalize_id(item) for item in _as_refs(control.requires))
    control.excludes = tuple(_normalize_id(item) for item in _as_refs(control.excludes))


def _validate_controls(controls):
    by_id = {}
    for control in controls:
        if not control.id:
            raise CVSS3ControlValidationError("Every control must have a non-empty id")
        if control.id in by_id:
            raise CVSS3ControlValidationError(
                'Duplicate control id "{0}"'.format(control.id)
            )
        by_id[control.id] = control

    for control in controls:
        _normalize_overrides(control)
        _normalize_references(control)

    for control in controls:
        for reference in control.requires + control.excludes:
            if reference not in by_id:
                raise CVSS3ControlReferenceError(
                    'Control "{0}" references unknown control "{1}"'.format(
                        control.id, reference
                    )
                )

    state = {}

    def visit(control_id, stack):
        state[control_id] = 1
        for reference in by_id[control_id].requires:
            if state.get(reference) == 1:
                start = stack.index(reference)
                cycle = stack[start:] + [reference]
                raise CVSS3ControlCycleError(
                    "Control prerequisite cycle: {0}".format(" -> ".join(cycle))
                )
            if state.get(reference, 0) == 0:
                visit(reference, stack + [reference])
        state[control_id] = 2

    for control in controls:
        if state.get(control.id, 0) == 0:
            visit(control.id, [control.id])

    return by_id


def _metric_conflict_details(control_a, control_b):
    details = []
    for metric in ENVIRONMENTAL_METRICS:
        if metric not in control_a.overrides or metric not in control_b.overrides:
            continue
        value_a = control_a.overrides[metric]
        value_b = control_b.overrides[metric]
        if value_a != value_b:
            details.append((metric, value_a, value_b))
    return details


def _find_conflicts(controls):
    conflicts = []
    for control_a, control_b in itertools.combinations(controls, 2):
        details = _metric_conflict_details(control_a, control_b)
        if details:
            conflicts.append(ControlConflict(control_a, control_b, details))
    return conflicts


def _subset_is_applicable(subset):
    selected = set(control.id for control in subset)
    for control in subset:
        if not set(control.requires).issubset(selected):
            return False

    for index, control_a in enumerate(subset):
        for control_b in subset[index + 1:]:
            if control_b.id in control_a.excludes or control_a.id in control_b.excludes:
                return False
            if _metric_conflict_details(control_a, control_b):
                return False
    return True


def _effective_overrides(subset):
    overrides = {}
    for control in subset:
        overrides.update(control.overrides)
    return overrides


def _build_vector(base, subset):
    metrics = dict(base.original_metrics)
    metrics.update(_effective_overrides(subset))

    fields = []
    for metric in METRICS_ABBREVIATIONS:
        value = metrics.get(metric)
        if value is not None and value != "X":
            fields.append("{0}:{1}".format(metric, value))
    return "CVSS:3.1/" + "/".join(fields)


def _score_subset(base, subset):
    vector = _build_vector(base, subset)
    scored = CVSS3(vector)
    score = scored.environmental_score
    if CVSS3(vector).scores()[2] != float(score):
        raise RuntimeError("Generated vector does not re-score consistently: {0}".format(vector))
    return vector, score


def _coerce_target(target_score):
    if target_score is None:
        raise CVSS3ControlValidationError("A target environmental score is required")
    try:
        target = target_score if isinstance(target_score, D) else D(str(target_score))
    except (InvalidOperation, TypeError, ValueError):
        raise CVSS3ControlValidationError(
            "Target environmental score must be a number between 0 and 10"
        )
    if not target.is_finite() or target < D("0") or target > D("10"):
        raise CVSS3ControlValidationError(
            "Target environmental score must be a number between 0 and 10"
        )
    return target


def evaluate_offline(
    vector,
    target_score=None,
    controls=None,
    max_controls=MAX_CONTROLS,
    include_empty=True,
    **kwargs
):
    """Evaluate compensating controls against a CVSS 3.1 environment target.

    Args:
        vector (str): CVSS 3.1 vector for the issue.  Only 3.1 is accepted.
        target_score (float): desired maximum environmental score.
        controls (iterable): up to eight :class:`Control` objects or mappings.
        max_controls (int): safety limit, defaults to eight.
        include_empty (bool): when true, the empty combination is considered.
            This makes an already-met target report the empty minimal set.

    Returns:
        OfflineAssessmentReport: minimal combinations, each with a vector which
        can be fed back to :class:`CVSS3`, plus conflicting control pairs.

    Raises:
        CVSS3ControlCycleError: prerequisite relationships contain a cycle.
        CVSS3ControlReferenceError: a prerequisite or exclusion is unknown.
        CVSS3ControlMetricError: a control changes a base/temporal metric or
            declares an invalid environmental value.
        CVSS3ControlValidationError: another validation problem.
    """
    if target_score is None:
        target_score = kwargs.pop("target", None)
    if target_score is None:
        target_score = kwargs.pop("target_env_score", None)
    if target_score is None:
        target_score = kwargs.pop("target_environmental_score", None)
    if controls is None:
        controls = kwargs.pop("control_list", None)
    if controls is None:
        controls = kwargs.pop("control_set", None)
    if controls is None:
        controls = kwargs.pop("measures", None)
    if kwargs:
        raise TypeError(
            "Unexpected keyword argument(s): {0}".format(", ".join(sorted(kwargs)))
        )

    if not isinstance(vector, (str, bytes)):
        raise CVSS3ControlValidationError("CVSS 3.1 vector must be a string")
    if isinstance(vector, bytes):
        vector = vector.decode("utf-8")

    target = _coerce_target(target_score)
    controls = _coerce_controls(controls, max_controls)
    _validate_controls(controls)

    base = CVSS3(vector)
    if base.minor_version != 1:
        raise CVSS3ControlValidationError(
            'Offline evaluation requires a CVSS 3.1 vector, got "{0}"'.format(vector)
        )

    base_environmental_score = base.environmental_score
    conflicts = _find_conflicts(controls)

    qualifying = {}
    start = 0 if include_empty else 1
    for size in range(start, len(controls) + 1):
        for subset in itertools.combinations(controls, size):
            if not _subset_is_applicable(subset):
                continue
            candidate_vector, score = _score_subset(base, subset)
            if score > target:
                continue
            key = frozenset(control.id for control in subset)
            qualifying[key] = ControlCombination(
                subset,
                candidate_vector,
                score,
                base_environmental_score,
                _effective_overrides(subset),
            )

    minimal = []
    for key, combination in qualifying.items():
        if any(other_key < key for other_key in qualifying):
            continue
        minimal.append(combination)

    order = {control.id: index for index, control in enumerate(controls)}
    minimal.sort(
        key=lambda item: (
            len(item.control_ids),
            tuple(order[control_id] for control_id in item.control_ids),
        )
    )

    return OfflineAssessmentReport(
        vector=vector,
        base_vector=base.clean_vector(),
        base_score=float(base.base_score),
        base_environmental_score=float(base_environmental_score),
        target_score=float(target),
        controls=controls,
        minimal_combinations=minimal,
        conflicts=conflicts,
    )


def assess_controls(vector, target_score=None, controls=None, **kwargs):
    """Alias for :func:`evaluate_offline`."""
    return evaluate_offline(vector, target_score, controls, **kwargs)


def evaluate_controls(vector, target_score=None, controls=None, **kwargs):
    """Alias for :func:`evaluate_offline`."""
    return evaluate_offline(vector, target_score, controls, **kwargs)


def evaluate(vector, target_score=None, controls=None, **kwargs):
    """Alias for :func:`evaluate_offline`."""
    return evaluate_offline(vector, target_score, controls, **kwargs)


def offline_assessment(vector, target_score=None, controls=None, **kwargs):
    """Alias for :func:`evaluate_offline`."""
    return evaluate_offline(vector, target_score, controls, **kwargs)


evaluate_compensating_controls = evaluate_offline
assess_compensating_controls = evaluate_offline
evaluate_environmental_controls = evaluate_offline
assess_environmental_controls = evaluate_offline
offline_evaluate = evaluate_offline


def _load_json(value):
    if value == "-":
        return json.load(sys.stdin)
    if isinstance(value, str) and value.lstrip().startswith(("[", "{")):
        return json.loads(value)
    if os.path.exists(value):
        with open(value) as handle:
            return json.load(handle)
    return json.loads(value)


def main(argv=None):
    """Command-line entry point for offline control assessment."""
    parser = argparse.ArgumentParser(
        prog="cvss_offline",
        description="Evaluate CVSS 3.1 compensating controls against an environmental target.",
    )
    parser.add_argument("vector_pos", nargs="?", help="CVSS 3.1 vector")
    parser.add_argument("target_pos", nargs="?", type=float, help="target environmental score")
    parser.add_argument(
        "controls_pos",
        nargs="?",
        help="JSON file, JSON text, or - for stdin containing the control list",
    )
    parser.add_argument("--vector", dest="vector_opt", help="CVSS 3.1 vector")
    parser.add_argument(
        "--target", dest="target_opt", type=float, help="target environmental score"
    )
    parser.add_argument("--controls", dest="controls_file", help="JSON file containing controls")
    parser.add_argument(
        "--controls-json", dest="controls_json", help="JSON text containing controls"
    )
    parser.add_argument(
        "--input",
        "-i",
        dest="input_file",
        help="JSON object with vector, target, and controls fields",
    )
    parser.add_argument("--max-controls", type=int, default=MAX_CONTROLS)
    parser.add_argument(
        "--no-empty",
        dest="include_empty",
        action="store_false",
        help="do not report the empty combination when the base vector already meets the target",
    )
    parser.add_argument("--pretty", action="store_true", help="indent JSON output")
    parser.set_defaults(include_empty=True)
    args = parser.parse_args(argv)

    try:
        payload = _load_json(args.input_file) if args.input_file is not None else {}
        if not isinstance(payload, Mapping):
            parser.error("input JSON must be an object")

        vector = args.vector_opt if args.vector_opt is not None else args.vector_pos
        target = args.target_opt if args.target_opt is not None else args.target_pos
        if vector is None:
            vector = payload.get("vector")
        if target is None:
            target = payload.get(
                "target", payload.get("target_score", payload.get("target_environmental_score"))
            )
        if vector is None:
            parser.error("a CVSS 3.1 vector is required")
        if target is None:
            parser.error("a target environmental score is required")

        if args.controls_json is not None:
            controls = json.loads(args.controls_json)
        elif args.controls_file is not None:
            controls = _load_json(args.controls_file)
        elif args.controls_pos is not None:
            controls = _load_json(args.controls_pos)
        elif "controls" in payload:
            controls = payload["controls"]
        else:
            controls = []

        report = evaluate_offline(
            vector,
            target,
            controls,
            max_controls=args.max_controls,
            include_empty=args.include_empty,
        )
    except (CVSSError, ValueError, OSError) as error:
        print(
            json.dumps({"error": str(error), "type": type(error).__name__}),
            file=sys.stderr,
        )
        return 2

    print(json.dumps(report.as_dict(), indent=2 if args.pretty else None))
    return 0


__all__ = [
    "MAX_CONTROLS",
    "Control",
    "CompensatingControl",
    "ControlCombination",
    "ControlConflict",
    "ControlValidationError",
    "OfflineValidationError",
    "ControlCycleError",
    "ControlReferenceError",
    "ControlMetricError",
    "OfflineAssessmentReport",
    "evaluate_offline",
    "assess_controls",
    "evaluate_controls",
    "evaluate",
    "offline_assessment",
    "evaluate_compensating_controls",
    "assess_compensating_controls",
    "evaluate_environmental_controls",
    "assess_environmental_controls",
    "offline_evaluate",
]


if __name__ == "__main__":
    sys.exit(main())
