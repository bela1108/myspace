from __future__ import absolute_import, unicode_literals

import json

from .cpe import CPE
from .cpe2_3_wfn import CPE2_3_WFN
from .comp.cpecomp import CPEComponent
from .comp.cpecomp2_3_wfn import CPEComponent2_3_WFN
from .cpeset2_3 import CPESet2_3


__all__ = [
    "ROLE_FIRMWARE",
    "ROLE_HOST",
    "ROLE_TARGET_HARDWARE",
    "ROLES",
    "STATUS_COMPATIBLE",
    "STATUS_CONTRADICTION",
    "STATUS_POSSIBLE",
    "BuildConstraint",
    "BuildConstraintChecker",
    "BuildConstraintResult",
    "BuildConstraintSet",
    "can_describe_same_artifact",
    "execute_conflict_query",
    "normalize_expression",
]


ROLE_FIRMWARE = "firmware"
ROLE_HOST = "host"
ROLE_TARGET_HARDWARE = "target_hardware"
ROLES = (ROLE_FIRMWARE, ROLE_HOST, ROLE_TARGET_HARDWARE)

STATUS_CONTRADICTION = "contradiction"
STATUS_POSSIBLE = "possible"
STATUS_COMPATIBLE = "compatible"

_TRUE = 1
_FALSE = 0
_UNKNOWN = -1

try:
    string_types = (basestring,)  # noqa: F821
except NameError:
    string_types = (str,)


class BuildConstraint(object):
    """A build constraint expressed as a forbidden conjunction."""

    def __init__(self, expression, name=None):
        self.name = name
        self.expression = normalize_expression(expression)

    @classmethod
    def from_mapping(cls, mapping):
        expression = mapping.get("expression", mapping.get("forbidden"))
        if expression is None and (
                "role" in mapping or "operator" in mapping):
            expression = mapping
        if expression is None:
            raise ValueError("Build constraint requires an expression")
        return cls(expression, mapping.get("name"))

    def as_mapping(self):
        mapping = {"expression": self.expression}
        if self.name is not None:
            mapping["name"] = self.name
        return mapping


class BuildConstraintSet(object):
    """A small, explicitly enumerated collection of build constraints."""

    def __init__(self, constraints=None):
        self.constraints = []
        for constraint in constraints or []:
            self.append(constraint)

    def append(self, constraint):
        if not isinstance(constraint, BuildConstraint):
            constraint = BuildConstraint.from_mapping(constraint)
        self.constraints.append(constraint)

    @classmethod
    def from_mapping(cls, mapping):
        if not isinstance(mapping, dict):
            raise ValueError("Constraint set mapping must be a dictionary")
        return cls(mapping.get("constraints", []))

    @classmethod
    def from_json(cls, value):
        loaded = json.loads(value)
        if isinstance(loaded, dict) and "constraints" in loaded:
            return cls.from_mapping(loaded)
        if not isinstance(loaded, list):
            raise ValueError(
                "JSON constraints must be a list or wrapper object")
        return cls(loaded)

    @classmethod
    def from_json_file(cls, path):
        with open(path, "r") as stream:
            return cls.from_json(stream.read())

    def __len__(self):
        return len(self.constraints)

    def __getitem__(self, index):
        return self.constraints[index]


class BuildConstraintResult(object):
    """Outcome of checking two role-indexed CPE declarations."""

    def __init__(self, status, conflicts=None, unsupported_branches=None):
        self.status = status
        self.conflicts = conflicts or []
        self.unsupported_branches = unsupported_branches or []

    @property
    def can_describe_same_artifact(self):
        return self.status != STATUS_CONTRADICTION

    @property
    def minimal_conflict_query(self):
        if not self.conflicts:
            return None
        return min(
            self.conflicts,
            key=lambda conflict: (
                len(conflict["predicates"]),
                _stable_key(conflict["predicates"])))

    def as_mapping(self):
        mapping = {
            "status": self.status,
            "can_describe_same_artifact": self.can_describe_same_artifact,
            "unsupported_branches": self.unsupported_branches,
        }
        if self.conflicts:
            mapping["conflicts"] = self.conflicts
            mapping["minimal_conflict_query"] = self.minimal_conflict_query
        return mapping


class BuildConstraintChecker(object):
    """Check two CPE declarations against explicit build constraints."""

    def __init__(self, constraints=None):
        if isinstance(constraints, BuildConstraintSet):
            self.constraints = constraints
        else:
            self.constraints = BuildConstraintSet(constraints)

    def check(self, first, second):
        declaration = _declaration(first, second)
        conflicts = []
        unsupported = []

        for role in ROLES:
            conflict = _direct_role_conflict(role, declaration)
            if conflict is not None:
                conflicts.append(conflict)

        for index, constraint in enumerate(self.constraints.constraints):
            state, branch = _evaluate(constraint.expression, declaration)
            branch["constraint"] = constraint.name or index
            if state == _TRUE:
                conflicts.extend(_conflicts_from_branch(branch))
            elif state == _UNKNOWN:
                unsupported.extend(_unsupported_branches(branch))

        if conflicts:
            return BuildConstraintResult(STATUS_CONTRADICTION, conflicts,
                                         unsupported)
        if unsupported:
            return BuildConstraintResult(STATUS_POSSIBLE, [], unsupported)
        return BuildConstraintResult(STATUS_COMPATIBLE)


def can_describe_same_artifact(first, second, constraints=None):
    return BuildConstraintChecker(constraints).check(first, second)


def execute_conflict_query(query, first, second):
    if not isinstance(query, dict) or "predicates" not in query:
        raise ValueError("Conflict query requires predicates")
    declaration = _declaration(first, second)
    source = query.get("source", "constraint")
    if source not in ("constraint", "cpe_disjoint"):
        raise ValueError(
            "Unknown conflict query source '{0}'".format(source))

    if source == "cpe_disjoint":
        pair = query["predicates"]
        if len(pair) != 2:
            raise ValueError("CPE disjoint query requires two predicates")
        states = [_query_predicate_relation(predicate, declaration)
                  for predicate in pair]
        return all(state == _TRUE for state in states)

    states = [_query_predicate_relation(predicate, declaration)
              for predicate in query["predicates"]]
    return all(state == _TRUE for state in states)


def normalize_expression(expression):
    if not isinstance(expression, dict):
        raise ValueError("Constraint expression must be a mapping")

    operator = expression.get("operator")
    if operator in ("all", "any"):
        return {
            "operator": operator,
            "expressions": [normalize_expression(item)
                            for item in expression["expressions"]],
        }
    if operator == "forbidden":
        return {
            "operator": operator,
            "predicates": [_normalize_predicate(item)
                           for item in expression["predicates"]],
        }
    if operator is None and "role" in expression:
        return {"operator": "forbidden",
                "predicates": [_normalize_predicate(expression)]}
    raise ValueError(
        "Unsupported constraint operator '{0}'".format(operator))


def _normalize_predicate(predicate):
    role = predicate.get("role")
    attribute = predicate.get("attribute")
    if role not in ROLES:
        raise ValueError("Invalid build role '{0}'".format(role))
    if not CPEComponent.is_valid_attribute(attribute):
        raise ValueError("Invalid CPE attribute '{0}'".format(attribute))

    value = predicate.get("value")
    if not isinstance(value, string_types) or value == "":
        raise ValueError(
            "Constraint predicate value must be a non-empty string")

    normalized = {"role": role, "attribute": attribute, "value": value}
    if "record" in predicate:
        if predicate["record"] not in ("first", "second"):
            raise ValueError(
                "Predicate record must be 'first' or 'second'")
        normalized["record"] = predicate["record"]
    return normalized


def _declaration(first, second):
    records = []
    for record in (first, second):
        if not isinstance(record, dict):
            raise ValueError(
                "CPE declaration must be a role-indexed mapping")
        normalized = {}
        for role in ROLES:
            value = record.get(role)
            if value is not None:
                normalized[role] = _as_wfn(value)
        records.append(normalized)
    return tuple(records)


def _as_wfn(value):
    if hasattr(value, "as_wfn"):
        if value.VERSION != CPE.VERSION_2_3:
            raise ValueError("Only CPE 2.3 declarations are supported")
        return CPE2_3_WFN(value.as_wfn())
    return CPE2_3_WFN(CPE(value, CPE.VERSION_2_3).as_wfn())


def _direct_role_conflict(role, declaration):
    if not all(role in record for record in declaration):
        return None

    source = declaration[0][role]
    target = declaration[1][role]
    for attribute, relation in CPESet2_3.compare_wfns(source, target):
        if relation != CPESet2_3.LOGICAL_VALUE_DISJOINT:
            continue

        predicates = []
        for record_name, cpe in (("first", source), ("second", target)):
            predicates.append({
                "record": record_name,
                "role": role,
                "attribute": attribute,
                "value": _attribute_value(cpe, attribute),
            })
        return {
            "source": "cpe_disjoint",
            "role": role,
            "attribute": attribute,
            "predicates": predicates,
        }
    return None


def _evaluate(expression, declaration):
    operator = expression["operator"]
    if operator == "forbidden":
        return _evaluate_forbidden(expression["predicates"], declaration)

    child_results = [_evaluate(child, declaration)
                     for child in expression["expressions"]]
    states = [state for state, branch in child_results]
    if operator == "all":
        state = _combine_all(states)
    else:
        state = _combine_any(states)

    return state, {
        "source": "constraint",
        "operator": operator,
        "state": _state_name(state),
        "branches": [branch for state, branch in child_results],
    }


def _evaluate_forbidden(predicates, declaration):
    leaf_results = [_evaluate_leaf(predicate, declaration)
                    for predicate in predicates]
    states = [state for state, branch in leaf_results]
    state = _combine_all(states)
    branch = {
        "source": "constraint",
        "operator": "forbidden",
        "state": _state_name(state),
        "predicates": predicates,
        "branches": [branch for state, branch in leaf_results],
    }
    return state, branch


def _evaluate_leaf(predicate, declaration):
    record_index = 1 if predicate.get("record") == "second" else 0
    role = predicate["role"]
    if role not in declaration[record_index]:
        return _UNKNOWN, _leaf_branch(predicate, _UNKNOWN, "missing_role")

    cpe = declaration[record_index][role]
    actual = _attribute_value(cpe, predicate["attribute"])
    state = _relation(actual, predicate["value"])
    return state, _leaf_branch(predicate, state)


def _query_predicate_relation(predicate, declaration):
    _normalize_predicate(predicate)
    record_index = 1 if predicate.get("record") == "second" else 0
    role = predicate["role"]
    if role not in declaration[record_index]:
        return _UNKNOWN
    cpe = declaration[record_index][role]
    actual = _attribute_value(cpe, predicate["attribute"])
    return _relation(actual, predicate["value"])


def _relation(actual, expected):
    if actual == CPEComponent2_3_WFN.VALUE_ANY:
        return _UNKNOWN
    relation = CPESet2_3._compare(actual, expected)
    if relation == CPESet2_3.LOGICAL_VALUE_DISJOINT:
        return _FALSE
    if relation == CPESet2_3.LOGICAL_VALUE_EQUAL:
        return _TRUE
    return _UNKNOWN


def _attribute_value(cpe, attribute):
    value = cpe.get_attribute_values(attribute)[0]
    if len(value) > 1 and value.startswith('"') and value.endswith('"'):
        return value[1:-1]
    return value


def _combine_all(states):
    if _FALSE in states:
        return _FALSE
    if _UNKNOWN in states:
        return _UNKNOWN
    return _TRUE


def _combine_any(states):
    if _TRUE in states:
        return _TRUE
    if _UNKNOWN in states:
        return _UNKNOWN
    return _FALSE


def _leaf_branch(predicate, state, reason=None):
    branch = {
        "source": "constraint",
        "predicate": predicate,
        "state": _state_name(state),
    }
    if reason is not None:
        branch["reason"] = reason
    return branch


def _conflicts_from_branch(branch):
    if branch["operator"] == "forbidden":
        if branch["state"] != "true":
            return []
        predicates = _minimal_predicates(branch)
        return [{
            "source": "constraint",
            "constraint": branch["constraint"],
            "predicates": predicates,
        }]

    if branch["state"] != "true":
        return []
    conflicts = []
    for child in branch["branches"]:
        if child["state"] != "true":
            continue
        child["constraint"] = branch["constraint"]
        conflicts.extend(_conflicts_from_branch(child))
    return conflicts


def _minimal_predicates(branch):
    predicates = []
    for predicate in branch["predicates"]:
        if predicate not in predicates:
            predicates.append(predicate)
    return predicates


def _unsupported_branches(branch):
    if branch["source"] != "constraint":
        return [branch] if branch["state"] == "unsupported" else []

    if branch["operator"] == "forbidden":
        if branch["state"] != "unsupported":
            return []
        return [branch]

    if branch["operator"] == "any" and branch["state"] == "true":
        return []

    branches = []
    for child in branch["branches"]:
        branches.extend(_unsupported_branches(child))
    return branches


def _state_name(state):
    if state == _TRUE:
        return "true"
    if state == _FALSE:
        return "false"
    return "unsupported"


def _stable_key(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False)
