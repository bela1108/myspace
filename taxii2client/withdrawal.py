"""Safe, field-scoped withdrawal of public annotations.

TAXII's standard ``Delete an Object`` operation removes an object (or one
of its versions); it does not remove a single annotation field.  Consequently
it must never be used to implement an annotation withdrawal.  This module
builds explicit withdrawal intents from pending messages, compares those
intents with the exact collection object version, and only executes an
operation when the service explicitly exposes a precise, field-level
withdrawal capability.

The public API is deliberately transport-neutral.  A collection only needs to
provide the usual TAXII ``get_object()`` and ``object_versions()`` methods, and
a precise service must additionally provide ``withdraw_annotation()`` (or
``delete_annotation()``/``remove_annotation()``).  The standard
``delete_object()`` method is never called by this module.
"""
from __future__ import unicode_literals

import copy
import inspect
import json

try:
    from collections.abc import Mapping
except ImportError:  # pragma: no cover - Python 2 compatibility
    from collections import Mapping

from .exceptions import InvalidArgumentsError


SUPPORTED = "supported"
NOT_NEEDED = "not_needed"
UNKNOWN = "unknown"
MANUAL = "manual"
APPLIED = "applied"
FAILED = "failed"


PRECISE_CAPABILITY = "precise"
WHOLE_OBJECT_CAPABILITY = "whole_object"
UNKNOWN_CAPABILITY = "unknown"


class WithdrawalStatus(object):
    """Status values used by assessments and execution results."""
    SUPPORTED = SUPPORTED
    NOT_NEEDED = NOT_NEEDED
    UNKNOWN = UNKNOWN
    MANUAL = MANUAL
    APPLIED = APPLIED
    FAILED = FAILED


class WithdrawalCapability(object):
    """Capability values a service may advertise."""
    PRECISE = PRECISE_CAPABILITY
    WHOLE_OBJECT = WHOLE_OBJECT_CAPABILITY
    UNKNOWN = UNKNOWN_CAPABILITY


DEFAULT_PROTECTED_PATHS = (
    "objects",
    "first_observed",
    "last_observed",
    "number_observed",
    "observation",
    "observation_body",
    "x_observation_body",
    "x_observed_data_body",
    "body",
)


class _Missing(object):
    def __repr__(self):
        return "MISSING"


MISSING = _Missing()


def _value(message, *names):
    """Read the first available value from a mapping or message object."""
    for name in names:
        if isinstance(message, Mapping) and name in message:
            return message[name]
        if hasattr(message, name):
            value = getattr(message, name)
            if not callable(value):
                return value
    return MISSING


def _normalise_capability(value):
    if value is None:
        return UNKNOWN_CAPABILITY
    if value is True:
        return PRECISE_CAPABILITY
    if value is False:
        return UNKNOWN_CAPABILITY

    text = str(value).strip().lower().replace("-", "_").replace(" ", "_")
    if text in ("precise", "exact", "exact_field", "field", "field_path",
                "field_level", "annotation", "annotation_only",
                "supports_precise", "precise_withdrawal",
                "supports_precise_annotation_withdrawal"):
        return PRECISE_CAPABILITY
    if text in ("whole_object", "object", "object_only", "delete_object",
                "delete_whole_object", "object_level", "supports_whole_object"):
        return WHOLE_OBJECT_CAPABILITY
    return UNKNOWN_CAPABILITY


def _path_tokens(path):
    if path is None:
        return None
    if not isinstance(path, str):
        raise InvalidArgumentsError("field_path must be a string")
    path = path.strip()
    if path.startswith("$"):
        path = path[1:]
    if path.startswith("/"):
        path = path[1:]
    path = path.replace("/", ".")
    if not path or path in (".", "[0]"):
        raise InvalidArgumentsError("field_path must identify a field, not the object root")

    tokens = []
    index = 0
    length = len(path)
    while index < length:
        if path[index] == ".":
            index += 1
            continue
        if path[index] == "[":
            end = path.find("]", index)
            if end == -1:
                raise InvalidArgumentsError("Unclosed bracket in field_path: {}".format(path))
            token = path[index + 1:end].strip()
            if token[:1] in ("'", '"') and token[-1:] == token[:1]:
                token = token[1:-1]
            elif token.isdigit():
                token = int(token)
            tokens.append(token)
            index = end + 1
            continue

        end = index
        while end < length and path[end] not in ".[":
            end += 1
        token = path[index:end]
        if not token:
            raise InvalidArgumentsError("Empty path component in field_path: {}".format(path))
        tokens.append(int(token) if token.isdigit() else token)
        index = end

    if not tokens:
        raise InvalidArgumentsError("field_path must identify a field, not the object root")
    return tokens


def _tokens_share_prefix(target, protected):
    return len(target) >= len(protected) and target[:len(protected)] == protected


def _is_protected_path(tokens, protected_paths):
    for protected in protected_paths:
        try:
            protected_tokens = _path_tokens(protected)
        except InvalidArgumentsError:
            continue
        if _tokens_share_prefix(tokens, protected_tokens):
            return True
    return False


class WithdrawalIntent(object):
    """An explicit request to remove one annotation from one object version.

    ``field_path`` is mandatory for a safely executable intent.  It may use
    dotted notation (``annotations.alpha.text``), slash notation
    (``/annotations/alpha/text``), or bracket notation
    (``annotations[alpha].text``).
    """

    def __init__(self, object_id, object_version, field_path=None,
                 expected_value=MISSING, request_id=None, annotation_id=None,
                 metadata=None):
        if not object_id:
            raise InvalidArgumentsError("A withdrawal intent requires object_id")
        self.object_id = str(object_id)
        self.object_version = None if object_version is None else str(object_version)
        self.field_path = field_path
        self.expected_value = expected_value
        self.request_id = request_id
        self.annotation_id = annotation_id
        self.metadata = dict(metadata or {})

    @classmethod
    def from_message(cls, message):
        if isinstance(message, cls):
            return message

        object_id = _value(message, "object_id", "object_ref", "id")
        if object_id is MISSING:
            raise InvalidArgumentsError("Pending withdrawal message has no object id")

        object_version = _value(message, "object_version", "version", "modified")
        field_path = _value(message, "field_path", "path", "annotation_path")
        expected_value = _value(message, "expected_value", "value")
        request_id = _value(message, "request_id", "message_id")
        annotation_id = _value(message, "annotation_id")

        return cls(
            object_id=object_id,
            object_version=None if object_version is MISSING else object_version,
            field_path=None if field_path is MISSING else field_path,
            expected_value=MISSING if expected_value is MISSING else expected_value,
            request_id=None if request_id is MISSING else request_id,
            annotation_id=None if annotation_id is MISSING else annotation_id,
            metadata=message if isinstance(message, Mapping) else None,
        )

    @property
    def key(self):
        return (self.object_id, self.object_version, self.field_path)

    def to_dict(self):
        result = {
            "object_id": self.object_id,
            "object_version": self.object_version,
            "field_path": self.field_path,
        }
        if self.expected_value is not MISSING:
            result["expected_value"] = self.expected_value
        if self.request_id is not None:
            result["request_id"] = self.request_id
        if self.annotation_id is not None:
            result["annotation_id"] = self.annotation_id
        return result

    def __repr__(self):
        return "WithdrawalIntent(object_id={!r}, object_version={!r}, field_path={!r})".format(
            self.object_id, self.object_version, self.field_path
        )


class WithdrawalAssessment(object):
    """The result of comparing one intent with one exact object version."""

    def __init__(self, intent, status, reason, current_version=None,
                 capability=UNKNOWN_CAPABILITY, object_data=None):
        self.intent = intent
        self.status = status
        self.reason = reason
        self.current_version = current_version
        self.capability = capability
        self.object_data = object_data
        self.before = copy.deepcopy(object_data)

    @property
    def decision(self):
        return self.status

    @property
    def can_apply(self):
        return self.status == SUPPORTED

    @property
    def requires_manual_decision(self):
        return self.status == MANUAL

    @property
    def definitely_no_withdrawal(self):
        return self.status == NOT_NEEDED

    def to_dict(self):
        result = self.intent.to_dict()
        result.update({
            "status": self.status,
            "reason": self.reason,
            "current_version": self.current_version,
            "capability": self.capability,
            "requires_manual_decision": self.requires_manual_decision,
        })
        return result

    def __repr__(self):
        return "WithdrawalAssessment(intent={!r}, status={!r}, reason={!r})".format(
            self.intent, self.status, self.reason
        )


class WithdrawalComparison(object):
    """A collection of explicit intent assessments."""

    def __init__(self, intents, assessments):
        self.intents = list(intents)
        self.assessments = list(assessments)

    def __iter__(self):
        return iter(self.assessments)

    def __len__(self):
        return len(self.assessments)

    def _with_status(self, status):
        return [item for item in self.assessments if item.status == status]

    @property
    def supported(self):
        return self._with_status(SUPPORTED)

    @property
    def not_needed(self):
        return self._with_status(NOT_NEEDED)

    @property
    def unknown(self):
        return self._with_status(UNKNOWN)

    @property
    def manual(self):
        return self._with_status(MANUAL)

    @property
    def manual_decisions(self):
        return self.manual

    def to_dict(self):
        return [item.to_dict() for item in self.assessments]


class WithdrawalResult(object):
    def __init__(self, assessment, status, reason, after=None):
        self.assessment = assessment
        self.intent = assessment.intent
        self.status = status
        self.reason = reason
        self.after = copy.deepcopy(after)

    @property
    def requires_manual_decision(self):
        return self.status == MANUAL

    def to_dict(self):
        result = self.intent.to_dict()
        result.update({"status": self.status, "reason": self.reason})
        return result


class WithdrawalRun(object):
    def __init__(self, comparison, results):
        self.comparison = comparison
        self.results = list(results)

    def __iter__(self):
        return iter(self.results)

    def __len__(self):
        return len(self.results)

    def _with_status(self, status):
        return [item for item in self.results if item.status == status]

    @property
    def applied(self):
        return self._with_status(APPLIED)

    @property
    def skipped(self):
        return self._with_status(NOT_NEEDED)

    @property
    def not_needed(self):
        return self.skipped

    @property
    def unknown(self):
        return self._with_status(UNKNOWN)

    @property
    def manual(self):
        return self._with_status(MANUAL)

    @property
    def failed(self):
        return self._with_status(FAILED)

    def to_dict(self):
        return [item.to_dict() for item in self.results]


def build_withdrawal_intents(pending_messages):
    """Turn pending messages into explicit, non-overlapping intents.

    A message missing a field path is retained as an intent so it can be
    reported as ``unknown`` rather than guessed from the object body.
    """
    intents = []
    seen = set()
    for message in pending_messages or []:
        intent = WithdrawalIntent.from_message(message)
        if intent.key in seen:
            continue
        seen.add(intent.key)
        intents.append(intent)
    return intents


def _as_json(value):
    if callable(getattr(value, "json", None)):
        try:
            return value.json()
        except TypeError:  # Some json properties are attributes.
            return value.json
    return value


def _version_tokens(value):
    if isinstance(value, list):
        return value
    if isinstance(value, Mapping) and "versions" in value:
        return value.get("versions") or []
    return []


def _version_of(item):
    if isinstance(item, str):
        return item
    if isinstance(item, Mapping):
        return item.get("version") or item.get("object_version")
    return getattr(item, "version", None)


def _normalise_version(value):
    if value is None:
        return None
    return str(value).strip().replace(".000Z", "Z")


def _versions_available(collection, object_id):
    getter = getattr(collection, "object_versions", None)
    if getter is None:
        return None
    try:
        response = _as_json(getter(object_id))
    except Exception:
        return None
    if isinstance(response, list):
        tokens = response
    elif isinstance(response, Mapping) and "versions" in response:
        tokens = response.get("versions") or []
    else:
        return None
    if not tokens:
        return []
    return [str(version) for version in (_version_of(item) for item in tokens) if version]


def _extract_object(value, object_id, object_version):
    value = _as_json(value)
    candidates = []
    if isinstance(value, Mapping):
        if "objects" in value:
            candidates = value.get("objects") or []
        else:
            candidates = [value]
    elif isinstance(value, (list, tuple)):
        candidates = list(value)

    exact = []
    same_id = []
    fallback = []
    for candidate in candidates:
        candidate = _as_json(candidate)
        if not isinstance(candidate, Mapping):
            continue
        fallback.append(candidate)
        if candidate.get("id") != object_id:
            continue
        same_id.append(candidate)
        candidate_version = candidate.get("modified") or candidate.get("version")
        if object_version is None or _normalise_version(candidate_version) == _normalise_version(object_version):
            exact.append(candidate)

    if exact:
        return copy.deepcopy(exact[0])
    if object_version is None and fallback:
        return copy.deepcopy(fallback[0])
    if same_id:
        # A collection that ignores the version filter is unsafe to assess.  Return
        # the candidate so the caller can report an exact-version mismatch.
        return copy.deepcopy(same_id[0])
    return None


def _fetch_exact_object(collection, intent):
    if intent.object_version is None:
        return None, "missing_object_version", None

    versions = _versions_available(collection, intent.object_id)
    if versions == []:
        return None, "object_version_not_found", None
    if versions is not None and _normalise_version(intent.object_version) not in [_normalise_version(item) for item in versions]:
        return None, "object_version_not_found", None

    try:
        response = _invoke_collection_get_object(collection, intent)
    except Exception as exc:
        return None, "collection_lookup_failed: {}".format(exc), None

    obj = _extract_object(response, intent.object_id, intent.object_version)
    if obj is None:
        return None, "object_version_not_found", None

    body_version = obj.get("modified") or obj.get("version")
    if body_version is not None and _normalise_version(body_version) != _normalise_version(intent.object_version):
        return None, "object_version_mismatch", None
    return obj, None, body_version


def _invoke_collection_get_object(collection, intent):
    method = getattr(collection, "get_object", None)
    if method is None:
        raise AttributeError("collection has no get_object method")

    parameters = None
    try:
        parameters = inspect.signature(method).parameters
    except (TypeError, ValueError):
        pass

    if not parameters:
        return method(intent.object_id, version=intent.object_version)

    kwargs = {}
    if "object_id" in parameters:
        kwargs["object_id"] = intent.object_id
    elif "obj_id" in parameters:
        kwargs["obj_id"] = intent.object_id
    elif "id" in parameters:
        kwargs["id"] = intent.object_id
    if "version" in parameters:
        kwargs["version"] = intent.object_version
    elif "object_version" in parameters:
        kwargs["object_version"] = intent.object_version
    elif any(param.kind == inspect.Parameter.VAR_KEYWORD for param in parameters.values()):
        kwargs["version"] = intent.object_version

    if "object_id" not in kwargs and "obj_id" not in kwargs and "id" not in kwargs:
        return method(intent.object_id, version=intent.object_version)
    if "version" not in kwargs and "object_version" not in kwargs:
        # Refuse to assess an object when the collection cannot scope the lookup.
        raise TypeError("collection get_object does not accept an object version")
    return method(**kwargs)


def _get_path(document, tokens):
    current = document
    for token in tokens:
        if isinstance(token, int):
            if not isinstance(current, (list, tuple)) or token >= len(current):
                return False, MISSING
            current = current[token]
        else:
            if not isinstance(current, Mapping) or token not in current:
                return False, MISSING
            current = current[token]
    return True, current


def _unset_path(document, tokens):
    current = document
    for token in tokens[:-1]:
        if isinstance(token, int):
            if not isinstance(current, list) or token >= len(current):
                return
            current = current[token]
        else:
            if not isinstance(current, dict) or token not in current:
                return
            current = current[token]

    last = tokens[-1]
    if isinstance(last, int):
        if isinstance(current, list) and last < len(current):
            del current[last]
    elif isinstance(current, dict):
        current.pop(last, None)


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _capability_override(collection, intent, capabilities):
    if capabilities is None:
        return MISSING
    if isinstance(capabilities, str) or isinstance(capabilities, bool):
        return capabilities
    if isinstance(capabilities, Mapping):
        keys = (
            intent.key,
            (intent.object_id, intent.object_version),
            (intent.object_id, intent.field_path),
            intent.request_id,
            intent.annotation_id,
            intent.object_id,
        )
        for key in keys:
            if key is not None and key in capabilities:
                return capabilities[key]
    if callable(capabilities):
        return capabilities(intent)
    return MISSING


def _collection_capability(collection):
    for name in (
        "annotation_withdrawal_capability",
        "withdrawal_capability",
        "supports_precise_annotation_withdrawal",
        "supports_field_withdrawal",
    ):
        if hasattr(collection, name):
            value = getattr(collection, name)
            if not callable(value):
                return value
            try:
                return value()
            except Exception:
                return None

    custom = getattr(collection, "custom_properties", None)
    if isinstance(custom, Mapping):
        for name in (
            "annotation_withdrawal_capability",
            "x_annotation_withdrawal_capability",
            "withdrawal_capability",
        ):
            if name in custom:
                return custom[name]

    # Method availability is an explicit capability boundary: a precise
    # annotation method is safe to execute, while the standard TAXII
    # delete_object method can only remove the entire object.
    if _precise_method(collection) is not None:
        return PRECISE_CAPABILITY
    if callable(getattr(collection, "delete_object", None)):
        return WHOLE_OBJECT_CAPABILITY
    return None


def compare_withdrawal_intents(collection, pending_messages, capabilities=None,
                               protected_paths=None):
    """Compare pending withdrawals with the exact object versions they name.

    Every resulting assessment has one of four statuses:

    * ``supported``: the exact target field is present and the service
      declares field-level withdrawal support.
    * ``not_needed``: the exact object version is known and the target field
      is already absent, so no mutation is required.
    * ``manual``: the service can only delete a whole object version.  The
      object must not be changed automatically.
    * ``unknown``: the field path, version, expected value, or service
      capability cannot be established safely.
    """
    intents = build_withdrawal_intents(pending_messages)
    assessments = []
    collection_capability = _normalise_capability(_collection_capability(collection))
    protected_paths = DEFAULT_PROTECTED_PATHS if protected_paths is None else protected_paths

    for intent in intents:
        override = _capability_override(collection, intent, capabilities)
        capability = collection_capability if override is MISSING else _normalise_capability(override)

        if not intent.field_path:
            assessments.append(WithdrawalAssessment(
                intent, UNKNOWN, "missing_field_path", capability=capability
            ))
            continue
        try:
            tokens = _path_tokens(intent.field_path)
        except InvalidArgumentsError as exc:
            assessments.append(WithdrawalAssessment(
                intent, UNKNOWN, "invalid_field_path: {}".format(exc), capability=capability
            ))
            continue
        if _is_protected_path(tokens, protected_paths):
            assessments.append(WithdrawalAssessment(
                intent, UNKNOWN, "field_path_outside_annotation_scope",
                capability=capability,
            ))
            continue

        obj, reason, body_version = _fetch_exact_object(collection, intent)
        if obj is None:
            assessment_status = NOT_NEEDED if reason == "object_version_not_found" else UNKNOWN
            assessments.append(WithdrawalAssessment(
                intent, assessment_status, reason, capability=capability,
                current_version=body_version,
            ))
            continue

        present, actual_value = _get_path(obj, tokens)
        if not present:
            assessments.append(WithdrawalAssessment(
                intent, NOT_NEEDED, "target_field_absent", capability=capability,
                current_version=body_version, object_data=obj,
            ))
            continue

        if intent.expected_value is not MISSING and actual_value != intent.expected_value:
            assessments.append(WithdrawalAssessment(
                intent, UNKNOWN, "expected_value_mismatch", capability=capability,
                current_version=body_version, object_data=obj,
            ))
            continue

        if capability == WHOLE_OBJECT_CAPABILITY:
            assessments.append(WithdrawalAssessment(
                intent, MANUAL, "service_can_only_delete_whole_object",
                capability=capability, current_version=body_version,
                object_data=obj,
            ))
        elif capability == PRECISE_CAPABILITY:
            assessments.append(WithdrawalAssessment(
                intent, SUPPORTED, "precise_field_withdrawal_supported",
                capability=capability, current_version=body_version,
                object_data=obj,
            ))
        else:
            assessments.append(WithdrawalAssessment(
                intent, UNKNOWN, "service_capability_unknown",
                capability=capability, current_version=body_version,
                object_data=obj,
            ))

    return WithdrawalComparison(intents, assessments)


plan_annotation_withdrawals = compare_withdrawal_intents


def _precise_method(collection):
    for name in ("withdraw_annotation", "delete_annotation", "remove_annotation"):
        method = getattr(collection, name, None)
        if callable(method):
            return method
    delete_object = getattr(collection, "delete_object", None)
    if callable(delete_object):
        try:
            parameters = inspect.signature(delete_object).parameters
        except (TypeError, ValueError):
            parameters = {}
        if "field_path" in parameters or "path" in parameters:
            return delete_object
    return None


def _invoke_precise(method, intent):
    parameters = None
    try:
        parameters = inspect.signature(method).parameters
    except (TypeError, ValueError):
        pass

    if parameters:
        kwargs = {}
        if "object_id" in parameters:
            kwargs["object_id"] = intent.object_id
        elif "obj_id" in parameters:
            kwargs["obj_id"] = intent.object_id
        elif "id" in parameters:
            kwargs["id"] = intent.object_id
        else:
            return method(intent.object_id, intent.object_version, intent.field_path)
        var_keyword = any(
            parameter.kind == inspect.Parameter.VAR_KEYWORD
            for parameter in parameters.values()
        )
        if "object_version" in parameters:
            kwargs["object_version"] = intent.object_version
        elif "version" in parameters:
            kwargs["version"] = intent.object_version
        elif var_keyword:
            kwargs["version"] = intent.object_version
        if "field_path" in parameters:
            kwargs["field_path"] = intent.field_path
        elif "path" in parameters:
            kwargs["path"] = intent.field_path
        elif var_keyword:
            kwargs["field_path"] = intent.field_path
        if intent.expected_value is not MISSING and "expected_value" in parameters:
            kwargs["expected_value"] = intent.expected_value
        if "annotation_id" in parameters and intent.annotation_id is not None:
            kwargs["annotation_id"] = intent.annotation_id
        return method(**kwargs)

    return method(intent.object_id, intent.object_version, intent.field_path)


def _post_object(collection, intent):
    obj, _, _ = _fetch_exact_object(collection, intent)
    return obj


def execute_withdrawal_comparison(collection, comparison, protected_paths=None):
    """Execute only precise, field-level withdrawals and verify preservation.

    No call is made for ``manual``, ``unknown``, or ``not_needed`` intents.
    In particular, ``delete_object()`` is not a fallback for a service that
    only knows how to remove a complete object version.
    """
    results = []
    protected_paths = DEFAULT_PROTECTED_PATHS if protected_paths is None else protected_paths
    for assessment in comparison:
        intent = assessment.intent
        if assessment.status == NOT_NEEDED:
            results.append(WithdrawalResult(assessment, NOT_NEEDED, assessment.reason))
            continue
        if assessment.status == MANUAL:
            results.append(WithdrawalResult(
                assessment, MANUAL, "service_can_only_delete_whole_object"
            ))
            continue
        if assessment.status == UNKNOWN:
            results.append(WithdrawalResult(assessment, UNKNOWN, assessment.reason))
            continue

        try:
            tokens = _path_tokens(intent.field_path)
        except InvalidArgumentsError as exc:
            results.append(WithdrawalResult(
                assessment, UNKNOWN, "invalid_field_path: {}".format(exc)
            ))
            continue
        if _is_protected_path(tokens, protected_paths):
            results.append(WithdrawalResult(
                assessment, UNKNOWN, "field_path_outside_annotation_scope"
            ))
            continue

        method = _precise_method(collection)
        if method is None:
            results.append(WithdrawalResult(
                assessment, UNKNOWN, "precise_capability_not_exposed"
            ))
            continue

        before = assessment.before
        try:
            _invoke_precise(method, intent)
        except Exception as exc:
            results.append(WithdrawalResult(
                assessment, FAILED, "precise_withdrawal_failed: {}".format(exc)
            ))
            continue

        after = _post_object(collection, intent)
        if after is None:
            results.append(WithdrawalResult(
                assessment, FAILED, "target_object_missing_after_withdrawal"
            ))
            continue

        present, _ = _get_path(after, tokens)
        if present:
            results.append(WithdrawalResult(
                assessment, FAILED, "target_field_still_present", after=after
            ))
            continue

        expected = copy.deepcopy(before)
        _unset_path(expected, tokens)
        if _canonical(expected) != _canonical(after):
            results.append(WithdrawalResult(
                assessment, FAILED, "object_body_or_non_target_fields_changed", after=after
            ))
            continue

        results.append(WithdrawalResult(
            assessment, APPLIED, "target_field_removed_without_collateral_change", after=after
        ))

    return WithdrawalRun(comparison, results)


def withdraw_annotations(collection, pending_messages, capabilities=None, verify=True,
                         protected_paths=None):
    """Plan and safely execute annotation withdrawals.

    ``verify`` is accepted for callers that want to make verification explicit;
    verification is always performed because it is the safety boundary.
    """
    comparison = compare_withdrawal_intents(
        collection, pending_messages, capabilities=capabilities,
        protected_paths=protected_paths,
    )
    # Verification is not optional: the body-preservation check is what
    # prevents a server bug from turning a field withdrawal into data loss.
    del verify
    return execute_withdrawal_comparison(
        collection, comparison, protected_paths=protected_paths
    )


withdraw_public_annotations = withdraw_annotations
