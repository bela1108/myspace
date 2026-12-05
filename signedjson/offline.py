# -*- coding: utf-8 -*-

"""Offline signature checks and scope comparisons for signed JSON.

The helpers in this module verify a signature without contacting any key
server. They also make the distinction between the payload that was actually
signed and metadata that was added later (for example ``unsigned`` data or an
extra column appended during an export).
"""

import copy
from typing import Any, Dict, Iterable, List, Mapping, Tuple, Union

from canonicaljson import encode_canonical_json

from signedjson.sign import (
    JsonDict,
    SignatureVerifyException,
    _iter_json_paths,
    _normalise_blacklist,
    _normalise_path,
    _remove_path,
    _signed_payload_copy,
    get_signed_json_scope as _get_signed_json_scope,
    verify_signed_json,
)

Path = Tuple[Union[str, int], ...]

__all__ = [
    "OfflineCheckResult",
    "check_signed_json",
    "check_signed_json_offline",
    "format_json_path",
    "get_signed_json_scope",
    "verify_signed_json_offline",
]


class OfflineCheckResult(dict):
    """A result mapping whose entries can also be read as attributes."""

    def __getattr__(self, name):
        # type: (str) -> Any
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name)


def format_json_path(path):
    # type: (Path) -> str
    """Format a JSON path for display and result dictionaries."""
    formatted = ""
    for part in path:
        if isinstance(part, int):
            formatted += "[%d]" % part
        else:
            if formatted:
                formatted += "."
            formatted += part
    return formatted


def _resolve_path(value, path):
    # type: (Any, Path) -> Any
    """Return the value at a JSON path or raise ``KeyError``."""
    current = value
    for part in path:
        if isinstance(current, dict):
            if part not in current:
                raise KeyError(part)
            current = current[part]
        elif isinstance(current, list):
            if not isinstance(part, int) or part < 0 or part >= len(current):
                raise KeyError(part)
            current = current[part]
        else:
            raise KeyError(part)
    return current


def _path_exists(value, path):
    # type: (Any, Path) -> bool
    try:
        _resolve_path(value, path)
    except (KeyError, TypeError):
        return False
    return True


def _is_within(path, parent):
    # type: (Path, Path) -> bool
    return len(path) >= len(parent) and path[: len(parent)] == parent


def _is_covered(path, described_paths):
    # type: (Path, Iterable[Path]) -> bool
    for described_path in described_paths:
        if _is_within(path, described_path) or _is_within(described_path, path):
            return True
    return False


def _normalise_described_scope(described_scope):
    # type: (Any) -> List[Tuple[Path, bool, Any]]
    """Turn a scope description into ``(path, has_expected, expected)`` items.

    Accepted forms are a mapping of paths to expected values, an iterable of
    paths, or an iterable of mappings containing ``path``/``field``/``name``
    and optionally ``value`` or ``expected``.
    """
    if described_scope is None:
        return []

    if isinstance(described_scope, Mapping):
        return [
            (_normalise_path(path), True, copy.deepcopy(expected))
            for path, expected in described_scope.items()
        ]

    if isinstance(described_scope, (str, int, tuple)):
        return [(_normalise_path(described_scope), False, None)]

    described = []
    for item in described_scope:
        if isinstance(item, Mapping):
            path = item.get("path", item.get("field", item.get("name")))
            if path is None:
                raise ValueError("described_scope entries need a path, field or name")
            if "value" in item:
                described.append(
                    (_normalise_path(path), True, copy.deepcopy(item["value"]))
                )
            elif "expected" in item:
                described.append(
                    (_normalise_path(path), True, copy.deepcopy(item["expected"]))
                )
            else:
                described.append((_normalise_path(path), False, None))
        else:
            described.append((_normalise_path(item), False, None))
    return described


def _format_scope(scope):
    # type: (Mapping[Path, Any]) -> Dict[str, Any]
    return {
        format_json_path(path): copy.deepcopy(value)
        for path, value in sorted(
            scope.items(), key=lambda pair: format_json_path(pair[0])
        )
    }


def _flatten_scope(value):
    # type: (Any) -> Dict[Path, Any]
    return {path: item for path, item in _iter_json_paths(value)}


def _resolve_described_path(
    path, signed_payload, unsigned_payload, source, blacklist_paths
):
    # type: (Path, JsonDict, Any, JsonDict, Iterable[Path]) -> Tuple[str, Any]
    """Classify one described path as signed, unsigned, blacklisted or missing."""
    try:
        return "signed", _resolve_path(signed_payload, path)
    except (KeyError, TypeError):
        pass

    unsigned_path = path[1:] if path and path[0] == "unsigned" else path
    if unsigned_payload is not None:
        try:
            return "unsigned", _resolve_path(unsigned_payload, unsigned_path)
        except (KeyError, TypeError):
            pass

    if _path_exists(source, path) and any(
        _is_within(path, blacklisted) for blacklisted in blacklist_paths
    ):
        return "blacklisted", _resolve_path(source, path)

    return "missing", None


def check_signed_json(
    json_object, signature_name, verify_key, blacklist=None, described_scope=None
):
    # type: (JsonDict, str, Any, Any, Any) -> OfflineCheckResult
    """Check a signed JSON object offline and compare it with an index scope.

    The blacklist is applied to a review copy only. The input object, including
    its signed public metadata, is left unchanged. Missing attachments or other
    optional described fields are reported separately and do not by themselves
    make an otherwise valid signature invalid.

    Args:
        json_object: The signed JSON object to inspect.
        signature_name: The entity whose signature should be checked.
        verify_key: The key to verify the signature with.
        blacklist: Field paths to remove from the review copy before checking.
        described_scope: The scope claimed by the later index description.

    Returns:
        An :class:`OfflineCheckResult` containing the verification result, the
        fields actually signed, the fields not confirmed by the signer, and
        the evidence retained from the signed payload.
    """
    source = copy.deepcopy(json_object)
    review = copy.deepcopy(json_object)
    blacklist_paths = _normalise_blacklist(blacklist)
    for path in blacklist_paths:
        _remove_path(review, path)

    verified = True
    error = None
    try:
        verify_signed_json(review, signature_name, verify_key)
    except Exception as exc:
        verified = False
        error = "%s: %s" % (type(exc).__name__, exc)

    signed_payload = _signed_payload_copy(review)
    unsigned_payload = review.get("unsigned")
    signed_scope = _flatten_scope(signed_payload)
    if isinstance(unsigned_payload, (dict, list)):
        unsigned_scope = _flatten_scope(unsigned_payload)
    elif unsigned_payload is None:
        unsigned_scope = {}
    else:
        unsigned_scope = {("unsigned",): copy.deepcopy(unsigned_payload)}

    described = _normalise_described_scope(described_scope)
    described_paths = [path for path, _, _ in described]

    key_id = "%s:%s" % (verify_key.alg, verify_key.version)
    signatures = source.get("signatures", {})
    signature_b64 = None
    if isinstance(signatures, Mapping):
        signature_for_name = signatures.get(signature_name, {})
        if isinstance(signature_for_name, Mapping):
            signature_b64 = signature_for_name.get(key_id)

    comparisons = []
    signer_confirmed = {}
    unconfirmed = {}
    missing = []
    value_mismatches = []

    for path, has_expected, expected in described:
        status, value = _resolve_described_path(
            path, signed_payload, unsigned_payload, source, blacklist_paths
        )
        if status == "signed" and has_expected and value != expected and verified:
            status = "signed_value_mismatch"
            value_mismatches.append(format_json_path(path))
        elif status in ("signed", "signed_value_mismatch") and not verified:
            status = "unverified"

        formatted = format_json_path(path)
        comparison = {
            "path": formatted,
            "parts": list(path),
            "status": status,
            "value": copy.deepcopy(value),
            "has_expected": has_expected,
            "expected": copy.deepcopy(expected) if has_expected else None,
            "signer_confirmed": status in ("signed", "signed_value_mismatch"),
        }
        comparisons.append(comparison)

        if comparison["signer_confirmed"]:
            signer_confirmed[formatted] = copy.deepcopy(value)
        elif status == "missing":
            missing.append(formatted)
        else:
            unconfirmed[formatted] = copy.deepcopy(value)

    signed_fields = sorted(format_json_path(path) for path in signed_scope)
    extra = []
    if described_scope is not None:
        extra = sorted(
            format_json_path(path)
            for path in signed_scope
            if not _is_covered(path, described_paths)
        )

    evidence = {
        "signature_name": signature_name,
        "key_id": key_id,
        "signature": signature_b64,
        "signed_values": _format_scope(signed_scope),
        "public_metadata": _format_scope(signed_scope),
        "canonical_json": (
            encode_canonical_json(signed_payload).decode("utf-8") if verified else None
        ),
        "source": copy.deepcopy(source),
    }

    return OfflineCheckResult(
        {
            "ok": verified,
            "verified": verified,
            "error": error,
            "signature_name": signature_name,
            "key_id": key_id,
            "blacklist": [list(path) for path in blacklist_paths],
            "signed_scope": _format_scope(signed_scope),
            "signed_fields": signed_fields,
            "public_metadata": _format_scope(signed_scope),
            "unsigned_scope": _format_scope(unsigned_scope),
            "attachments": _format_scope(unsigned_scope),
            "described_scope": [format_json_path(path) for path in described_paths],
            "comparisons": comparisons,
            "signer_confirmed": signer_confirmed,
            "unconfirmed": unconfirmed,
            "missing": missing,
            "value_mismatches": value_mismatches,
            "extra": extra,
            "evidence": evidence,
        }
    )


def verify_signed_json_offline(
    json_object, signature_name, verify_key, blacklist=None, described_scope=None
):
    # type: (JsonDict, str, Any, Any, Any) -> OfflineCheckResult
    """Like :func:`check_signed_json`, but raise on a failed signature check."""
    result = check_signed_json(
        json_object,
        signature_name,
        verify_key,
        blacklist=blacklist,
        described_scope=described_scope,
    )
    if not result["verified"]:
        raise SignatureVerifyException(result["error"] or "Signature is invalid")
    return result


check_signed_json_offline = check_signed_json
get_signed_json_scope = _get_signed_json_scope
