# -*- coding: utf-8 -*-

from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from signedjson.sign import SignatureVerifyException, verify_signed_json

JsonDict = Dict[str, Any]
VerifyKeyMapping = Mapping[str, Mapping[str, Any]]


class AcceptanceResult(object):
    """Evidence for whether a signed JSON object may be published in a package."""

    def __init__(
        self,
        object_signature_valid,
        manifest_signature_valid,
        package_membership_valid,
        publishable,
        evidence,
    ):
        # type: (bool, bool, bool, bool, List[str]) -> None
        self.object_signature_valid = object_signature_valid
        self.manifest_signature_valid = manifest_signature_valid
        self.package_membership_valid = package_membership_valid
        self.publishable = publishable
        self.evidence = list(evidence)

    def as_dict(self):
        # type: () -> JsonDict
        return {
            "object_signature_valid": self.object_signature_valid,
            "manifest_signature_valid": self.manifest_signature_valid,
            "package_membership_valid": self.package_membership_valid,
            "publishable": self.publishable,
            "evidence": list(self.evidence),
        }


def verify_package_object(
    package_id,
    object_id,
    json_object,
    manifest,
    verify_keys,
    object_signer=None,
    manifest_signer=None,
):
    # type: (
    #     str, str, JsonDict, JsonDict, VerifyKeyMapping,
    #     Optional[str], Optional[str],
    # ) -> AcceptanceResult
    """Verify an object's signature, its manifest, and its package membership.

    The three checks are independent. In particular, an object that has a valid
    signature but is listed by another package keeps its object-signature
    evidence while failing package membership.
    """
    manifest_signers = _object_signers(manifest, manifest_signer or package_id)
    object_signers = _object_signers(json_object, object_signer)

    object_signature_valid, object_signature_evidence = _verify_artifact_signature(
        json_object, object_id, object_signers, verify_keys
    )
    manifest_signature_valid, manifest_signature_evidence = _verify_artifact_signature(
        manifest,
        package_id,
        manifest_signers,
        verify_keys,
        "manifest",
    )

    package_membership_valid = False
    if manifest_signature_valid:
        manifest_package_id = manifest.get("package_id")
        if manifest_package_id != package_id:
            package_membership_valid = False
        else:
            package_membership_valid = _manifest_contains_object(
                manifest, package_id, object_id
            )

    if package_membership_valid:
        membership_evidence = (
            "package membership valid: manifest for %s lists %s"
            % (package_id, object_id)
        )
    elif not manifest_signature_valid:
        membership_evidence = (
            "package membership not checked: manifest for %s is not valid"
            % package_id
        )
    else:
        manifest_package_id = manifest.get("package_id")
        if manifest_package_id != package_id:
            membership_evidence = (
                "package membership invalid: manifest package %s does not match %s"
                % (manifest_package_id, package_id)
            )
        else:
            membership_evidence = (
                "package membership invalid: manifest for %s does not list %s"
                % (package_id, object_id)
            )

    evidence = [
        object_signature_evidence,
        manifest_signature_evidence,
        membership_evidence,
    ]
    publishable = (
        object_signature_valid
        and manifest_signature_valid
        and package_membership_valid
    )
    if publishable:
        evidence.append("publish decision: accepted for %s" % package_id)
    else:
        evidence.append("publish decision: rejected for %s" % package_id)

    return AcceptanceResult(
        object_signature_valid,
        manifest_signature_valid,
        package_membership_valid,
        publishable,
        evidence,
    )


def verify_package_objects(
    package_id,
    objects,
    manifest,
    verify_keys,
    object_signer=None,
    manifest_signer=None,
):
    # type: (
    #     str, Mapping[str, JsonDict], JsonDict, VerifyKeyMapping,
    #     Optional[str], Optional[str],
    # ) -> Dict[str, AcceptanceResult]
    """Verify every object supplied for a package."""
    results = {}
    for object_id, json_object in objects.items():
        results[object_id] = verify_package_object(
            package_id,
            object_id,
            json_object,
            manifest,
            verify_keys,
            object_signer,
            manifest_signer,
        )
    return results


def _verify_signature(json_object, signer, verify_keys, artifact_name, artifact_id):
    # type: (JsonDict, str, VerifyKeyMapping, str, str) -> Tuple[bool, str]
    signer_keys = verify_keys.get(signer)
    if signer_keys is None:
        return False, (
            "%s signature invalid: no verify key for signer %s"
            % (artifact_name, signer)
        )

    errors = []
    for key_id, verify_key in _iter_verify_keys(signer_keys):
        try:
            verify_signed_json(json_object, signer, verify_key)
        except SignatureVerifyException as error:
            errors.append("%s: %s" % (key_id, error))
        else:
            return True, (
                "%s signature valid: %s for %s verified with %s"
                % (artifact_name, artifact_id, signer, key_id)
            )

    if errors:
        detail = "; ".join(errors)
    else:
        detail = "no verify keys were supplied"
    return False, (
        "%s signature invalid: %s for %s (%s)"
        % (artifact_name, artifact_id, signer, detail)
    )


def _verify_artifact_signature(
    json_object,
    artifact_id,
    signers,
    verify_keys,
    artifact_name="object",
):
    # type: (JsonDict, str, Sequence[str], VerifyKeyMapping, str) -> Tuple[bool, str]
    if not signers:
        return False, (
            "%s signature invalid: %s has no signatures"
            % (artifact_name, artifact_id)
        )

    failures = []
    for signer in signers:
        valid, evidence = _verify_signature(
            json_object,
            signer,
            verify_keys,
            artifact_name,
            artifact_id,
        )
        if valid:
            return True, evidence
        failures.append(evidence)

    return False, "; ".join(failures)


def _object_signers(json_object, explicit_signer):
    # type: (JsonDict, Optional[str]) -> List[str]
    if explicit_signer is not None:
        return [explicit_signer]

    signatures = json_object.get("signatures")
    if not isinstance(signatures, Mapping):
        return []
    return list(signatures.keys())


def _iter_verify_keys(keys):
    # type: (Any) -> Iterable[Tuple[str, Any]]
    if isinstance(keys, Mapping):
        return keys.items()
    if isinstance(keys, Sequence) and not isinstance(keys, (str, bytes)):
        return [(_key_id(key), key) for key in keys]
    return [(_key_id(keys), keys)]


def _key_id(verify_key):
    # type: (Any) -> str
    return "%s:%s" % (
        getattr(verify_key, "alg", "unknown"),
        getattr(verify_key, "version", "unknown"),
    )


def _manifest_contains_object(
    manifest, package_id, object_id
):
    # type: (JsonDict, str, str) -> bool
    if manifest.get("package_id") != package_id:
        return False

    object_ids = manifest.get("object_ids")
    if isinstance(object_ids, Mapping):
        return object_id in object_ids
    if isinstance(object_ids, Sequence) and not isinstance(
        object_ids, (str, bytes)
    ):
        return object_id in object_ids
    return False
