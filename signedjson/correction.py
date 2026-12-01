# -*- coding: utf-8 -*-

"""Offline verification and approval recomputation for signed corrections.

The functions in this module deliberately do not fetch keys or perform any
other network I/O.  The caller supplies the verification keys, which makes a
recomputation reproducible and safe to run in an offline review tool.

A correction is an ordinary signed JSON object with three protected parts::

    {
        "fact": {
            "id": "shipment-42",
            "revision": 2,
            "declarations": {"shipment.route": "rail"},
            "corrects": {
                "id": "shipment-42",
                "revision": 1,
                "digest": "sha256:...",
                "declarations": ["shipment.route"]
            }
        },
        "approvals": {
            "alice": {
                "roles": ["trading", "operations"],
                "declarations": ["shipment.route"]
            }
        },
        "signatures": {...}
    }

The ``approvals`` entry is the signer's explicit fact approval scope.  It is
signed together with the fact, but it is reported separately from the
cryptographic signature result.  A valid signature without an approval entry,
or with an empty/out-of-scope approval, does not approve any declaration.
"""

import hashlib
from collections import OrderedDict
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from canonicaljson import encode_canonical_json
from unpaddedbase64 import decode_base64

from signedjson.key import decode_verify_key_bytes
from signedjson.sign import SignatureVerifyException, verify_signed_json
from signedjson.types import VerifyKey

try:
    from collections.abc import Mapping as MappingABC
except ImportError:  # pragma: nocover
    from collections import Mapping as MappingABC  # type: ignore[no-redef]


JsonDict = Dict[str, Any]
KeyRing = Mapping[str, Any]

STATUS_APPROVED = "approved"
STATUS_PENDING = "pending"
STATUS_INVALID = "invalid"

SIGNATURE_VALID = "valid"
SIGNATURE_INVALID = "invalid"
SIGNATURE_UNKNOWN_KEY = "unknown_key"
SIGNATURE_UNSIGNED = "unsigned"
SIGNATURE_UNVERIFIED = "unverified"
SIGNATURE_NOT_CHECKED = "not_checked"


class ApprovalContract(object):
    """The local counting rules for a correction approval.

    Args:
        required_roles: Roles which must be represented by counted signers.
        min_signers: The number of distinct signers which must count.  A
            signer who holds several roles still counts as one signer here;
            the roles are counted separately for ``required_roles``.  This is
            the contract's explicit answer to the dual-role counting case.
        require_all_declarations: If true, every declaration named by the
            correction must be covered by at least one counted approval.
    """

    __slots__ = ("required_roles", "min_signers", "require_all_declarations")

    def __init__(
        self,
        required_roles,  # type: Iterable[str]
        min_signers=1,  # type: int
        require_all_declarations=True,  # type: bool
    ):
        # type: (...) -> None
        if isinstance(required_roles, str):
            raise ValueError("required_roles must be an iterable of role names")
        roles = []
        for role in required_roles:
            if not isinstance(role, str) or not role:
                raise ValueError("required_roles must contain non-empty strings")
            if role not in roles:
                roles.append(role)
        if isinstance(min_signers, bool) or not isinstance(min_signers, int):
            raise ValueError("min_signers must be an integer")
        if min_signers < 0:
            raise ValueError("min_signers must not be negative")

        self.required_roles = tuple(roles)  # type: Tuple[str, ...]
        self.min_signers = min_signers  # type: int
        self.require_all_declarations = bool(require_all_declarations)

    def __repr__(self):
        # type: () -> str
        return "ApprovalContract(required_roles=%r, min_signers=%r)" % (
            self.required_roles,
            self.min_signers,
        )


class SignatureCheck(object):
    """The result of checking one signature key against one document."""

    __slots__ = ("signer", "key_id", "status", "error")

    def __init__(self, signer, key_id, status, error=None):
        # type: (str, str, str, Optional[str]) -> None
        self.signer = signer
        self.key_id = key_id
        self.status = status
        self.error = error

    @property
    def valid(self):
        # type: () -> bool
        return self.status == SIGNATURE_VALID

    def __repr__(self):
        # type: () -> str
        return "SignatureCheck(signer=%r, key_id=%r, status=%r)" % (
            self.signer,
            self.key_id,
            self.status,
        )


class SignerApproval(object):
    """The separate signature and fact-scope results for a signer."""

    __slots__ = (
        "signer",
        "roles",
        "declarations",
        "signature_valid",
        "scope_valid",
        "counted",
        "reasons",
    )

    def __init__(
        self,
        signer,  # type: str
        roles,  # type: Tuple[str, ...]
        declarations,  # type: Tuple[str, ...]
        signature_valid,  # type: bool
        scope_valid,  # type: bool
        counted,  # type: bool
        reasons,  # type: Tuple[str, ...]
    ):
        # type: (...) -> None
        self.signer = signer
        self.roles = roles
        self.declarations = declarations
        self.signature_valid = signature_valid
        self.scope_valid = scope_valid
        self.counted = counted
        self.reasons = reasons

    def __repr__(self):
        # type: () -> str
        return (
            "SignerApproval(signer=%r, roles=%r, declarations=%r, "
            "signature_valid=%r, counted=%r)"
            % (
                self.signer,
                self.roles,
                self.declarations,
                self.signature_valid,
                self.counted,
            )
        )


class CorrectionRelationship(object):
    """The verified link between an original fact and its correction."""

    __slots__ = (
        "valid",
        "original_id",
        "original_revision",
        "correction_id",
        "correction_revision",
        "changed_declarations",
        "declared_digest",
        "actual_digest",
        "issues",
    )

    def __init__(
        self,
        valid,  # type: bool
        original_id,  # type: Optional[str]
        original_revision,  # type: Optional[int]
        correction_id,  # type: Optional[str]
        correction_revision,  # type: Optional[int]
        changed_declarations,  # type: Tuple[str, ...]
        declared_digest,  # type: Optional[str]
        actual_digest,  # type: Optional[str]
        issues,  # type: Tuple[str, ...]
    ):
        # type: (...) -> None
        self.valid = valid
        self.original_id = original_id
        self.original_revision = original_revision
        self.correction_id = correction_id
        self.correction_revision = correction_revision
        self.changed_declarations = changed_declarations
        self.declared_digest = declared_digest
        self.actual_digest = actual_digest
        self.issues = issues

    def __repr__(self):
        # type: () -> str
        return "CorrectionRelationship(valid=%r, changed_declarations=%r)" % (
            self.valid,
            self.changed_declarations,
        )


class ContractEvaluation(object):
    """The contract verdict, kept separate from signature verification."""

    __slots__ = (
        "approved",
        "counted_signers",
        "covered_roles",
        "missing_roles",
        "missing_signers",
        "missing_declarations",
        "reasons",
    )

    def __init__(
        self,
        approved,  # type: bool
        counted_signers,  # type: Tuple[str, ...]
        covered_roles,  # type: Tuple[str, ...]
        missing_roles,  # type: Tuple[str, ...]
        missing_signers,  # type: int
        missing_declarations,  # type: Tuple[str, ...]
        reasons,  # type: Tuple[str, ...]
    ):
        # type: (...) -> None
        self.approved = approved
        self.counted_signers = counted_signers
        self.covered_roles = covered_roles
        self.missing_roles = missing_roles
        self.missing_signers = missing_signers
        self.missing_declarations = missing_declarations
        self.reasons = reasons

    def __repr__(self):
        # type: () -> str
        return "ContractEvaluation(approved=%r, reasons=%r)" % (
            self.approved,
            self.reasons,
        )


class OfflineRecomputation(object):
    """A complete, offline-auditable result for one correction."""

    __slots__ = (
        "original",
        "correction",
        "original_signature_checks",
        "correction_signature_checks",
        "original_signature_integrity",
        "correction_signature_integrity",
        "approvals",
        "relationship",
        "contract",
        "declared_declarations",
        "approved_declarations",
        "status",
        "reasons",
    )

    def __init__(
        self,
        original,  # type: JsonDict
        correction,  # type: JsonDict
        original_signature_checks,  # type: Tuple[SignatureCheck, ...]
        correction_signature_checks,  # type: Tuple[SignatureCheck, ...]
        original_signature_integrity,  # type: str
        correction_signature_integrity,  # type: str
        approvals,  # type: Tuple[SignerApproval, ...]
        relationship,  # type: CorrectionRelationship
        contract,  # type: ContractEvaluation
        declared_declarations,  # type: Tuple[str, ...]
        approved_declarations,  # type: Tuple[str, ...]
        status,  # type: str
        reasons,  # type: Tuple[str, ...]
    ):
        # type: (...) -> None
        self.original = original
        self.correction = correction
        self.original_signature_checks = original_signature_checks
        self.correction_signature_checks = correction_signature_checks
        self.original_signature_integrity = original_signature_integrity
        self.correction_signature_integrity = correction_signature_integrity
        self.approvals = approvals
        self.relationship = relationship
        self.contract = contract
        self.declared_declarations = declared_declarations
        self.approved_declarations = approved_declarations
        self.status = status
        self.reasons = reasons

    @property
    def signature_checks(self):
        # type: () -> Tuple[SignatureCheck, ...]
        """The correction signature checks (the common case)."""
        return self.correction_signature_checks

    @property
    def signature_integrity(self):
        # type: () -> str
        """The correction signature integrity summary."""
        return self.correction_signature_integrity

    @property
    def approved(self):
        # type: () -> bool
        return self.status == STATUS_APPROVED

    def __repr__(self):
        # type: () -> str
        return "OfflineRecomputation(status=%r, reasons=%r)" % (
            self.status,
            self.reasons,
        )


def correction_digest(json_object):
    # type: (JsonDict) -> str
    """Compute the digest used by ``fact.corrects.digest``.

    The digest covers the canonical protected content, exactly as signatures
    do: ``signatures`` and ``unsigned`` are excluded.
    """
    content = dict(json_object)
    content.pop("signatures", None)
    content.pop("unsigned", None)
    return "sha256:" + hashlib.sha256(encode_canonical_json(content)).hexdigest()


def recompute_offline(
    original,  # type: JsonDict
    correction,  # type: JsonDict
    verify_keys,  # type: KeyRing
    contract,  # type: ApprovalContract
    verify_original=True,  # type: bool
):
    # type: (...) -> OfflineRecomputation
    """Recompute signatures and contract approval without network access.

    Args:
        original: The signed original fact.  It is returned unchanged in the
            result, so callers can retain the source evidence.
        correction: The signed correction, including ``fact.corrects`` and the
            explicit ``approvals`` map.
        verify_keys: A mapping of signer name to a verification key, an
            iterable of verification keys, or a mapping of key id to a
            verification key/base64 value.  Only these local keys are used.
        contract: The local :class:`ApprovalContract` to apply.
        verify_original: Whether to check the original signatures as well.
            The correction relationship is checked regardless.

    Returns:
        An :class:`OfflineRecomputation`.  Signature failures, absent approval
        scopes and unmet contract conditions are reported as distinct fields;
        the function does not raise for untrusted document content.
    """
    if not isinstance(contract, ApprovalContract):
        raise TypeError("contract must be an ApprovalContract")

    keyring = _normalise_verify_keys(verify_keys)
    original_checks = _verify_document_signatures(original, keyring)
    correction_checks = _verify_document_signatures(correction, keyring)

    if verify_original:
        original_integrity = _signature_integrity(original_checks)
    else:
        original_integrity = SIGNATURE_NOT_CHECKED
    correction_integrity = _signature_integrity(correction_checks)

    relationship = _build_relationship(original, correction)
    approvals = _build_approvals(correction, correction_checks, relationship)
    contract_result = _evaluate_contract(contract, approvals, relationship)

    declared_declarations = _sorted_unique(
        declaration for approval in approvals for declaration in approval.declarations
    )
    approved_declarations = _sorted_unique(
        declaration
        for approval in approvals
        if approval.counted
        for declaration in approval.declarations
    )

    reasons = []
    invalid = False
    pending = False

    if original_integrity == SIGNATURE_INVALID:
        invalid = True
        reasons.append("original signature verification failed")
    elif original_integrity == SIGNATURE_UNSIGNED:
        pending = True
        reasons.append("original is unsigned")
    elif original_integrity == SIGNATURE_UNVERIFIED:
        pending = True
        reasons.append("original signature verification is incomplete")

    if correction_integrity == SIGNATURE_INVALID:
        invalid = True
        reasons.append("correction signature verification failed")
    elif correction_integrity == SIGNATURE_UNSIGNED:
        pending = True
        reasons.append("correction is unsigned")
    elif correction_integrity == SIGNATURE_UNVERIFIED:
        pending = True
        reasons.append("correction signature verification is incomplete")

    if not relationship.valid:
        invalid = True
        reasons.append("correction relationship is invalid")

    if not contract_result.approved:
        pending = True
        reasons.extend(contract_result.reasons)

    if invalid:
        status = STATUS_INVALID
    elif pending:
        status = STATUS_PENDING
    else:
        status = STATUS_APPROVED

    return OfflineRecomputation(
        original=original,
        correction=correction,
        original_signature_checks=original_checks,
        correction_signature_checks=correction_checks,
        original_signature_integrity=original_integrity,
        correction_signature_integrity=correction_integrity,
        approvals=approvals,
        relationship=relationship,
        contract=contract_result,
        declared_declarations=declared_declarations,
        approved_declarations=approved_declarations,
        status=status,
        reasons=tuple(reasons),
    )


def _sorted_unique(values):
    # type: (Iterable[str]) -> Tuple[str, ...]
    return tuple(sorted(set(values)))


def _normalise_verify_keys(verify_keys):
    # type: (KeyRing) -> Dict[str, Dict[str, VerifyKey]]
    if not isinstance(verify_keys, MappingABC):
        raise TypeError("verify_keys must be a mapping")

    keyring = {}  # type: Dict[str, Dict[str, VerifyKey]]
    for signer, supplied in verify_keys.items():
        if not isinstance(signer, str) or not signer:
            raise ValueError("verify_keys signer names must be non-empty strings")

        keys = OrderedDict()  # type: OrderedDict[str, VerifyKey]
        if isinstance(supplied, MappingABC):
            for key_id, key in supplied.items():
                keys[key_id] = _normalise_one_key(key_id, key)
        elif isinstance(supplied, (list, tuple, set)):
            for key in supplied:
                key_id = _key_id(key)
                keys[key_id] = _normalise_one_key(key_id, key)
        else:
            key_id = _key_id(supplied)
            keys[key_id] = _normalise_one_key(key_id, supplied)

        keyring[signer] = keys

    return keyring


def _key_id(key):
    # type: (Any) -> str
    try:
        return "%s:%s" % (key.alg, key.version)
    except AttributeError:
        raise ValueError("verify keys must have alg and version attributes")


def _normalise_one_key(key_id, key):
    # type: (str, Any) -> VerifyKey
    if isinstance(key, str):
        try:
            key = decode_verify_key_bytes(key_id, decode_base64(key))
        except Exception as e:
            raise ValueError("Unable to decode verify key %s: %s" % (key_id, e))
    if (
        not hasattr(key, "verify")
        or not hasattr(key, "alg")
        or not hasattr(key, "version")
    ):
        raise ValueError("Invalid verify key for %s" % (key_id,))
    return key  # type: ignore[return-value]


def _verify_document_signatures(document, keyring):
    # type: (JsonDict, Dict[str, Dict[str, VerifyKey]]) -> Tuple[SignatureCheck, ...]
    if not isinstance(document, dict):
        return ()

    signatures = document.get("signatures")
    if not isinstance(signatures, dict):
        return ()

    checks = []  # type: List[SignatureCheck]
    for signer in sorted(signatures):
        signer_signatures = signatures[signer]
        if not isinstance(signer_signatures, dict):
            checks.append(
                SignatureCheck(
                    signer,
                    "",
                    SIGNATURE_INVALID,
                    "signatures for a signer must be a mapping",
                )
            )
            continue

        for key_id in sorted(signer_signatures):
            key = keyring.get(signer, {}).get(key_id)
            if key is None:
                checks.append(
                    SignatureCheck(
                        signer,
                        key_id,
                        SIGNATURE_UNKNOWN_KEY,
                        "no local verify key for %s" % (key_id,),
                    )
                )
                continue

            try:
                verify_signed_json(document, signer, key)
            except SignatureVerifyException as e:
                checks.append(SignatureCheck(signer, key_id, SIGNATURE_INVALID, str(e)))
            except Exception as e:
                checks.append(
                    SignatureCheck(
                        signer,
                        key_id,
                        SIGNATURE_INVALID,
                        "%s: %s" % (type(e).__name__, e),
                    )
                )
            else:
                checks.append(SignatureCheck(signer, key_id, SIGNATURE_VALID))

    return tuple(checks)


def _signature_integrity(checks):
    # type: (Sequence[SignatureCheck]) -> str
    if not checks:
        return SIGNATURE_UNSIGNED
    if any(check.status == SIGNATURE_INVALID for check in checks):
        return SIGNATURE_INVALID
    if any(check.status == SIGNATURE_UNKNOWN_KEY for check in checks):
        return SIGNATURE_UNVERIFIED
    return SIGNATURE_VALID


def _build_relationship(original, correction):
    # type: (JsonDict, JsonDict) -> CorrectionRelationship
    issues = []  # type: List[str]
    original_id = None  # type: Optional[str]
    original_revision = None  # type: Optional[int]
    correction_id = None  # type: Optional[str]
    correction_revision = None  # type: Optional[int]
    changed = ()  # type: Tuple[str, ...]
    declared_digest = None  # type: Optional[str]
    actual_digest = None  # type: Optional[str]

    if not isinstance(original, dict):
        issues.append("original must be a JSON object")
        original_fact = None
    else:
        original_fact = original.get("fact")
        if not isinstance(original_fact, dict):
            issues.append("original.fact must be a JSON object")
            original_fact = None

    if not isinstance(correction, dict):
        issues.append("correction must be a JSON object")
        correction_fact = None
    else:
        correction_fact = correction.get("fact")
        if not isinstance(correction_fact, dict):
            issues.append("correction.fact must be a JSON object")
            correction_fact = None

    if original_fact is not None:
        original_id = _optional_string(original_fact.get("id"), "original id", issues)
        original_revision = _optional_revision(
            original_fact.get("revision"), "original revision", issues
        )
        try:
            actual_digest = correction_digest(original)
        except Exception as e:
            issues.append("original digest could not be computed: %s" % (e,))

    if original_fact is None or correction_fact is None:
        return CorrectionRelationship(
            False,
            original_id,
            original_revision,
            correction_id,
            correction_revision,
            changed,
            declared_digest,
            actual_digest,
            tuple(issues),
        )

    correction_id = _optional_string(correction_fact.get("id"), "correction id", issues)
    correction_revision = _optional_revision(
        correction_fact.get("revision"), "correction revision", issues
    )
    corrects = correction_fact.get("corrects")
    if not isinstance(corrects, dict):
        issues.append("correction.fact.corrects must be a JSON object")
        corrects = {}

    corrects_id = _optional_string(corrects.get("id"), "corrects id", issues)
    corrects_revision = _optional_revision(
        corrects.get("revision"), "corrects revision", issues
    )
    declared_digest = _optional_string(
        corrects.get("digest"), "corrects digest", issues
    )
    changed, change_issues = _string_tuple(
        corrects.get("declarations"), "corrects declarations"
    )
    issues.extend(change_issues)
    if not changed:
        issues.append("corrects declarations must not be empty")

    if original_id is not None and correction_id is not None:
        if original_id != correction_id:
            issues.append("correction id does not match original id")
    if original_id is not None and corrects_id is not None:
        if original_id != corrects_id:
            issues.append("corrects id does not match original id")
    if original_revision is not None and corrects_revision is not None:
        if original_revision != corrects_revision:
            issues.append("corrects revision does not match original revision")
    if original_revision is not None and correction_revision is not None:
        if correction_revision != original_revision + 1:
            issues.append("correction revision must follow the original revision")
    if actual_digest is not None and declared_digest is not None:
        if actual_digest != declared_digest:
            issues.append("original digest does not match corrects digest")

    original_declarations = original_fact.get("declarations")
    correction_declarations = correction_fact.get("declarations")
    if not isinstance(original_declarations, dict):
        issues.append("original.fact.declarations must be a JSON object")
        original_declarations = {}
    if not isinstance(correction_declarations, dict):
        issues.append("correction.fact.declarations must be a JSON object")
        correction_declarations = {}

    original_names = set(original_declarations)
    correction_names = set(correction_declarations)
    if original_names != correction_names:
        issues.append("correction adds or removes declarations")

    changed_set = set(changed)
    for declaration in changed:
        if declaration not in correction_declarations:
            issues.append(
                "changed declaration is missing from correction: %s" % (declaration,)
            )
        elif declaration not in original_declarations:
            issues.append(
                "changed declaration is missing from original: %s" % (declaration,)
            )
        elif original_declarations[declaration] == correction_declarations[declaration]:
            issues.append("declared change has the same value: %s" % (declaration,))

    for declaration in sorted(original_names & correction_names):
        if declaration in changed_set:
            continue
        if original_declarations[declaration] != correction_declarations[declaration]:
            issues.append("undeclared declaration changed: %s" % (declaration,))

    return CorrectionRelationship(
        not issues,
        original_id,
        original_revision,
        correction_id,
        correction_revision,
        changed,
        declared_digest,
        actual_digest,
        tuple(issues),
    )


def _optional_string(value, field, issues):
    # type: (Any, str, List[str]) -> Optional[str]
    if not isinstance(value, str) or not value:
        issues.append("%s must be a non-empty string" % (field,))
        return None
    return value


def _optional_revision(value, field, issues):
    # type: (Any, str, List[str]) -> Optional[int]
    if isinstance(value, bool) or not isinstance(value, int):
        issues.append("%s must be an integer" % (field,))
        return None
    if value < 0:
        issues.append("%s must not be negative" % (field,))
        return None
    return value


def _string_tuple(value, field):
    # type: (Any, str) -> Tuple[Tuple[str, ...], List[str]]
    if not isinstance(value, (list, tuple)):
        return (), ["%s must be a list of strings" % (field,)]

    result = []  # type: List[str]
    issues = []  # type: List[str]
    for item in value:
        if not isinstance(item, str) or not item:
            issues.append("%s must contain non-empty strings" % (field,))
            continue
        if item not in result:
            result.append(item)
    return tuple(result), issues


def _build_approvals(correction, checks, relationship):
    # type: (JsonDict, Sequence[SignatureCheck], CorrectionRelationship) -> Tuple[SignerApproval, ...]
    if not isinstance(correction, dict):
        correction = {}
    entries = correction.get("approvals")
    if not isinstance(entries, dict):
        entries = {}

    signers = set(entries)
    signers.update(check.signer for check in checks)
    checks_by_signer = {}  # type: Dict[str, List[SignatureCheck]]
    for check in checks:
        checks_by_signer.setdefault(check.signer, []).append(check)

    change_set = set(relationship.changed_declarations)
    approvals = []  # type: List[SignerApproval]

    for signer in sorted(signers):
        signer_checks = checks_by_signer.get(signer, [])
        signature_valid = any(check.valid for check in signer_checks)
        reasons = []  # type: List[str]

        if not signer_checks:
            reasons.append("no signature")
        elif not signature_valid:
            if any(check.status == SIGNATURE_INVALID for check in signer_checks):
                reasons.append("signature invalid")
            else:
                reasons.append("signature key unavailable")

        entry = entries.get(signer)
        roles = ()  # type: Tuple[str, ...]
        declarations = ()  # type: Tuple[str, ...]
        scope_valid = False

        if entry is None:
            reasons.append("no explicit approval scope")
        elif not isinstance(entry, dict):
            reasons.append("approval entry must be a JSON object")
        else:
            roles, role_issues = _string_tuple(entry.get("roles"), "approval roles")
            if role_issues:
                reasons.extend(role_issues)
            elif not roles:
                reasons.append("no roles declared")

            declarations, scope_issues = _string_tuple(
                entry.get("declarations"), "approval declarations"
            )
            if scope_issues:
                reasons.extend(scope_issues)
            elif not declarations:
                reasons.append("approval scope is empty")
            else:
                outside = [d for d in declarations if d not in change_set]
                if outside:
                    reasons.append(
                        "approval scope is outside the correction: %s"
                        % (", ".join(sorted(outside)),)
                    )
                else:
                    scope_valid = True

        counted = bool(signature_valid and scope_valid and roles and relationship.valid)
        approvals.append(
            SignerApproval(
                signer,
                roles,
                declarations,
                signature_valid,
                scope_valid,
                counted,
                tuple(reasons),
            )
        )

    return tuple(approvals)


def _evaluate_contract(contract, approvals, relationship):
    # type: (ApprovalContract, Sequence[SignerApproval], CorrectionRelationship) -> ContractEvaluation
    counted = [approval for approval in approvals if approval.counted]
    counted_signers = tuple(sorted(approval.signer for approval in counted))
    covered_roles = _sorted_unique(
        role for approval in counted for role in approval.roles
    )
    missing_roles = tuple(
        role for role in contract.required_roles if role not in covered_roles
    )
    missing_signers = max(0, contract.min_signers - len(counted_signers))

    approved_declarations = set(
        declaration for approval in counted for declaration in approval.declarations
    )
    if contract.require_all_declarations and relationship.valid:
        missing_declarations = tuple(
            declaration
            for declaration in relationship.changed_declarations
            if declaration not in approved_declarations
        )
    else:
        missing_declarations = ()

    reasons = []  # type: List[str]
    for role in missing_roles:
        reasons.append("missing required role: %s" % (role,))
    if missing_signers:
        reasons.append(
            "missing %d distinct signer%s"
            % (missing_signers, "" if missing_signers == 1 else "s")
        )
    for declaration in missing_declarations:
        reasons.append("missing approval for declaration: %s" % (declaration,))

    return ContractEvaluation(
        relationship.valid and not reasons,
        counted_signers,
        covered_roles,
        missing_roles,
        missing_signers,
        missing_declarations,
        tuple(reasons),
    )


__all__ = [
    "ApprovalContract",
    "ContractEvaluation",
    "CorrectionRelationship",
    "OfflineRecomputation",
    "SignatureCheck",
    "SignerApproval",
    "STATUS_APPROVED",
    "STATUS_INVALID",
    "STATUS_PENDING",
    "correction_digest",
    "recompute_offline",
]
