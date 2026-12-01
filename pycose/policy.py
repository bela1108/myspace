"""Explicit COSE signer/algorithm approval and independent-witness coverage.

This optional receiver-side layer sits above the existing per-signature
verification in :class:`pycose.messages.signer.CoseSignature`.  It does not
replace ``verify_signature`` and therefore preserves the original single
signature verification path.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass, field
from typing import TYPE_CHECKING, Any, Dict, List, Mapping, Optional, Sequence, Tuple, Type, Union

from pycose.algorithms import CoseAlgorithm
from pycose.headers import Algorithm, KID
from pycose.keys.cosekey import CoseKey

if TYPE_CHECKING:
    from pycose.messages.sign1message import Sign1Message
    from pycose.messages.signmessage import SignMessage
    from pycose.messages.signcommon import SignCommon

KIDInput = Union[bytes, bytearray, memoryview, str]
AlgorithmInput = Union[str, int, Type[CoseAlgorithm], CoseAlgorithm]

CODE_MALFORMED_HEADER = "malformed_header"
CODE_MISSING_KEY = "missing_verification_key"
CODE_VERIFICATION_ERROR = "verification_error"
CODE_SIGNATURE_INVALID = "signature_invalid"
CODE_SIGNER_UNKNOWN = "unknown_signer"
CODE_ALGORITHM_MISSING = "algorithm_missing"
CODE_ALGORITHM_UNSUPPORTED = "algorithm_unsupported"
CODE_ALGORITHM_NOT_APPROVED = "algorithm_not_approved"
CODE_RESPONSIBLE_PARTY_MISSING = "responsible_party_missing"
CODE_POLICY_FAMILY_UNCOVERED = "policy_family_uncovered"
CODE_DUPLICATE_RESPONSIBLE_PARTY = "duplicate_responsible_party"
CODE_INDEPENDENT_WITNESS_MISSING = "independent_witness_missing"

STATUS_VALID_APPROVED = "valid_approved"
STATUS_REJECTED = "rejected"
STATUS_ACCEPTED = "accepted"


def _normalize_kid(kid: Optional[KIDInput]) -> Optional[bytes]:
    if kid is None:
        return None
    if isinstance(kid, (bytes, bytearray, memoryview)):
        return bytes(kid)
    if isinstance(kid, str):
        return kid.encode("utf-8")
    raise TypeError("KID must be bytes-like or a UTF-8 string")


def _kid_text(kid: Optional[KIDInput]) -> Optional[str]:
    raw_kid = _normalize_kid(kid)
    if raw_kid is None:
        return None
    try:
        return raw_kid.decode("utf-8")
    except UnicodeDecodeError:
        return raw_kid.hex()


def _algorithm_identifier(algorithm: Optional[AlgorithmInput]) -> Optional[int]:
    if algorithm is None:
        return None
    if isinstance(algorithm, CoseAlgorithm):
        return algorithm.identifier
    if isinstance(algorithm, type) and issubclass(algorithm, CoseAlgorithm):
        return algorithm.identifier
    resolved = CoseAlgorithm.from_id(algorithm)
    return resolved.identifier


def _algorithm_label(algorithm: Any) -> Optional[str]:
    if algorithm is None:
        return None
    fullname = getattr(algorithm, "fullname", None)
    if isinstance(fullname, str):
        return fullname
    if isinstance(algorithm, type):
        return algorithm.__name__
    return str(algorithm)


@dataclass(frozen=True)
class PolicyIssue:
    """One typed finding from a policy evaluation."""

    code: str
    message: str
    severity: str = "error"
    signer_index: Optional[int] = None
    family: Optional[str] = None
    party: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SignerApproval:
    """Explicit trust entry for one COSE signer key.

    ``kid`` identifies the key in the COSE header.  ``algorithms`` is the
    receiver-approved algorithm allowlist for that key.  ``families`` are the
    policy/strategy responsibilities this signer may cover.  ``responsible_party``
    is the natural person or duty role accountable for the signature; two keys
    with different KIDs do not count as independent witnesses when they share
    this value.
    """

    kid: KIDInput
    algorithms: Sequence[AlgorithmInput]
    families: Sequence[str]
    responsible_party: str
    signer_id: Optional[str] = None
    role: Optional[str] = None
    key: Optional[CoseKey] = None

    kid_bytes: bytes = field(init=False)
    allowed_algorithm_ids: Tuple[int, ...] = field(init=False)
    family_names: Tuple[str, ...] = field(init=False)

    def __post_init__(self) -> None:
        self.kid_bytes = _normalize_kid(self.kid) or b""
        if not self.kid_bytes:
            raise ValueError("SignerApproval.kid must not be empty")

        if isinstance(self.algorithms, (str, bytes)) or not isinstance(self.algorithms, Sequence):
            raise TypeError("algorithms must be a sequence of COSE algorithm identifiers")

        algorithm_ids: List[int] = []
        for algorithm in self.algorithms:
            algorithm_id = _algorithm_identifier(algorithm)
            if algorithm_id is None:
                raise ValueError(f"Unsupported approved algorithm: {algorithm!r}")
            if algorithm_id not in algorithm_ids:
                algorithm_ids.append(algorithm_id)
        self.allowed_algorithm_ids = tuple(algorithm_ids)

        family_names: List[str] = []
        for family in self.families:
            family_name = str(family)
            if not family_name.strip():
                raise ValueError("Policy family names must not be empty")
            if family_name not in family_names:
                family_names.append(family_name)
        self.family_names = tuple(family_names)

        if not isinstance(self.responsible_party, str) or not self.responsible_party.strip():
            raise ValueError("responsible_party is required for independence review")

    @property
    def kid_text(self) -> Optional[str]:
        return _kid_text(self.kid_bytes)

    def allows_algorithm(self, algorithm: Any) -> bool:
        try:
            return _algorithm_identifier(algorithm) in self.allowed_algorithm_ids
        except (TypeError, ValueError):
            return False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kid": self.kid_text,
            "signer_id": self.signer_id,
            "role": self.role,
            "responsible_party": self.responsible_party,
            "families": list(self.family_names),
            "allowed_algorithm_ids": list(self.allowed_algorithm_ids),
            "key_provided": self.key is not None,
        }


class ApprovalTable:
    """Explicit signer, algorithm, policy-family and responsibility table."""

    def __init__(
        self,
        approvals: Sequence[SignerApproval],
        required_families: Optional[Sequence[str]] = None,
        require_cross_family_independence: bool = True,
        min_distinct_parties: Optional[int] = None,
    ) -> None:
        self.approvals = list(approvals)
        self._by_kid: Dict[bytes, SignerApproval] = {}

        for approval in self.approvals:
            if not isinstance(approval, SignerApproval):
                raise TypeError("ApprovalTable entries must be SignerApproval objects")
            if approval.kid_bytes in self._by_kid:
                raise ValueError(f"Duplicate approval KID: {approval.kid_text}")
            self._by_kid[approval.kid_bytes] = approval

        if required_families is None:
            required = tuple(dict.fromkeys(
                family for approval in self.approvals for family in approval.family_names
            ))
        else:
            required = tuple(str(family) for family in required_families)
            if any(not family.strip() for family in required):
                raise ValueError("Required policy family names must not be empty")

        self.required_families = required
        self.require_cross_family_independence = bool(require_cross_family_independence)
        self.min_distinct_parties = None if min_distinct_parties is None else int(min_distinct_parties)
        if self.min_distinct_parties is not None and self.min_distinct_parties < 1:
            raise ValueError("min_distinct_parties must be at least 1")

    @classmethod
    def from_mapping(
        cls,
        table: Mapping[KIDInput, Mapping[str, Any]],
        **policy_options: Any,
    ) -> "ApprovalTable":
        """Build a table from ``{kid: approval_dict}`` mappings.

        Common aliases such as ``algorithm``/``algorithms``, ``family``/``families``
        and ``owner``/``principal``/``witness``/``signer`` are accepted.
        """
        approvals: List[SignerApproval] = []
        for raw_kid, specification in table.items():
            if isinstance(specification, SignerApproval):
                approvals.append(specification)
                continue
            if not isinstance(specification, Mapping):
                raise TypeError("Each approval mapping must be a mapping or SignerApproval")

            data = dict(specification)
            data.setdefault("kid", raw_kid)
            data = _normalize_approval_mapping(data)
            approvals.append(SignerApproval(**data))

        return cls(approvals, **policy_options)

    def for_kid(self, kid: Optional[KIDInput]) -> Optional[SignerApproval]:
        normalized = _normalize_kid(kid)
        if normalized is None:
            return None
        return self._by_kid.get(normalized)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "required_families": list(self.required_families),
            "require_cross_family_independence": self.require_cross_family_independence,
            "min_distinct_parties": self.min_distinct_parties,
            "signers": [approval.to_dict() for approval in self.approvals],
        }


_APPROVAL_ALIASES = {
    "policy_families": "families",
    "policy_family": "families",
    "family": "families",
    "approved_algorithms": "algorithms",
    "allowed_algorithms": "algorithms",
    "algorithm": "algorithms",
    "owner": "responsible_party",
    "principal": "responsible_party",
    "witness": "responsible_party",
    "witness_party": "responsible_party",
    "responsible": "responsible_party",
    "responsible_person": "responsible_party",
    "signer": "responsible_party",
    "signer_name": "responsible_party",
    "duty_officer": "responsible_party",
    "on_call_person": "responsible_party",
}


def _normalize_approval_mapping(data: Dict[str, Any]) -> Dict[str, Any]:
    for old_name, canonical_name in _APPROVAL_ALIASES.items():
        if old_name not in data or canonical_name in data:
            continue
        value = data.pop(old_name)
        if canonical_name in ("families", "algorithms") and isinstance(value, (str, int, bytes, type)):
            value = [value]
        data[canonical_name] = value
    return data


@dataclass
class SignerReport:
    index: int
    kid: Optional[str]
    algorithm_id: Optional[int]
    algorithm_name: Optional[str]
    status: str
    signature_valid: Optional[bool]
    approved: bool
    signer_id: Optional[str]
    role: Optional[str]
    responsible_party: Optional[str]
    families: List[str]
    issues: List[PolicyIssue] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class FamilyCoverage:
    family: str
    covered: bool
    satisfied: bool
    signer_indexes: List[int]
    responsible_parties: List[str]
    distinct_party_count: int
    issues: List[PolicyIssue] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SignoffReport:
    accepted: bool
    status: str
    message: str
    signers: List[SignerReport]
    families: List[FamilyCoverage]
    required_families: List[str]
    covered_families: List[str]
    uncovered_families: List[str]
    responsible_parties: List[str]
    required_distinct_parties: int
    independence_satisfied: bool
    issues: List[PolicyIssue] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.accepted

    @property
    def reason_codes(self) -> List[str]:
        return [issue.code for issue in self.issues]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def explain(self, locale: str = "en") -> str:
        if locale.lower().replace("_", "-").startswith("zh"):
            return self._explain_chinese()
        return self._explain_english()

    def explain_zh(self) -> str:
        return self.explain("zh")

    def _explain_english(self) -> str:
        lines = [
            f"Decision: {'ACCEPTED' if self.accepted else 'REJECTED'}",
            self.message,
        ]
        for signer in self.signers:
            validity = {
                True: "valid",
                False: "invalid",
                None: "not verified",
            }[signer.signature_valid]
            lines.append(
                f"Signature #{signer.index}: kid={signer.kid!r}, alg={signer.algorithm_name!r}, "
                f"cryptographic={validity}, approved={signer.approved}, "
                f"party={signer.responsible_party!r}, families={signer.families}"
            )
            lines.extend(f"  - [{issue.code}] {issue.message}" for issue in signer.issues)

        for family in self.families:
            lines.append(
                f"Family {family.family!r}: covered={family.covered}, satisfied={family.satisfied}, "
                f"signers={family.signer_indexes}, parties={family.responsible_parties}"
            )
            lines.extend(f"  - [{issue.code}] {issue.message}" for issue in family.issues)

        lines.append(
            f"Independence: satisfied={self.independence_satisfied}, "
            f"observed_parties={self.responsible_parties}, required={self.required_distinct_parties}"
        )
        lines.extend(f"- [{issue.code}] {issue.message}" for issue in self.issues)
        return "\n".join(lines)

    def _explain_chinese(self) -> str:
        if self.accepted:
            summary = (
                "所有呈现签名均通过原有 COSE 密码学验证并命中显式签署者/算法批准表；"
                "每个必需策略族都有责任覆盖，且覆盖来自规定数量的不同责任主体。"
            )
        elif CODE_INDEPENDENT_WITNESS_MISSING in self.reason_codes:
            summary = (
                "两枚签名本身均有效且算法获批，但不同策略族的批准责任都归属于同一值班人；"
                "因此密码学签名有效并不等于满足规定的独立见证要求。"
            )
        elif self.uncovered_families:
            summary = "一个或多个必需策略族没有有效的、经批准的责任覆盖。"
        else:
            summary = "一个或多个签名未通过显式签署者 KID、算法批准或密码学验证。"

        lines = [
            f"裁决：{'接受' if self.accepted else '拒绝'}",
            summary,
        ]
        for signer in self.signers:
            if signer.signature_valid is True:
                validity_text = "密码学验签通过"
            elif signer.signature_valid is False:
                validity_text = "密码学验签未通过"
            else:
                validity_text = "未完成密码学验签"
            lines.append(
                f"签名 #{signer.index}：KID={signer.kid or '缺失'}，算法={signer.algorithm_name or '未知'}，"
                f"{validity_text}，批准表认可={'是' if signer.approved else '否'}，"
                f"责任主体={signer.responsible_party or '未声明'}，策略族={','.join(signer.families) or '无'}"
            )
            lines.extend(f"  - [{issue.code}] {issue.message}" for issue in signer.issues)

        for family in self.families:
            coverage_text = "已覆盖" if family.covered else "未覆盖"
            parties_text = "、".join(family.responsible_parties) or "无"
            lines.append(
                f"策略族 {family.family}：{coverage_text}；有效批准签署者序号={family.signer_indexes}；"
                f"责任主体={parties_text}"
            )
            lines.extend(f"  - [{issue.code}] {issue.message}" for issue in family.issues)

        if not self.independence_satisfied:
            missing_count = max(0, self.required_distinct_parties - len(self.responsible_parties))
            lines.append(
                "独立见证复核：不同 KID 或不同算法族只证明使用了不同密钥，不证明责任相互独立。"
                f"当前各策略族的有效覆盖只归属于 {len(self.responsible_parties)} 个责任主体"
                f"（{('、'.join(self.responsible_parties) or '无')}），规定至少需要 "
                f"{self.required_distinct_parties} 个独立责任主体，因此仍缺 {missing_count} 份独立见证。"
            )
            for issue in self.issues:
                if issue.code == CODE_DUPLICATE_RESPONSIBLE_PARTY:
                    lines.append(f"  - [{issue.code}] {issue.message}")
        elif self.accepted:
            lines.append("独立见证复核：必需策略族已由满足数量要求的不同责任主体覆盖。")

        for issue in self.issues:
            if issue.code not in (
                CODE_INDEPENDENT_WITNESS_MISSING,
                CODE_DUPLICATE_RESPONSIBLE_PARTY,
            ):
                lines.append(f"- [{issue.code}] {issue.message}")
        return "\n".join(lines)


def coerce_approval_table(
    approval_table: Union[ApprovalTable, SignerApproval, Sequence[SignerApproval], Mapping[KIDInput, Any]],
    required_families: Optional[Sequence[str]] = None,
    require_cross_family_independence: bool = True,
    min_distinct_parties: Optional[int] = None,
) -> ApprovalTable:
    if isinstance(approval_table, ApprovalTable):
        return approval_table
    if isinstance(approval_table, SignerApproval):
        approval_table = [approval_table]
    if isinstance(approval_table, Mapping):
        return ApprovalTable.from_mapping(
            approval_table,
            required_families=required_families,
            require_cross_family_independence=require_cross_family_independence,
            min_distinct_parties=min_distinct_parties,
        )
    if isinstance(approval_table, Sequence) and not isinstance(approval_table, (str, bytes)):
        return ApprovalTable(
            approval_table,
            required_families=required_families,
            require_cross_family_independence=require_cross_family_independence,
            min_distinct_parties=min_distinct_parties,
        )
    raise TypeError("approval_table must be an ApprovalTable, SignerApproval, sequence, or mapping")


def _extract_signers(message: Any) -> List[SignCommon]:
    if isinstance(message, (bytes, bytearray)):
        from pycose.messages.cosemessage import CoseMessage

        message = CoseMessage.decode(bytes(message))

    from pycose.messages.sign1message import Sign1Message
    from pycose.messages.signmessage import SignMessage

    if isinstance(message, SignMessage):
        return list(message.signers)
    if isinstance(message, Sign1Message):
        return [message]
    if isinstance(message, Sequence) and not isinstance(message, (str, bytes)):
        return list(message)
    signers = getattr(message, "signers", None)
    if isinstance(signers, Sequence) and not isinstance(signers, (str, bytes)):
        return list(signers)
    if hasattr(message, "verify_signature") and hasattr(message, "signature"):
        return [message]
    raise TypeError("message must be a COSE_Sign, COSE_Sign1, encoded COSE bytes, or signer sequence")


def _normalize_key_map(
    keys: Optional[Union[CoseKey, Sequence[CoseKey], Mapping[KIDInput, CoseKey]]],
) -> Dict[bytes, CoseKey]:
    if keys is None:
        return {}
    if isinstance(keys, CoseKey):
        keys = [keys]
    if isinstance(keys, Mapping):
        return {_normalize_kid(kid): key for kid, key in keys.items()}
    if isinstance(keys, Sequence) and not isinstance(keys, (str, bytes)):
        key_map: Dict[bytes, CoseKey] = {}
        for key in keys:
            kid = getattr(key, "kid", b"")
            normalized_kid = _normalize_kid(kid)
            if not normalized_kid:
                raise ValueError("Keys supplied as a sequence must have a KID")
            key_map[normalized_kid] = key
        return key_map
    raise TypeError("keys must be a CoseKey, sequence of CoseKey, or KID-to-key mapping")


def _header_value(signer: SignCommon, attribute: Type[Any]) -> Tuple[Any, Optional[PolicyIssue]]:
    try:
        return signer.get_attr(attribute), None
    except Exception as exc:
        return None, PolicyIssue(
            CODE_MALFORMED_HEADER,
            f"Header {attribute.fullname if hasattr(attribute, 'fullname') else attribute} could not be read: {exc}",
        )


def _evaluate_signer(
    index: int,
    signer: SignCommon,
    table: ApprovalTable,
    key_map: Mapping[bytes, CoseKey],
    detached_payload: Optional[bytes],
) -> SignerReport:
    issues: List[PolicyIssue] = []

    raw_kid, kid_issue = _header_value(signer, KID)
    if kid_issue is not None:
        kid_issue.signer_index = index
        issues.append(kid_issue)

    raw_algorithm, algorithm_header_issue = _header_value(signer, Algorithm)
    if algorithm_header_issue is not None:
        algorithm_header_issue.signer_index = index
        issues.append(algorithm_header_issue)

    kid_bytes = _normalize_kid(raw_kid) if raw_kid is not None else None
    approval = table.for_kid(kid_bytes)

    current_key = getattr(signer, "key", None)
    if approval is None and kid_bytes is None and isinstance(current_key, CoseKey) and current_key.kid:
        key_kid = _normalize_kid(current_key.kid)
        approval = table.for_kid(key_kid)
        if approval is not None:
            kid_bytes = key_kid

    kid_text = _kid_text(kid_bytes)
    algorithm_id: Optional[int] = None
    if raw_algorithm is not None:
        try:
            algorithm_id = _algorithm_identifier(raw_algorithm)
        except (TypeError, ValueError):
            algorithm_id = None
    algorithm_name = _algorithm_label(raw_algorithm)

    verification_error: Optional[PolicyIssue] = None
    signature_valid: Optional[bool] = None

    verification_key: Optional[CoseKey] = None
    if approval is not None and approval.key is not None:
        verification_key = approval.key
    elif kid_bytes is not None and kid_bytes in key_map:
        verification_key = key_map[kid_bytes]
    elif isinstance(current_key, CoseKey):
        verification_key = current_key

    if verification_key is None:
        issues.append(PolicyIssue(
            CODE_MISSING_KEY,
            f"Signature #{index} has no verification key in approval entry, key map, or signer",
            signer_index=index,
        ))
    else:
        signer.key = verification_key
        try:
            signature_valid = bool(signer.verify_signature(detached_payload=detached_payload))
        except Exception as exc:
            signature_valid = False
            verification_error = PolicyIssue(
                CODE_VERIFICATION_ERROR,
                f"Signature #{index} verification raised {type(exc).__name__}: {exc}",
                signer_index=index,
            )
            issues.append(verification_error)
        if signature_valid is False and verification_error is None:
            issues.append(PolicyIssue(
                CODE_SIGNATURE_INVALID,
                f"Signature #{index} failed cryptographic verification for KID {kid_text!r}",
                signer_index=index,
            ))

    if approval is None:
        issues.append(PolicyIssue(
            CODE_SIGNER_UNKNOWN,
            f"No explicit approval-table entry matches signer KID {kid_text!r}",
            signer_index=index,
        ))
        return SignerReport(
            index=index,
            kid=kid_text,
            algorithm_id=algorithm_id,
            algorithm_name=algorithm_name,
            status=CODE_SIGNER_UNKNOWN,
            signature_valid=signature_valid,
            approved=False,
            signer_id=None,
            role=None,
            responsible_party=None,
            families=[],
            issues=issues,
        )

    algorithm_approved = raw_algorithm is not None and approval.allows_algorithm(raw_algorithm)
    if raw_algorithm is None:
        issues.append(PolicyIssue(
            CODE_ALGORITHM_MISSING,
            f"Signature #{index} has no COSE algorithm header",
            signer_index=index,
        ))
    elif algorithm_id is None:
        issues.append(PolicyIssue(
            CODE_ALGORITHM_UNSUPPORTED,
            f"Signature #{index} uses an algorithm that pycose cannot resolve: {algorithm_name!r}",
            signer_index=index,
        ))
    elif not algorithm_approved:
        issues.append(PolicyIssue(
            CODE_ALGORITHM_NOT_APPROVED,
            f"Signature #{index} uses {algorithm_name!r} (id={algorithm_id}), which is not in the "
            f"approved algorithm list {list(approval.allowed_algorithm_ids)} for KID {approval.kid_text!r}",
            signer_index=index,
        ))

    approved = (
        verification_key is not None
        and signature_valid is True
        and raw_algorithm is not None
        and algorithm_id is not None
        and algorithm_approved
        and kid_issue is None
    )

    if verification_error is not None:
        status = CODE_VERIFICATION_ERROR
    elif signature_valid is False:
        status = CODE_SIGNATURE_INVALID
    elif verification_key is None:
        status = CODE_MISSING_KEY
    elif raw_algorithm is None:
        status = CODE_ALGORITHM_MISSING
    elif algorithm_id is None:
        status = CODE_ALGORITHM_UNSUPPORTED
    elif not algorithm_approved:
        status = CODE_ALGORITHM_NOT_APPROVED
    else:
        status = STATUS_VALID_APPROVED

    return SignerReport(
        index=index,
        kid=approval.kid_text,
        algorithm_id=algorithm_id,
        algorithm_name=algorithm_name,
        status=status,
        signature_valid=signature_valid,
        approved=approved,
        signer_id=approval.signer_id,
        role=approval.role,
        responsible_party=approval.responsible_party,
        families=list(approval.family_names),
        issues=issues,
    )


def _build_family_coverage(
    required_families: Sequence[str],
    signer_reports: Sequence[SignerReport],
) -> List[FamilyCoverage]:
    family_reports: List[FamilyCoverage] = []
    for family in required_families:
        matching_reports = [report for report in signer_reports if family in report.families]
        covered_reports = [report for report in matching_reports if report.approved]
        signer_indexes = [report.index for report in covered_reports]
        parties: List[str] = []
        for report in covered_reports:
            party = report.responsible_party or ""
            if party and party not in parties:
                parties.append(party)

        issues: List[PolicyIssue] = []
        if not covered_reports:
            issues.append(PolicyIssue(
                CODE_POLICY_FAMILY_UNCOVERED,
                f"Required policy family {family!r} has no cryptographically valid, "
                "algorithm-approved signer in the explicit table",
                family=family,
            ))
        elif not parties:
            issues.append(PolicyIssue(
                CODE_RESPONSIBLE_PARTY_MISSING,
                f"Policy family {family!r} is covered by approved signatures but no responsible party is declared",
                family=family,
            ))

        family_reports.append(FamilyCoverage(
            family=family,
            covered=bool(covered_reports),
            satisfied=bool(covered_reports and parties),
            signer_indexes=signer_indexes,
            responsible_parties=parties,
            distinct_party_count=len(parties),
            issues=issues,
        ))
    return family_reports


def _evaluate_independence(
    required_families: Sequence[str],
    family_reports: Sequence[FamilyCoverage],
    table: ApprovalTable,
) -> Tuple[List[str], int, bool, List[PolicyIssue]]:
    party_families: Dict[str, set] = defaultdict(set)
    for family_report in family_reports:
        if not family_report.covered:
            continue
        for party in family_report.responsible_parties:
            party_families[party].add(family_report.family)

    parties = sorted(party_families)
    if table.require_cross_family_independence:
        required_parties = table.min_distinct_parties or max(1, len(required_families))
    else:
        required_parties = table.min_distinct_parties or 1

    issues: List[PolicyIssue] = []
    for party, families in sorted(party_families.items()):
        shared_families = sorted(families)
        if len(shared_families) > 1:
            issues.append(PolicyIssue(
                CODE_DUPLICATE_RESPONSIBLE_PARTY,
                f"Responsible party {party!r} covers policy families {shared_families}; "
                "distinct KIDs or algorithm families do not establish independent witnesses",
                party=party,
            ))

    satisfied = len(parties) >= required_parties
    if not satisfied:
        missing_count = required_parties - len(parties)
        shared_parties = [
            party for party, families in party_families.items() if len(families) > 1
        ]
        issues.append(PolicyIssue(
            CODE_INDEPENDENT_WITNESS_MISSING,
            f"Required {required_parties} distinct responsible parties but observed {len(parties)} "
            f"({parties}); missing {missing_count} independent witness(es). Shared party(ies): {shared_parties}",
        ))

    return parties, required_parties, satisfied, issues


def evaluate_signoff(
    message: Union[bytes, "SignMessage", "Sign1Message", Sequence[SignCommon]],
    approval_table: Union[
        ApprovalTable,
        SignerApproval,
        Sequence[SignerApproval],
        Mapping[KIDInput, Mapping[str, Any]],
    ],
    *,
    keys: Optional[Union[CoseKey, Sequence[CoseKey], Mapping[KIDInput, CoseKey]]] = None,
    detached_payload: Optional[bytes] = None,
    required_families: Optional[Sequence[str]] = None,
    require_cross_family_independence: Optional[bool] = None,
    min_distinct_parties: Optional[int] = None,
) -> SignoffReport:
    """Verify COSE signatures and adjudicate an explicit archive sign-off policy.

    Every signature is verified with the existing COSE verification path.  The
    approval table then checks the signer KID, allowed algorithms, policy-family
    coverage and separation of responsible parties.

    :param message: decoded ``SignMessage``/``Sign1Message``, encoded COSE bytes,
        or an iterable of ``CoseSignature``/``Sign1Message`` objects.
    :param approval_table: :class:`ApprovalTable`, one or more
        :class:`SignerApproval` entries, or ``{kid: approval_dict}`` mapping.
    :param keys: optional KID-to-key mapping, sequence of keys with KIDs, or one key.
    :param detached_payload: payload for detached COSE signatures.
    :param required_families: override the table's required policy families.
    :param require_cross_family_independence: override table independence setting.
    :param min_distinct_parties: override the minimum distinct responsible parties.
    :returns: a structured :class:`SignoffReport` with per-signature and per-family findings.
    """
    table = coerce_approval_table(
        approval_table,
        required_families=required_families,
        require_cross_family_independence=True
        if require_cross_family_independence is None
        else require_cross_family_independence,
        min_distinct_parties=min_distinct_parties,
    )

    if required_families is not None:
        table.required_families = tuple(str(family) for family in required_families)
    if require_cross_family_independence is not None:
        table.require_cross_family_independence = require_cross_family_independence
    if min_distinct_parties is not None:
        table.min_distinct_parties = min_distinct_parties

    signers = _extract_signers(message)
    key_map = _normalize_key_map(keys)

    signer_reports = [
        _evaluate_signer(index, signer, table, key_map, detached_payload)
        for index, signer in enumerate(signers)
    ]
    family_reports = _build_family_coverage(table.required_families, signer_reports)
    parties, required_parties, independence_satisfied, independence_issues = _evaluate_independence(
        table.required_families,
        family_reports,
        table,
    )

    covered_families = [family.family for family in family_reports if family.satisfied]
    uncovered_families = [family.family for family in family_reports if not family.satisfied]

    issues: List[PolicyIssue] = []
    for signer_report in signer_reports:
        issues.extend(signer_report.issues)
    for family_report in family_reports:
        issues.extend(family_report.issues)
    issues.extend(independence_issues)

    all_signers_approved = bool(signer_reports) and all(report.approved for report in signer_reports)
    all_families_satisfied = bool(family_reports) and all(family.satisfied for family in family_reports)
    accepted = all_signers_approved and all_families_satisfied and independence_satisfied

    if accepted:
        message_text = (
            "All presented signatures are valid and approved; every required policy family "
            "has coverage from the required distinct responsible parties."
        )
        status = STATUS_ACCEPTED
    elif any(issue.code == CODE_INDEPENDENT_WITNESS_MISSING for issue in issues):
        message_text = (
            "Both signatures may be cryptographically valid, but the package still lacks the "
            "required independent witness because approved policy-family coverage shares one "
            "responsible party."
        )
        status = STATUS_REJECTED
    elif uncovered_families:
        message_text = "One or more required policy families lack valid approved responsibility coverage."
        status = STATUS_REJECTED
    else:
        message_text = "One or more signatures do not satisfy the explicit signer and algorithm approval table."
        status = STATUS_REJECTED

    return SignoffReport(
        accepted=accepted,
        status=status,
        message=message_text,
        signers=signer_reports,
        families=family_reports,
        required_families=list(table.required_families),
        covered_families=covered_families,
        uncovered_families=uncovered_families,
        responsible_parties=parties,
        required_distinct_parties=required_parties,
        independence_satisfied=independence_satisfied,
        issues=issues,
    )


verify_signoff_policy = evaluate_signoff
