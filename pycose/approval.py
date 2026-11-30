"""Read-only evidence for recipient-scoped COSE approvals.

The functions in this module do not decrypt, re-encode, or mutate a COSE
message.  They walk the recipient tree that is actually present in the
message, retain the protected/unprotected origin of every header field, and
bind each row of an external approval table to at most one recipient path.
"""

from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from hashlib import sha256
from itertools import combinations
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple, Union

import cbor2

from pycose.algorithms import CoseAlgorithm
from pycose.exceptions import CoseException
from pycose.keys.cosekey import CoseKey
from pycose.messages.cosemessage import CoseMessage

Path = Tuple[int, ...]

PROTECTED = "protected"
UNPROTECTED = "unprotected"


class ApprovalVerificationError(CoseException):
    """Raised when an approval evidence object is explicitly asserted valid."""


@dataclass(frozen=True)
class ApprovalIssue:
    """A single, immutable verification finding."""

    code: str
    message: str
    path: Optional[Path] = None
    approval_id: Optional[str] = None
    detail: Tuple[Any, ...] = ()


@dataclass(frozen=True)
class HeaderFieldEvidence:
    """A header field together with its exact COSE header bucket."""

    name: str
    identifier: Union[int, str]
    source: str
    value: Any
    raw_value: Any

    @property
    def bucket(self) -> str:
        """Alias for ``source`` for callers that use COSE terminology."""

        return self.source

    @property
    def origin(self) -> str:
        return self.source


@dataclass(frozen=True)
class ApprovalRegistration:
    """One external approval row and its resolved branch binding."""

    index: int
    approval_id: Optional[str]
    declared_path: Optional[Path]
    path: Optional[Path]
    department: Optional[str]
    kid: Optional[bytes]
    purposes: Tuple[str, ...]
    active: bool
    effective: bool
    issues: Tuple[ApprovalIssue, ...]

    @property
    def bound_path(self) -> Optional[Path]:
        return self.path

    @property
    def is_valid(self) -> bool:
        return self.effective


@dataclass(frozen=True)
class RecipientEvidence:
    """Evidence for one independently verifiable recipient branch."""

    path: Path
    recipient_type: str
    kid: Optional[bytes]
    department: Optional[str]
    algorithm: Any
    protected_header_encoded: bytes
    protected_header_sha256: str
    header_fields: Tuple[HeaderFieldEvidence, ...]
    children: Tuple[Path, ...]
    fingerprint: str
    duplicate_registration: bool
    approval_ids: Tuple[str, ...]
    effective_approval_ids: Tuple[str, ...]
    purposes: Tuple[str, ...]
    valid: bool
    issues: Tuple[ApprovalIssue, ...]

    @property
    def ok(self) -> bool:
        return self.valid

    @property
    def is_valid(self) -> bool:
        return self.valid

    @property
    def headers(self) -> Tuple[HeaderFieldEvidence, ...]:
        return self.header_fields

    @property
    def approval_id(self) -> Optional[str]:
        return self.effective_approval_ids[0] if len(self.effective_approval_ids) == 1 else None

    @property
    def status(self) -> str:
        return "approved" if self.valid else "rejected"

    def sources_of(self, name: str) -> Tuple[str, ...]:
        """Return the exact header bucket(s) carrying ``name``."""

        wanted = name.upper()
        return tuple(field.source for field in self.header_fields if field.name.upper() == wanted)


@dataclass(frozen=True)
class ApprovalEvidence:
    """Immutable report over a COSE recipient tree and an approval table."""

    branches: Tuple[RecipientEvidence, ...]
    registrations: Tuple[ApprovalRegistration, ...]
    issues: Tuple[ApprovalIssue, ...]
    conflicting_purposes: Tuple[Tuple[str, str], ...] = ()

    @property
    def valid(self) -> bool:
        return bool(self.branches) and not self.issues and all(branch.valid for branch in self.branches)

    @property
    def ok(self) -> bool:
        return self.valid

    @property
    def is_valid(self) -> bool:
        return self.valid

    @property
    def errors(self) -> Tuple[ApprovalIssue, ...]:
        return self.issues

    @property
    def paths(self) -> Tuple[Path, ...]:
        return tuple(branch.path for branch in self.branches)

    def branch(self, path: Iterable[int]) -> RecipientEvidence:
        wanted = tuple(path)
        for branch in self.branches:
            if branch.path == wanted:
                return branch
        raise KeyError(f"No recipient branch at path {wanted}")

    def issues_for(self, path: Iterable[int]) -> Tuple[ApprovalIssue, ...]:
        wanted = tuple(path)
        return tuple(issue for issue in self.issues if issue.path == wanted)

    def assert_valid(self) -> None:
        if not self.valid:
            codes = ", ".join(sorted({issue.code for issue in self.issues})) or "invalid branch"
            raise ApprovalVerificationError(f"Approval evidence is not valid: {codes}")

    def as_dict(self) -> Dict[str, Any]:
        """Return a fresh JSON-friendly representation of this evidence."""

        return {
            "valid": self.valid,
            "conflicting_purposes": [list(pair) for pair in self.conflicting_purposes],
            "branches": [_branch_as_dict(branch) for branch in self.branches],
            "registrations": [_registration_as_dict(row) for row in self.registrations],
            "issues": [_issue_as_dict(issue) for issue in self.issues],
        }

    def to_dict(self) -> Dict[str, Any]:
        return self.as_dict()


@dataclass(frozen=True)
class ApprovalTable:
    """Optional container for an approval row sequence and purpose policy."""

    entries: Tuple[Any, ...]
    conflicting_purposes: Tuple[Any, ...] = ()

    def __init__(self, entries: Iterable[Any], conflicting_purposes: Iterable[Any] = ()):
        object.__setattr__(self, "entries", tuple(entries))
        object.__setattr__(self, "conflicting_purposes", tuple(conflicting_purposes))


class ApprovalEvidenceBuilder:
    """Reusable builder for read-only approval evidence."""

    def __init__(self, conflicting_purposes: Optional[Iterable[Any]] = None):
        self.conflicting_purposes = tuple(conflicting_purposes or ())

    def build(self, message: Any, approval_table: Any) -> ApprovalEvidence:
        return build_approval_evidence(
            message,
            approval_table,
            conflicting_purposes=self.conflicting_purposes,
        )


@dataclass
class _ApprovalRow:
    index: int
    approval_id: Optional[str]
    declared_path: Optional[Path]
    path: Optional[Path]
    department: Optional[str]
    kid: Optional[bytes]
    purposes: Tuple[str, ...]
    active: bool
    conflicts: Tuple[Tuple[str, str], ...]
    effective: bool = False
    issues: List[ApprovalIssue] = field(default_factory=list)


_MISSING = object()


def _pick(row: Any, names: Iterable[str], default: Any = _MISSING) -> Any:
    for name in names:
        if isinstance(row, Mapping) and name in row:
            return row[name]
        if not isinstance(row, Mapping) and hasattr(row, name):
            return getattr(row, name)
    return default


def _attribute_name(attribute: Any) -> str:
    if hasattr(attribute, "fullname"):
        return str(attribute.fullname)
    if isinstance(attribute, str):
        return attribute
    return str(attribute)


def _attribute_identifier(attribute: Any) -> Union[int, str]:
    if hasattr(attribute, "identifier"):
        return attribute.identifier
    if isinstance(attribute, (int, str)):
        return attribute
    return str(attribute)


def _freeze(value: Any) -> Any:
    if isinstance(value, CoseKey):
        return _freeze(dict(value))
    if isinstance(value, Mapping):
        frozen = [(_freeze(key), _freeze(item)) for key, item in value.items()]
        return tuple(sorted(frozen, key=lambda pair: repr(pair[0])))
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(item) for item in value)
    if isinstance(value, (set, frozenset)):
        return tuple(sorted((_freeze(item) for item in value), key=repr))
    return value


def _cbor_default(encoder: Any, value: Any) -> Any:
    del encoder
    if isinstance(value, CoseKey):
        return dict(value)
    if hasattr(value, "identifier"):
        return value.identifier
    return repr(value)


def _canonical_header(header: Mapping[Any, Any]) -> List[List[Any]]:
    rows = []
    for key, value in header.items():
        rows.append([_attribute_identifier(key), _freeze(value)])
    return sorted(rows, key=lambda row: repr(row[0]))


def _digest(value: Any) -> str:
    return sha256(cbor2.dumps(value, canonical=True, default=_cbor_default)).hexdigest()


def _raw_protected_header(recipient: Any) -> Mapping[Any, Any]:
    encoded = recipient.phdr_encoded
    if not encoded:
        return {}
    try:
        decoded = cbor2.loads(encoded)
    except (TypeError, ValueError):
        return {}
    return decoded if isinstance(decoded, Mapping) else {}


def _raw_header_value(raw_header: Mapping[Any, Any], parsed_key: Any, default: Any) -> Any:
    wanted = _attribute_identifier(parsed_key)
    for key, value in raw_header.items():
        if _attribute_identifier(key) == wanted:
            return value
    return default


def _header_fields(recipient: Any) -> Tuple[HeaderFieldEvidence, ...]:
    raw_protected = _raw_protected_header(recipient)
    fields = []

    for source, header, raw_header in (
        (PROTECTED, recipient.phdr, raw_protected),
        (UNPROTECTED, recipient.uhdr, recipient.uhdr),
    ):
        for key, parsed_value in header.items():
            raw_value = _raw_header_value(raw_header, key, parsed_value)
            fields.append(
                HeaderFieldEvidence(
                    name=_attribute_name(key),
                    identifier=_attribute_identifier(key),
                    source=source,
                    value=_freeze(parsed_value),
                    raw_value=_freeze(raw_value),
                )
            )

    return tuple(sorted(fields, key=lambda item: (item.source, repr(item.identifier), item.name)))


def _bucket_value(branch: Any, identifier: Union[int, str], default: Any = None) -> Any:
    for source, header in ((PROTECTED, branch.phdr), (UNPROTECTED, branch.uhdr)):
        del source
        for key, value in header.items():
            if _attribute_identifier(key) == identifier:
                return value
    return default


def _department_value(branch: Any) -> Optional[str]:
    names = {"DEPARTMENT", "DEPARTMENT_ID", "DEPT", "DEPT_ID"}
    for header in (branch.phdr, branch.uhdr):
        for key, value in header.items():
            if _attribute_name(key).upper() in names:
                if isinstance(value, bytes):
                    return value.decode("utf-8", "surrogateescape")
                return str(value)
    return None


def _coerce_message(message: Any) -> Any:
    if isinstance(message, (bytes, bytearray)):
        message = CoseMessage.decode(bytes(message))
    if isinstance(message, (list, tuple)):
        message = type("RecipientContainer", (), {"recipients": message})()
    if not hasattr(message, "recipients"):
        raise TypeError("message must be a COSE message with recipients, or encoded COSE bytes")
    return message


def _walk_recipients(message: Any) -> Tuple[List[Dict[str, Any]], List[ApprovalIssue]]:
    branches: List[Dict[str, Any]] = []
    issues: List[ApprovalIssue] = []
    seen: Set[int] = set()

    def walk(recipients: Any, prefix: Path) -> None:
        if recipients is None:
            return
        if not isinstance(recipients, (list, tuple)):
            issues.append(ApprovalIssue("INVALID_RECIPIENT", "recipient collection is not a list", prefix or None))
            return

        for index, recipient in enumerate(recipients):
            path = prefix + (index,)
            if id(recipient) in seen:
                issues.append(
                    ApprovalIssue("RECIPIENT_CYCLE", "recipient tree contains a cycle", path)
                )
                continue
            seen.add(id(recipient))

            try:
                fields = _header_fields(recipient)
            except (AttributeError, TypeError, ValueError) as exc:
                issues.append(
                    ApprovalIssue("INVALID_RECIPIENT", f"recipient headers cannot be inspected: {exc}", path)
                )
                continue

            protected_identifiers = {
                field.identifier for field in fields if field.source == PROTECTED
            }
            unprotected_identifiers = {
                field.identifier for field in fields if field.source == UNPROTECTED
            }
            duplicated = protected_identifiers.intersection(unprotected_identifiers)
            for identifier in sorted(duplicated, key=repr):
                issues.append(
                    ApprovalIssue(
                        "HEADER_SOURCE_CONFLICT",
                        f"header parameter {identifier!r} occurs in both protected and unprotected buckets",
                        path,
                        detail=(identifier,),
                    )
                )

            try:
                children = recipient.recipients
            except AttributeError:
                children = ()

            protected_encoded = bytes(recipient.phdr_encoded or b"")
            child_paths = tuple(path + (i,) for i in range(len(children or ())))
            kid = _bucket_value(recipient, 4)
            kid = bytes(kid) if isinstance(kid, (bytes, bytearray)) else None
            department = _department_value(recipient)
            algorithm = _bucket_value(recipient, 1)

            fingerprint_payload = {
                "version": 1,
                "path": list(path),
                "recipient_type": type(recipient).__name__,
                "protected": protected_encoded,
                "unprotected": _canonical_header(recipient.uhdr),
                "children": [list(child) for child in child_paths],
            }
            branch = {
                "path": path,
                "branch": recipient,
                "recipient_type": type(recipient).__name__,
                "kid": kid,
                "department": department,
                "algorithm": algorithm,
                "protected_header_encoded": protected_encoded,
                "protected_header_sha256": sha256(protected_encoded).hexdigest(),
                "header_fields": fields,
                "children": child_paths,
                "fingerprint": _digest(fingerprint_payload),
            }
            branches.append(branch)
            walk(children, path)

    walk(message.recipients, ())
    return branches, issues


def _normalize_path(value: Any) -> Optional[Path]:
    if value is None:
        return None
    if isinstance(value, int):
        return (value,)
    if isinstance(value, str):
        text = value.strip()
        if text in ("", "/", "$"):
            return ()
        text = text.replace("recipients/", "").replace("recipient/", "")
        parts = [part for part in text.replace(".", "/").strip("/").split("/") if part]
        return tuple(int(part) for part in parts)
    if isinstance(value, Sequence):
        return tuple(int(part) for part in value)
    raise ValueError(f"invalid recipient path: {value!r}")


def _normalize_kid(value: Any) -> Optional[bytes]:
    if value is None:
        return None
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, str):
        return value.encode("utf-8")
    raise ValueError(f"invalid KID: {value!r}")


def _normalize_department(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.decode("utf-8", "surrogateescape")
    return str(value)


def _normalize_purposes(value: Any) -> Tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        values = (value,)
    elif isinstance(value, Mapping):
        values = tuple(value.keys())
    elif isinstance(value, Sequence):
        values = tuple(value)
    else:
        values = (value,)

    result = []
    for purpose in values:
        if isinstance(purpose, bytes):
            purpose = purpose.decode("utf-8", "surrogateescape")
        purpose = str(purpose).strip()
        if purpose and purpose not in result:
            result.append(purpose)
    return tuple(result)


def _purpose_pair(left: str, right: str) -> Optional[Tuple[str, str]]:
    if left == right:
        return None
    return tuple(sorted((left, right)))  # type: ignore[return-value]


def _normalize_conflicts(value: Any) -> Tuple[Tuple[str, str], ...]:
    pairs: Set[Tuple[str, str]] = set()
    if not value:
        return ()

    if isinstance(value, Mapping):
        items = []
        for left, rights in value.items():
            if isinstance(rights, (str, bytes)):
                rights = (rights,)
            items.append((left, rights))
    else:
        items = [(None, value)]

    for left, rights in items:
        rights = tuple(rights) if not isinstance(rights, (str, bytes)) else (rights,)
        if left is not None:
            for right in rights:
                pair = _purpose_pair(_normalize_purposes(left)[0], _normalize_purposes(right)[0])
                if pair:
                    pairs.add(pair)
        else:
            for item in rights:
                if isinstance(item, Mapping):
                    for nested_left, nested_rights in item.items():
                        for nested in _normalize_conflicts({nested_left: nested_rights}):
                            pairs.add(nested)
                elif isinstance(item, (str, bytes)):
                    continue
                else:
                    purposes = _normalize_purposes(item)
                    for left_purpose, right_purpose in combinations(purposes, 2):
                        pair = _purpose_pair(left_purpose, right_purpose)
                        if pair:
                            pairs.add(pair)

    return tuple(sorted(pairs))


def _looks_like_approval(value: Any) -> bool:
    if not isinstance(value, Mapping):
        return hasattr(value, "approval_id") or hasattr(value, "path") or hasattr(value, "purpose")
    keys = {str(key).lower() for key in value}
    return bool(keys.intersection({
        "approval_id", "id", "approval", "reference", "path", "branch", "recipient_path",
        "purpose", "purposes", "use", "uses", "kid",
    }))


def _table_entries(table: Any) -> Tuple[Tuple[Any, ...], Tuple[Tuple[str, str], ...]]:
    conflicts: Tuple[Tuple[str, str], ...] = ()

    if isinstance(table, ApprovalTable):
        entries = table.entries
        conflicts = _normalize_conflicts(table.conflicting_purposes)
    elif isinstance(table, Mapping):
        policy = table.get("conflicting_purposes", table.get("purpose_conflicts", ()))
        conflicts = _normalize_conflicts(policy)
        if "approvals" in table:
            entries = table["approvals"]
        elif "entries" in table:
            entries = table["entries"]
        elif _looks_like_approval(table):
            entries = (table,)
        else:
            translated = []
            for approval_id, row in table.items():
                if str(approval_id).lower() in {"conflicting_purposes", "purpose_conflicts"}:
                    continue
                if isinstance(row, Mapping):
                    row = dict(row)
                    row.setdefault("approval_id", approval_id)
                else:
                    row = {"approval_id": approval_id, "path": row}
                translated.append(row)
            entries = translated
    elif isinstance(table, Sequence) and not isinstance(table, (str, bytes, bytearray)):
        entries = table
    else:
        raise TypeError("approval table must be a sequence, mapping, or ApprovalTable")

    if isinstance(entries, Mapping):
        entries = (entries,)
    if not isinstance(entries, (list, tuple)):
        raise TypeError("approval entries must be a sequence")
    return tuple(entries), conflicts


def _parse_approvals(table: Any) -> Tuple[List[_ApprovalRow], Tuple[Tuple[str, str], ...], List[ApprovalIssue]]:
    entries, conflicts = _table_entries(table)
    rows: List[_ApprovalRow] = []
    issues: List[ApprovalIssue] = []
    derived_conflicts: Set[Tuple[str, str]] = set(conflicts)

    for index, entry in enumerate(entries):
        approval_id = _pick(entry, ("approval_id", "id", "approval", "reference"), None)
        if approval_id is not None:
            approval_id = str(approval_id)

        declared_path = None
        path_value = _pick(entry, ("path", "branch", "recipient_path", "recipient", "boundary"), None)
        try:
            declared_path = _normalize_path(path_value)
        except (TypeError, ValueError) as exc:
            issues.append(ApprovalIssue("INVALID_APPROVAL", str(exc), approval_id=approval_id))
            continue

        try:
            kid = _normalize_kid(_pick(entry, ("kid", "recipient_kid", "key_id"), None))
            department = _normalize_department(_pick(entry, ("department", "dept", "department_id"), None))
        except ValueError as exc:
            issues.append(ApprovalIssue("INVALID_APPROVAL", str(exc), approval_id=approval_id))
            continue

        purposes = _normalize_purposes(_pick(entry, ("purposes", "purpose", "uses", "use"), None))
        active_value = _pick(entry, ("active", "enabled"), True)
        revoked_value = _pick(entry, ("revoked",), False)
        active = bool(active_value) and not bool(revoked_value)

        if approval_id is None:
            issues.append(ApprovalIssue("INVALID_APPROVAL", "approval row has no approval_id", approval_id=None))
        if not purposes:
            issues.append(
                ApprovalIssue("MISSING_PURPOSE", "approval row has no purpose", approval_id=approval_id)
            )

        local_conflicts = _normalize_conflicts(
            _pick(entry, ("conflicts_with", "conflicts", "exclusive_with"), ())
        )
        derived_conflicts.update(local_conflicts)

        rows.append(
            _ApprovalRow(
                index=index,
                approval_id=approval_id,
                declared_path=declared_path,
                path=None,
                department=department,
                kid=kid,
                purposes=purposes,
                active=active,
                conflicts=local_conflicts,
            )
        )

    return rows, tuple(sorted(derived_conflicts)), issues


def _branch_department(branch: Mapping[str, Any]) -> Optional[str]:
    if branch["department"] is not None:
        return branch["department"]
    if branch["kid"] is not None:
        return branch["kid"].decode("utf-8", "surrogateescape")
    return None


def _matches(branch: Mapping[str, Any], row: _ApprovalRow) -> bool:
    if row.kid is not None and branch["kid"] != row.kid:
        return False
    if row.department is not None:
        branch_department = _branch_department(branch)
        if branch_department is None:
            return False
        if branch_department.casefold() != row.department.casefold():
            return False
    return True


def _bind_approvals(
    rows: List[_ApprovalRow],
    branches: List[Dict[str, Any]],
    issues: List[ApprovalIssue],
) -> None:
    by_path = {branch["path"]: branch for branch in branches}

    for row in rows:
        if row.declared_path is not None:
            candidate = by_path.get(row.declared_path)
            if candidate is None:
                issue = ApprovalIssue(
                    "UNKNOWN_APPROVAL_TARGET",
                    f"approval targets missing recipient path {row.declared_path}",
                    row.declared_path,
                    row.approval_id,
                )
                row.issues.append(issue)
                issues.append(issue)
                continue
            if not _matches(candidate, row):
                issue = ApprovalIssue(
                    "APPROVAL_TARGET_MISMATCH",
                    "approval department/KID does not match the recipient branch",
                    row.declared_path,
                    row.approval_id,
                )
                row.issues.append(issue)
                issues.append(issue)
                continue
            row.path = row.declared_path
            continue

        candidates = [branch for branch in branches if _matches(branch, row)]
        if row.department is None and row.kid is None:
            issue = ApprovalIssue(
                "UNBOUND_APPROVAL",
                "approval has neither a recipient path nor a department/KID",
                approval_id=row.approval_id,
            )
            row.issues.append(issue)
            issues.append(issue)
        elif len(candidates) == 1:
            row.path = candidates[0]["path"]
        elif not candidates:
            issue = ApprovalIssue(
                "UNKNOWN_APPROVAL_TARGET",
                "approval target does not match any recipient branch",
                approval_id=row.approval_id,
            )
            row.issues.append(issue)
            issues.append(issue)
        else:
            issue = ApprovalIssue(
                "AMBIGUOUS_APPROVAL_TARGET",
                "approval target matches more than one recipient branch",
                approval_id=row.approval_id,
                detail=tuple(candidate["path"] for candidate in candidates),
            )
            row.issues.append(issue)
            issues.append(issue)


def _mark_duplicate_approvals(rows: List[_ApprovalRow], issues: List[ApprovalIssue]) -> None:
    groups: Dict[str, List[_ApprovalRow]] = defaultdict(list)
    for row in rows:
        if row.approval_id is not None:
            groups[row.approval_id].append(row)

    for approval_id, group in groups.items():
        if len(group) < 2:
            continue

        bound_paths = {row.path for row in group if row.path is not None}
        for row in group:
            row.effective = False
            issue = ApprovalIssue(
                "DUPLICATE_APPROVAL",
                f"approval {approval_id!r} is registered more than once",
                row.path,
                approval_id,
                (len(group),),
            )
            row.issues.append(issue)
            issues.append(issue)

            if len(bound_paths) > 1:
                reuse = ApprovalIssue(
                    "APPROVAL_REUSED",
                    f"approval {approval_id!r} cannot cover more than one recipient branch",
                    row.path,
                    approval_id,
                    tuple(sorted(bound_paths)),
                )
                row.issues.append(reuse)
                issues.append(reuse)


def _mark_duplicate_recipients(branches: List[Dict[str, Any]], issues: List[ApprovalIssue]) -> Set[Path]:
    groups: Dict[Tuple[str, Any], List[Dict[str, Any]]] = defaultdict(list)
    for branch in branches:
        if branch["kid"] is not None:
            groups[("kid", branch["kid"])].append(branch)
        if branch["department"] is not None:
            groups[("department", branch["department"].casefold())].append(branch)

    duplicates: Set[Path] = set()
    for (kind, value), group in groups.items():
        if len(group) < 2:
            continue
        paths = tuple(branch["path"] for branch in group)
        for branch in group:
            path = branch["path"]
            if path in duplicates:
                continue
            duplicates.add(path)
            issues.append(
                ApprovalIssue(
                    "DUPLICATE_RECIPIENT",
                    f"recipient registration {kind}={value!r} occurs on multiple branches",
                    path,
                    detail=paths,
                )
            )
    return duplicates


def _activate_rows(rows: List[_ApprovalRow], duplicates: Set[Path]) -> None:
    for row in rows:
        if row.path is None:
            continue
        if row.path in duplicates:
            continue
        if any(issue.code in {
            "DUPLICATE_APPROVAL", "APPROVAL_REUSED", "APPROVAL_TARGET_MISMATCH",
            "UNKNOWN_APPROVAL_TARGET", "INVALID_APPROVAL",
        } for issue in row.issues):
            continue
        if not row.active or not row.purposes or row.approval_id is None:
            continue
        row.effective = True


def _apply_purpose_conflicts(
    rows: List[_ApprovalRow],
    branches: List[Dict[str, Any]],
    conflicts: Tuple[Tuple[str, str], ...],
    issues: List[ApprovalIssue],
) -> None:
    conflict_set = set(conflicts)
    if not conflict_set:
        return

    for branch in branches:
        path = branch["path"]
        rows_for_branch = [row for row in rows if row.path == path and row.effective]
        occurrences = []
        for row in rows_for_branch:
            for purpose in row.purposes:
                occurrences.append((purpose, row))

        blocked: Set[int] = set()
        for (left, left_row), (right, right_row) in combinations(occurrences, 2):
            pair = _purpose_pair(left, right)
            if pair is None or pair not in conflict_set:
                continue
            blocked.add(id(left_row))
            blocked.add(id(right_row))
            issues.append(
                ApprovalIssue(
                    "CONFLICTING_PURPOSES",
                    f"purposes {left!r} and {right!r} cannot be approved together",
                    path,
                    left_row.approval_id if left_row is right_row else None,
                    (left_row.approval_id, right_row.approval_id, left, right),
                )
            )

        for row in rows_for_branch:
            if id(row) in blocked:
                row.effective = False


def _build_evidence(
    message: Any,
    approval_table: Any,
    conflicting_purposes: Optional[Iterable[Any]],
) -> ApprovalEvidence:
    message = _coerce_message(message)
    branches, issues = _walk_recipients(message)

    if not branches:
        issues.append(ApprovalIssue("NO_RECIPIENTS", "COSE message has no recipient branches"))

    rows, table_conflicts, approval_issues = _parse_approvals(approval_table)
    issues.extend(approval_issues)
    extra_conflicts = _normalize_conflicts(conflicting_purposes or ())
    conflicts = tuple(sorted(set(table_conflicts).union(extra_conflicts)))

    _bind_approvals(rows, branches, issues)
    _mark_duplicate_approvals(rows, issues)
    duplicates = _mark_duplicate_recipients(branches, issues)
    _activate_rows(rows, duplicates)
    _apply_purpose_conflicts(rows, branches, conflicts, issues)

    branch_evidence = []
    for branch in branches:
        path = branch["path"]
        branch_rows = [row for row in rows if row.path == path]
        effective_rows = [row for row in branch_rows if row.effective]
        if not effective_rows:
            issue = ApprovalIssue(
                "MISSING_APPROVAL",
                "recipient branch has no effective approval",
                path,
            )
            issues.append(issue)

        branch_issues = tuple(issue for issue in issues if issue.path == path)
        critical_codes = {
            "APPROVAL_REUSED",
            "CONFLICTING_PURPOSES",
            "DUPLICATE_APPROVAL",
            "DUPLICATE_RECIPIENT",
            "HEADER_SOURCE_CONFLICT",
            "INVALID_RECIPIENT",
            "MISSING_APPROVAL",
            "RECIPIENT_CYCLE",
        }
        valid = not any(issue.code in critical_codes for issue in branch_issues)

        branch_evidence.append(
            RecipientEvidence(
                path=path,
                recipient_type=branch["recipient_type"],
                kid=branch["kid"],
                department=branch["department"],
                algorithm=branch["algorithm"],
                protected_header_encoded=branch["protected_header_encoded"],
                protected_header_sha256=branch["protected_header_sha256"],
                header_fields=branch["header_fields"],
                children=branch["children"],
                fingerprint=branch["fingerprint"],
                duplicate_registration=path in duplicates,
                approval_ids=tuple(row.approval_id for row in branch_rows if row.approval_id is not None),
                effective_approval_ids=tuple(
                    row.approval_id for row in effective_rows if row.approval_id is not None
                ),
                purposes=tuple(sorted({purpose for row in effective_rows for purpose in row.purposes})),
                valid=valid,
                issues=branch_issues,
            )
        )

    registrations = tuple(
        ApprovalRegistration(
            index=row.index,
            approval_id=row.approval_id,
            declared_path=row.declared_path,
            path=row.path,
            department=row.department,
            kid=row.kid,
            purposes=row.purposes,
            active=row.active,
            effective=row.effective,
            issues=tuple(row.issues),
        )
        for row in rows
    )

    return ApprovalEvidence(
        branches=tuple(branch_evidence),
        registrations=registrations,
        issues=tuple(issues),
        conflicting_purposes=conflicts,
    )


def build_approval_evidence(
    message: Any,
    approval_table: Any,
    *,
    conflicting_purposes: Optional[Iterable[Any]] = None,
) -> ApprovalEvidence:
    """Build immutable, recipient-scoped evidence without changing inputs.

    ``approval_table`` accepts a sequence of mappings (or :class:`ApprovalTable`).
    A row may identify its branch with ``path``/``branch`` and/or ``kid`` plus
    ``department``.  An approval ID is consumed by at most one branch; duplicate
    rows or reuse across paths are rejected rather than coalesced.

    ``conflicting_purposes`` is a policy of incompatible purpose pairs, for
    example ``{("retention", "destruction")}``.
    """

    return _build_evidence(message, approval_table, conflicting_purposes)


def verify_approval_table(
    message: Any,
    approval_table: Any,
    *,
    conflicting_purposes: Optional[Iterable[Any]] = None,
) -> ApprovalEvidence:
    """Alias for :func:`build_approval_evidence`."""

    return build_approval_evidence(
        message,
        approval_table,
        conflicting_purposes=conflicting_purposes,
    )


def verify_recipient_approvals(
    message: Any,
    approval_table: Any,
    *,
    conflicting_purposes: Optional[Iterable[Any]] = None,
) -> ApprovalEvidence:
    """Alias for :func:`build_approval_evidence`."""

    return build_approval_evidence(
        message,
        approval_table,
        conflicting_purposes=conflicting_purposes,
    )


def _jsonable(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, Mapping):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, type) and issubclass(value, CoseAlgorithm):
        return value.fullname
    if hasattr(value, "fullname"):
        return value.fullname
    return value


def _header_as_dict(field: HeaderFieldEvidence) -> Dict[str, Any]:
    return {
        "name": field.name,
        "identifier": field.identifier,
        "source": field.source,
        "bucket": field.bucket,
        "value": _jsonable(field.value),
        "raw_value": _jsonable(field.raw_value),
    }


def _branch_as_dict(branch: RecipientEvidence) -> Dict[str, Any]:
    return {
        "path": list(branch.path),
        "recipient_type": branch.recipient_type,
        "kid": _jsonable(branch.kid),
        "department": branch.department,
        "algorithm": _jsonable(branch.algorithm),
        "protected_header_sha256": branch.protected_header_sha256,
        "fingerprint": branch.fingerprint,
        "duplicate_registration": branch.duplicate_registration,
        "children": [list(path) for path in branch.children],
        "header_fields": [_header_as_dict(field) for field in branch.header_fields],
        "approval_ids": list(branch.approval_ids),
        "effective_approval_ids": list(branch.effective_approval_ids),
        "purposes": list(branch.purposes),
        "valid": branch.valid,
        "issues": [_issue_as_dict(issue) for issue in branch.issues],
    }


def _registration_as_dict(row: ApprovalRegistration) -> Dict[str, Any]:
    return {
        "index": row.index,
        "approval_id": row.approval_id,
        "declared_path": list(row.declared_path) if row.declared_path is not None else None,
        "path": list(row.path) if row.path is not None else None,
        "department": row.department,
        "kid": _jsonable(row.kid),
        "purposes": list(row.purposes),
        "active": row.active,
        "effective": row.effective,
        "issues": [_issue_as_dict(issue) for issue in row.issues],
    }


def _issue_as_dict(issue: ApprovalIssue) -> Dict[str, Any]:
    return {
        "code": issue.code,
        "message": issue.message,
        "path": list(issue.path) if issue.path is not None else None,
        "approval_id": issue.approval_id,
        "detail": _jsonable(issue.detail),
    }


__all__ = [
    "ApprovalEvidence",
    "ApprovalEvidenceBuilder",
    "ApprovalIssue",
    "ApprovalRegistration",
    "ApprovalTable",
    "ApprovalVerificationError",
    "HeaderFieldEvidence",
    "RecipientEvidence",
    "build_approval_evidence",
    "verify_approval_table",
    "verify_recipient_approvals",
]
