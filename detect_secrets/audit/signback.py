"""Offline reconciliation of audit sign-back receipts.

A baseline is a redacted release: it contains candidate identities and line
numbers, but not the raw secret.  Reviewers sign audit receipts offline, and
the same receipt number (often a line number) may legally appear in more than
one batch.  A receipt therefore must never be resolved by its number alone.

This module binds each receipt to all of the following before applying it:

* the release/batch that published the redacted document;
* the candidate identity (filename, secret hash, secret type, line);
* the approval window in which the sign-back was made; and
* any declared replacement relationship for the candidate.

The ledger is append-only and deterministic.  Submitting the same receipt
again is idempotent; submitting new receipts recomputes the view from the full
history without rewriting earlier submissions.
"""
import hashlib
import json
import os
from dataclasses import dataclass
from dataclasses import replace
from datetime import date
from datetime import datetime
from datetime import time
from datetime import timedelta
from datetime import timezone
from typing import Any
from typing import Dict
from typing import Iterable
from typing import List
from typing import Mapping
from typing import Optional
from typing import Sequence
from typing import Set
from typing import Tuple
from typing import Union


SCHEMA_VERSION = 1

_NEGATIVE_INFINITY = datetime.min.replace(tzinfo=timezone.utc)


class SignbackError(ValueError):
    """Raised when a sign-back ledger cannot be interpreted."""

    def __init__(self, message: str, *, code: str = 'invalid_signback') -> None:
        super().__init__(message)
        self.code = code

    def as_dict(self) -> Dict[str, Any]:
        return {'code': self.code, 'message': str(self)}


class SignbackMismatchError(SignbackError):
    """Raised when the strict entry point refuses to record a sign-back."""

    def __init__(
        self,
        message: str,
        *,
        code: str = 'signback_mismatch',
        receipt: Optional['Receipt'] = None,
        candidate: Optional['Candidate'] = None,
        details: Optional[Mapping[str, Any]] = None,
    ) -> None:
        super().__init__(message, code=code)
        self.receipt = receipt
        self.candidate = candidate
        self.details = dict(details or {})

    def as_dict(self) -> Dict[str, Any]:
        output: Dict[str, Any] = super().as_dict()
        if self.receipt is not None:
            output['receipt_id'] = self.receipt.id
            output['receipt_number'] = self.receipt.number
            output['receipt_batch_id'] = self.receipt.batch_id
        if self.candidate is not None:
            output['candidate_id'] = self.candidate.id
            output['candidate_batch_id'] = self.candidate.batch_id
        output.update(self.details)
        return output


# Alternative capitalization used by callers that spell the domain term as a
# compound noun.
SignBackError = SignbackError
SignBackMismatchError = SignbackMismatchError


def _timestamp(
    value: Any,
    field_name: str,
    *,
    required: bool = False,
) -> Optional[datetime]:
    if value is None or value == '':
        if required:
            raise SignbackError(f'{field_name} is required.', code='missing_timestamp')
        return None

    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, date):
        parsed = datetime.combine(value, time.min, tzinfo=timezone.utc)
    elif isinstance(value, (int, float)):
        parsed = datetime.fromtimestamp(float(value), tz=timezone.utc)
    elif isinstance(value, str):
        text = value.strip()
        if text.endswith('Z'):
            text = text[:-1] + '+00:00'
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            try:
                parsed = datetime.fromtimestamp(float(text), tz=timezone.utc)
            except ValueError:
                raise SignbackError(
                    f'{field_name} is not a valid timestamp: {value!r}.',
                    code='invalid_timestamp',
                )
    else:
        raise SignbackError(
            f'{field_name} is not a valid timestamp: {value!r}.',
            code='invalid_timestamp',
        )

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _format_timestamp(value: Optional[datetime]) -> Optional[str]:
    if value is None:
        return None
    text = value.astimezone(timezone.utc).isoformat()
    if text.endswith('+00:00'):
        text = text[:-6] + 'Z'
    return text


def _pick(mapping: Mapping[str, Any], names: Sequence[str]) -> Any:
    for name in names:
        if name in mapping and mapping[name] is not None:
            return mapping[name]
    return None


def _as_text(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, (list, tuple)):
        for item in value:
            text = _as_text(item)
            if text is not None:
                return text
        return None
    if isinstance(value, Mapping):
        nested = _pick(value, ('id', 'name', 'value', 'reference'))
        return _as_text(nested)
    text = str(value).strip()
    return text or None


def _as_number(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, bool):
        return 'true' if value else 'false'
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    text = str(value).strip()
    return text or None


def _as_int(value: Any, default: int = 0) -> int:
    if value is None or value == '':
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        raise SignbackError(f'Expected an integer, got {value!r}.', code='invalid_integer')


def _as_bool(value: Any, field_name: str = 'value') -> Optional[bool]:
    if value is None or value == '':
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in {'1', 'true', 't', 'yes', 'y', 'real', 'secret', 'verified_true',
                'true_positive', 'real_secret', 'approved', 'accepted', 'confirmed',
                'signed', 'sign_back'}:
        return True
    if text in {'0', 'false', 'f', 'no', 'n', 'false_positive', 'fp',
                'verified_false', 'not_secret', 'benign', 'cleared', 'rejected',
                'denied', 'declined'}:
        return False
    raise SignbackError(
        f'{field_name} is not a boolean decision: {value!r}.',
        code='invalid_decision',
    )


def _normalize_digest(value: Any) -> Optional[str]:
    text = _as_text(value)
    if text is None:
        return None
    if ':' in text:
        algorithm, digest = text.split(':', 1)
        if algorithm.lower() in {'md5', 'sha1', 'sha256', 'sha384', 'sha512'}:
            return f'{algorithm.lower()}:{digest.lower()}'
    return text


def _canonical_digest(value: Any) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(',', ':')).encode('utf-8')
    return 'sha256:' + hashlib.sha256(payload).hexdigest()


def _derived_id(prefix: str, *parts: Any) -> str:
    payload = '\0'.join('' if part is None else str(part) for part in parts)
    return prefix + hashlib.sha256(payload.encode('utf-8')).hexdigest()[:16]


def _collection(mapping: Mapping[str, Any], names: Sequence[str]) -> List[Any]:
    for name in names:
        value = mapping.get(name)
        if value is None:
            continue
        if isinstance(value, Mapping):
            output = []
            for key, item in value.items():
                if isinstance(item, Mapping):
                    item = dict(item)
                    item.setdefault('id', key)
                output.append(item)
            return output
        if isinstance(value, (list, tuple)):
            return list(value)
        raise SignbackError(f'{name} must be a list or an object.', code='invalid_collection')
    return []


@dataclass(frozen=True)
class DocumentRelease:
    """A published, redacted document (normally a detect-secrets baseline)."""

    id: str
    batch_id: str
    published_at: Optional[datetime] = None
    content_digest: Optional[str] = None
    version: Optional[str] = None
    label: Optional[str] = None

    @property
    def release_id(self) -> str:
        return self.id

    @property
    def document_id(self) -> str:
        return self.id

    def as_dict(self) -> Dict[str, Any]:
        return {
            'release_id': self.id,
            'batch_id': self.batch_id,
            'published_at': _format_timestamp(self.published_at),
            'content_digest': self.content_digest,
            'version': self.version,
            'label': self.label,
        }


@dataclass(frozen=True)
class Candidate:
    """A redacted candidate entry from one release of one batch."""

    id: str
    release_id: str
    batch_id: str
    filename: str
    secret_hash: str
    type: str
    line_number: int = 0
    receipt_number: Optional[str] = None

    @property
    def candidate_id(self) -> str:
        return self.id

    @property
    def hashed_secret(self) -> str:
        return self.secret_hash

    @property
    def secret_type(self) -> str:
        return self.type

    @property
    def identity(self) -> Tuple[str, str, str]:
        return (self.filename, self.secret_hash, self.type)

    def identity_dict(self) -> Dict[str, Any]:
        return {
            'filename': self.filename,
            'hashed_secret': self.secret_hash,
            'type': self.type,
            'line_number': self.line_number,
        }

    def as_dict(self) -> Dict[str, Any]:
        return {
            'candidate_id': self.id,
            'release_id': self.release_id,
            'batch_id': self.batch_id,
            **self.identity_dict(),
            'receipt_number': self.receipt_number,
        }


# Candidate identity is the same triple detect-secrets uses for equality:
# filename, hashed secret, and secret type.  Line numbers are intentionally
# not identity, because they move when files change.
CandidateIdentity = Candidate


@dataclass(frozen=True)
class ApprovalWindow:
    """An approval that is valid only within a bounded transaction window."""

    id: str
    valid_from: datetime
    valid_until: datetime
    candidate_id: Optional[str] = None
    release_id: Optional[str] = None
    batch_id: Optional[str] = None
    filename: Optional[str] = None
    secret_hash: Optional[str] = None
    type: Optional[str] = None
    approved_at: Optional[datetime] = None
    approved_by: Optional[str] = None
    decision: Optional[bool] = None
    scope: Optional[str] = None

    def as_dict(self) -> Dict[str, Any]:
        return {
            'approval_id': self.id,
            'candidate_id': self.candidate_id,
            'release_id': self.release_id,
            'batch_id': self.batch_id,
            'filename': self.filename,
            'hashed_secret': self.secret_hash,
            'type': self.type,
            'valid_from': _format_timestamp(self.valid_from),
            'valid_until': _format_timestamp(self.valid_until),
            'approved_at': _format_timestamp(self.approved_at),
            'approved_by': self.approved_by,
            'decision': self.decision,
            'scope': self.scope,
        }


Approval = ApprovalWindow


@dataclass(frozen=True)
class Replacement:
    """An explicit old-candidate to new-candidate replacement edge."""

    id: str
    old_candidate_id: str
    new_candidate_id: str
    effective_at: Optional[datetime] = None
    reason: Optional[str] = None

    def as_dict(self) -> Dict[str, Any]:
        return {
            'replacement_id': self.id,
            'old_candidate_id': self.old_candidate_id,
            'new_candidate_id': self.new_candidate_id,
            'effective_at': _format_timestamp(self.effective_at),
            'reason': self.reason,
        }


ReplacementRelation = Replacement


@dataclass(frozen=True)
class Receipt:
    """One offline sign-back submission."""

    id: str
    signed_at: datetime
    number: Optional[str] = None
    batch_id: Optional[str] = None
    release_id: Optional[str] = None
    candidate_id: Optional[str] = None
    decision: Optional[bool] = None
    approval_id: Optional[str] = None
    filename: Optional[str] = None
    secret_hash: Optional[str] = None
    type: Optional[str] = None
    line_number: int = 0
    submitted_at: Optional[datetime] = None
    submission_index: int = 0

    @property
    def receipt_id(self) -> str:
        return self.id

    @property
    def receipt_number(self) -> Optional[str]:
        return self.number

    def fingerprint(self) -> str:
        return _canonical_digest(self.as_dict(include_submission=False))

    def as_dict(self, *, include_submission: bool = True) -> Dict[str, Any]:
        output: Dict[str, Any] = {
            'receipt_id': self.id,
            'number': self.number,
            'batch_id': self.batch_id,
            'release_id': self.release_id,
            'candidate_id': self.candidate_id,
            'decision': self.decision,
            'approval_id': self.approval_id,
            'signed_at': _format_timestamp(self.signed_at),
            'filename': self.filename,
            'hashed_secret': self.secret_hash,
            'type': self.type,
            'line_number': self.line_number,
        }
        if include_submission:
            output['submission_index'] = self.submission_index
            output['submitted_at'] = _format_timestamp(self.submitted_at)
        return output


SignBack = Receipt
Signback = Receipt


@dataclass(frozen=True)
class Issue:
    severity: str
    code: str
    message: str

    def as_dict(self) -> Dict[str, Any]:
        return {
            'severity': self.severity,
            'code': self.code,
            'message': self.message,
        }


@dataclass(frozen=True)
class Resolution:
    candidate: Optional[Candidate]
    approval: Optional[ApprovalWindow]
    issues: Tuple[Issue, ...]

    @property
    def blockers(self) -> Tuple[Issue, ...]:
        return tuple(issue for issue in self.issues if issue.severity == 'blocker')


_ISSUE_ALIASES: Dict[str, Tuple[str, ...]] = {
    'receipt_batch_mismatch': (
        'receipt_batch_mismatch',
        'stale_batch_receipt',
        'cross_batch_receipt',
        'wrong_batch',
    ),
    'receipt_release_mismatch': ('receipt_release_mismatch', 'wrong_release'),
    'candidate_identity_mismatch': (
        'candidate_identity_mismatch',
        'receipt_candidate_mismatch',
    ),
    'candidate_not_found': ('candidate_not_found', 'unknown_candidate'),
    'ambiguous_candidate_number': (
        'ambiguous_candidate_number',
        'ambiguous_candidate',
    ),
    'missing_receipt_batch': ('missing_receipt_batch', 'batch_scope_required'),
    'missing_approval': ('missing_approval', 'approval_missing', 'unapproved'),
    'approval_not_found': ('approval_not_found', 'unknown_approval'),
    'approval_candidate_mismatch': (
        'approval_candidate_mismatch',
        'approval_binding_mismatch',
    ),
    'approval_window_expired': (
        'approval_window_expired',
        'expired_approval',
        'outside_approval_window',
    ),
    'approval_not_yet_valid': ('approval_not_yet_valid', 'approval_not_effective'),
    'approval_after_signback': ('approval_after_signback', 'approval_recorded_late'),
    'decision_conflict': ('decision_conflict', 'conflicting_decision'),
    'candidate_replaced': ('candidate_replaced', 'replacement_superseded'),
    'receipt_after_replacement': (
        'receipt_after_replacement',
        'stale_receipt_after_replacement',
    ),
    'receipt_before_release': ('receipt_before_release', 'receipt_precedes_release'),
    'missing_decision': ('missing_decision', 'no_decision'),
}


def _issue(severity: str, code: str, message: str) -> Issue:
    return Issue(severity=severity, code=code, message=message)


def _issue_dict(issue: Issue, receipt: Optional[Receipt] = None) -> Dict[str, Any]:
    output = issue.as_dict()
    output['reason_codes'] = list(_ISSUE_ALIASES.get(issue.code, (issue.code,)))
    if receipt is not None:
        output['receipt_id'] = receipt.id
        output['number'] = receipt.number
        output['receipt_batch_id'] = receipt.batch_id
        output['candidate_id'] = receipt.candidate_id
    return output


def candidates_from_baseline(
    baseline: Union[Mapping[str, Any], str, os.PathLike],
    *,
    release_id: str = '',
    batch_id: str = '',
) -> List[Dict[str, Any]]:
    """Return candidate dictionaries from a redacted detect-secrets baseline.

    The baseline must contain ``hashed_secret`` values.  Plaintext ``secrets``
    fields are deliberately ignored: this API is for offline redacted
    reconciliation and never needs the original value.
    """
    if not isinstance(baseline, (Mapping, str, os.PathLike)) and hasattr(baseline, 'files'):
        output = []
        for filename, secret in baseline:     # type: ignore[union-attr]
            item = secret.json()
            output.append({
                'release_id': release_id,
                'batch_id': batch_id,
                'filename': filename,
                'hashed_secret': item['hashed_secret'],
                'type': item['type'],
                'line_number': item.get('line_number', 0),
            })
        return output

    data = baseline
    if isinstance(baseline, (str, os.PathLike)):
        with open(os.fspath(baseline), encoding='utf-8') as handle:
            data = json.load(handle)
    if not isinstance(data, Mapping):
        raise SignbackError('Baseline must be a JSON object.', code='invalid_baseline')

    results = data.get('results', data)
    output: List[Dict[str, Any]] = []
    if isinstance(results, Mapping):
        for filename in sorted(results):
            entries = results[filename]
            if isinstance(entries, Mapping):
                entries = [entries]
            if not isinstance(entries, (list, tuple)):
                raise SignbackError(
                    f'Baseline entries for {filename!r} must be a list.',
                    code='invalid_baseline',
                )
            for entry in entries:
                if not isinstance(entry, Mapping):
                    continue
                secret_hash = _pick(entry, ('hashed_secret', 'secret_hash', 'hash'))
                secret_type = _pick(entry, ('type', 'secret_type'))
                if secret_hash is None or secret_type is None:
                    continue
                output.append({
                    'release_id': release_id,
                    'batch_id': batch_id,
                    'filename': filename,
                    'hashed_secret': secret_hash,
                    'type': secret_type,
                    'line_number': entry.get('line_number', 0),
                })
    elif isinstance(results, (list, tuple)):
        for entry in results:
            if not isinstance(entry, Mapping):
                continue
            secret_hash = _pick(entry, ('hashed_secret', 'secret_hash', 'hash'))
            secret_type = _pick(entry, ('type', 'secret_type'))
            if secret_hash is None or secret_type is None:
                continue
            output.append({
                'release_id': release_id,
                'batch_id': batch_id,
                'filename': _as_text(entry.get('filename')) or '',
                'hashed_secret': secret_hash,
                'type': secret_type,
                'line_number': entry.get('line_number', 0),
            })
    else:
        raise SignbackError('Baseline results are not a mapping or list.', code='invalid_baseline')
    return output


load_baseline_candidates = candidates_from_baseline


def _read_baseline_input(
    value: Union[Mapping[str, Any], str, os.PathLike],
    *,
    base_dir: str,
) -> Tuple[Mapping[str, Any], Optional[str]]:
    if isinstance(value, Mapping):
        return value, _canonical_digest(value)

    if hasattr(value, 'files') and hasattr(value, 'data'):
        data: Dict[str, Any] = {'results': {}}
        for filename, secret in value:     # type: ignore[union-attr]
            data['results'].setdefault(filename, []).append(secret.json())
        return data, _canonical_digest(data)

    filename = os.fspath(value)
    if not os.path.isabs(filename):
        filename = os.path.join(base_dir, filename)
    try:
        with open(filename, 'rb') as handle:
            raw = handle.read()
        data = json.loads(raw.decode('utf-8'))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise SignbackError(
            f'Unable to read baseline {filename!r}: {error}',
            code='invalid_baseline',
        )
    if not isinstance(data, Mapping):
        raise SignbackError('Baseline must be a JSON object.', code='invalid_baseline')
    return data, 'sha256:' + hashlib.sha256(raw).hexdigest()


def _parse_release(
    item: Mapping[str, Any],
    index: int,
    *,
    base_dir: str,
) -> Tuple[DocumentRelease, List[Mapping[str, Any]]]:
    context = f'releases[{index}]'
    if not isinstance(item, Mapping):
        raise SignbackError(f'{context} must be an object.', code='invalid_release')

    release_id = _as_text(_pick(item, ('release_id', 'document_id', 'id')))
    batch_id = _as_text(_pick(item, ('batch_id', 'batch', 'batch_identifier')))
    if release_id is None:
        release_id = batch_id or _derived_id('rel-', index, item)
    if batch_id is None:
        batch_id = release_id

    published_at = _timestamp(
        _pick(item, ('published_at', 'published_on', 'generated_at', 'issued_at',
                     'released_at', 'created_at')),
        f'{context}.published_at',
    )
    content_digest = _normalize_digest(
        _pick(item, ('content_digest', 'document_digest', 'digest', 'hash')),
    )
    version = _as_text(item.get('version'))

    derived_candidates: List[Mapping[str, Any]] = []
    baseline_value = _pick(
        item,
        ('baseline', 'baseline_data', 'baseline_document', 'document'),
    )
    baseline_path = _pick(item, ('baseline_path', 'baseline_file', 'document_path'))
    if baseline_value is None and baseline_path is not None:
        baseline_value = baseline_path
    if baseline_value is not None:
        baseline_data, baseline_digest = _read_baseline_input(
            baseline_value,
            base_dir=base_dir,
        )
        if published_at is None:
            published_at = _timestamp(
                baseline_data.get('generated_at'),
                f'{context}.baseline.generated_at',
            )
        if content_digest is None:
            content_digest = baseline_digest
        if version is None:
            version = _as_text(baseline_data.get('version'))
        derived_candidates.extend(
            candidates_from_baseline(
                baseline_data,
                release_id=release_id,
                batch_id=batch_id,
            ),
        )

    for nested in _collection(item, ('candidates', 'secrets', 'entries')):
        if not isinstance(nested, Mapping):
            raise SignbackError(
                f'{context}.candidates entries must be objects.',
                code='invalid_candidate',
            )
        candidate = dict(nested)
        candidate.setdefault('release_id', release_id)
        candidate.setdefault('batch_id', batch_id)
        derived_candidates.append(candidate)

    release = DocumentRelease(
        id=release_id,
        batch_id=batch_id,
        published_at=published_at,
        content_digest=content_digest,
        version=version,
        label=_as_text(item.get('label')),
    )
    return release, derived_candidates


def _parse_candidate(
    item: Mapping[str, Any],
    index: int,
    *,
    releases_by_id: Mapping[str, DocumentRelease],
    releases_by_batch: Mapping[str, Sequence[DocumentRelease]],
) -> Candidate:
    context = f'candidates[{index}]'
    if not isinstance(item, Mapping):
        raise SignbackError(f'{context} must be an object.', code='invalid_candidate')

    release_id = _as_text(_pick(item, ('release_id', 'document_id', 'release')))
    batch_id = _as_text(_pick(item, ('batch_id', 'batch', 'batch_identifier')))
    if release_id is not None and batch_id is None:
        release = releases_by_id.get(release_id)
        batch_id = release.batch_id if release is not None else release_id
    if batch_id is not None and release_id is None:
        candidates = releases_by_batch.get(batch_id, ())
        if len(candidates) == 1:
            release_id = candidates[0].id
        else:
            release_id = batch_id
    if release_id is None:
        release_id = batch_id or 'default'
    if batch_id is None:
        release = releases_by_id.get(release_id)
        batch_id = release.batch_id if release is not None else release_id

    filename = _as_text(_pick(item, ('filename', 'path', 'file', 'location')))
    secret_hash = _normalize_digest(
        _pick(item, ('hashed_secret', 'secret_hash', 'hash', 'digest')),
    )
    secret_type = _as_text(_pick(item, ('type', 'secret_type', 'plugin', 'plugin_name')))
    if filename is None:
        raise SignbackError(f'{context}.filename is required.', code='invalid_candidate')
    if secret_hash is None:
        raise SignbackError(f'{context}.hashed_secret is required.', code='invalid_candidate')
    if secret_type is None:
        raise SignbackError(f'{context}.type is required.', code='invalid_candidate')

    line_number = _as_int(_pick(item, ('line_number', 'line', 'line_no')), 0)
    receipt_number = _as_number(
        _pick(item, ('receipt_number', 'number', 'serial', 'receipt_no')),
    )
    candidate_id = _as_text(_pick(item, ('candidate_id', 'id', 'secret_id')))
    if candidate_id is None:
        candidate_id = _derived_id(
            'cand-', batch_id, release_id, filename, secret_hash, secret_type,
        )

    return Candidate(
        id=candidate_id,
        release_id=release_id,
        batch_id=batch_id,
        filename=filename,
        secret_hash=secret_hash,
        type=secret_type,
        line_number=line_number,
        receipt_number=receipt_number,
    )


def _parse_approval(item: Mapping[str, Any], index: int) -> ApprovalWindow:
    context = f'approvals[{index}]'
    if not isinstance(item, Mapping):
        raise SignbackError(f'{context} must be an object.', code='invalid_approval')

    nested_window = item.get('window')
    window = nested_window if isinstance(nested_window, Mapping) else {}

    approved_at = _timestamp(
        _pick(item, ('approved_at', 'decided_at', 'recorded_at', 'granted_at')),
        f'{context}.approved_at',
    ) or _timestamp(
        _pick(window, ('approved_at', 'decided_at', 'recorded_at')),
        f'{context}.approved_at',
    )
    valid_from = _timestamp(
        _pick(item, ('valid_from', 'from_at', 'from', 'starts_at', 'start_at',
                     'window_start', 'not_before')),
        f'{context}.valid_from',
    ) or _timestamp(
        _pick(window, ('valid_from', 'from', 'start', 'starts_at')),
        f'{context}.valid_from',
    )
    valid_until = _timestamp(
        _pick(item, ('valid_until', 'until_at', 'until', 'to', 'ends_at', 'end_at',
                     'window_end', 'not_after', 'expires_at')),
        f'{context}.valid_until',
    ) or _timestamp(
        _pick(window, ('valid_until', 'until', 'end', 'ends_at')),
        f'{context}.valid_until',
    )
    if valid_from is None:
        valid_from = approved_at
    if valid_until is None:
        valid_until = approved_at
    if valid_from is None or valid_until is None:
        raise SignbackError(
            f'{context} requires an approval time window (valid_from/valid_until '
            'or approved_at).',
            code='invalid_approval_window',
        )
    if valid_until < valid_from:
        raise SignbackError(
            f'{context}.valid_until cannot precede valid_from.',
            code='invalid_approval_window',
        )

    approval_id = _as_text(_pick(item, ('approval_id', 'window_id', 'id')))
    if approval_id is None:
        approval_id = _derived_id(
            'appr-',
            _pick(item, ('candidate_id', 'candidate')),
            valid_from,
            valid_until,
            index,
        )

    return ApprovalWindow(
        id=approval_id,
        valid_from=valid_from,
        valid_until=valid_until,
        candidate_id=_as_text(_pick(item, ('candidate_id', 'candidate', 'subject_id'))),
        release_id=_as_text(_pick(item, ('release_id', 'document_id', 'release'))),
        batch_id=_as_text(_pick(item, ('batch_id', 'batch'))),
        filename=_as_text(_pick(item, ('filename', 'path', 'file'))),
        secret_hash=_normalize_digest(
            _pick(item, ('hashed_secret', 'secret_hash', 'hash')),
        ),
        type=_as_text(_pick(item, ('type', 'secret_type'))),
        approved_at=approved_at,
        approved_by=_as_text(_pick(item, ('approved_by', 'reviewer', 'actor', 'signer'))),
        decision=_as_bool(
            _pick(item, ('decision', 'is_secret', 'result', 'approved', 'verdict')),
            f'{context}.decision',
        ),
        scope=_as_text(item.get('scope')),
    )


def _parse_replacement(item: Mapping[str, Any], index: int) -> Replacement:
    context = f'replacements[{index}]'
    if not isinstance(item, Mapping):
        raise SignbackError(f'{context} must be an object.', code='invalid_replacement')

    old_candidate_id = _as_text(_pick(
        item,
        ('old_candidate_id', 'from_candidate_id', 'previous_candidate_id',
         'old', 'from', 'supersedes'),
    ))
    new_candidate_id = _as_text(_pick(
        item,
        ('new_candidate_id', 'to_candidate_id', 'replacement_candidate_id',
         'new', 'to', 'replaced_by'),
    ))
    if old_candidate_id is None or new_candidate_id is None:
        raise SignbackError(
            f'{context} requires old_candidate_id and new_candidate_id.',
            code='invalid_replacement',
        )

    replacement_id = _as_text(_pick(item, ('replacement_id', 'relation_id', 'id')))
    if replacement_id is None:
        replacement_id = _derived_id('repl-', old_candidate_id, new_candidate_id, index)

    return Replacement(
        id=replacement_id,
        old_candidate_id=old_candidate_id,
        new_candidate_id=new_candidate_id,
        effective_at=_timestamp(
            _pick(item, ('effective_at', 'effective_on', 'replaced_at', 'at')),
            f'{context}.effective_at',
        ),
        reason=_as_text(_pick(item, ('reason', 'note', 'description'))),
    )


def _parse_receipt(item: Mapping[str, Any], index: int) -> Receipt:
    context = f'receipts[{index}]'
    if not isinstance(item, Mapping):
        raise SignbackError(f'{context} must be an object.', code='invalid_receipt')

    nested_document = _pick(item, ('document', 'release', 'batch'))
    document = nested_document if isinstance(nested_document, Mapping) else {}
    nested_identity = _pick(item, ('candidate_identity', 'identity'))
    identity = nested_identity if isinstance(nested_identity, Mapping) else {}
    nested_approval = item.get('approval')
    approval = nested_approval if isinstance(nested_approval, Mapping) else {}

    batch_id = _as_text(_pick(item, ('batch_id', 'batch', 'document_batch_id')))
    release_id = _as_text(_pick(item, ('release_id', 'document_id', 'release')))
    if release_id is not None and not isinstance(release_id, str):
        release_id = _as_text(release_id)
    if batch_id is None:
        batch_id = _as_text(_pick(document, ('batch_id', 'batch')))
    if release_id is None:
        release_id = _as_text(_pick(document, ('release_id', 'document_id', 'id')))
    if release_id is None and isinstance(nested_document, str):
        release_id = _as_text(nested_document)

    number = _as_number(_pick(
        item,
        ('receipt_number', 'number', 'serial', 'receipt_no', 'ticket_number',
         'receipt_line_number'),
    ))
    line_number = _as_int(
        _pick(item, ('candidate_line_number', 'identity_line_number', 'line_number', 'line'))
        or _pick(identity, ('line_number', 'line')),
        0,
    )
    if number is None and line_number:
        number = str(line_number)

    candidate_id = _as_text(_pick(item, ('candidate_id', 'candidate', 'secret_id')))
    decided_at = _timestamp(
        _pick(item, ('signed_at', 'signed_on', 'decided_at', 'approved_at',
                     'received_at', 'recorded_at', 'created_at')),
        f'{context}.signed_at',
    )
    if decided_at is None:
        raise SignbackError(f'{context}.signed_at is required.', code='missing_signed_at')

    decision = _as_bool(
        _pick(item, ('decision', 'is_secret', 'result', 'verdict', 'signed_off', 'approved')),
        f'{context}.decision',
    )
    if decision is None:
        category = _as_text(_pick(item, ('category', 'classification', 'status')))
        if category is not None:
            decision = _as_bool(category, f'{context}.decision')

    approval_id = _as_text(_pick(
        item,
        ('approval_id', 'window_id', 'approval_window_id'),
    )) or _as_text(_pick(approval, ('approval_id', 'window_id', 'id')))
    if approval_id is None and not isinstance(nested_approval, Mapping):
        approval_id = _as_text(nested_approval)
    receipt_id = _as_text(_pick(item, ('receipt_id', 'id', 'submission_id')))
    if receipt_id is None:
        receipt_id = _derived_id(
            'rcpt-', index, batch_id, release_id, candidate_id, number, decided_at, decision,
        )

    if number is None and candidate_id is None:
        raise SignbackError(
            f'{context} requires a receipt number or candidate_id.',
            code='missing_receipt_reference',
        )

    return Receipt(
        id=receipt_id,
        signed_at=decided_at,
        number=number,
        batch_id=batch_id,
        release_id=release_id,
        candidate_id=candidate_id,
        decision=decision,
        approval_id=approval_id,
        filename=_as_text(
            _pick(item, ('filename', 'path', 'file')) or _pick(identity, ('filename', 'path')),
        ),
        secret_hash=_normalize_digest(
            _pick(item, ('hashed_secret', 'secret_hash', 'hash'))
            or _pick(identity, ('hashed_secret', 'secret_hash', 'hash')),
        ),
        type=_as_text(
            _pick(item, ('type', 'secret_type')) or _pick(identity, ('type', 'secret_type')),
        ),
        line_number=line_number,
        submitted_at=_timestamp(
            _pick(item, ('submitted_at', 'received_at', 'uploaded_at', 'recorded_at')),
            f'{context}.submitted_at',
        ),
        submission_index=index,
    )


@dataclass(frozen=True)
class _ParsedManifest:
    releases: Tuple[DocumentRelease, ...]
    candidates: Tuple[Candidate, ...]
    approvals: Tuple[ApprovalWindow, ...]
    replacements: Tuple[Replacement, ...]
    receipts: Tuple[Receipt, ...]
    as_of: Optional[datetime]
    require_approval: bool
    clock_skew_seconds: int
    candidate_aliases: Mapping[str, str]


def _manifest_mapping(
    manifest: Optional[Mapping[str, Any]],
    overrides: Optional[Mapping[str, Any]] = None,
) -> Mapping[str, Any]:
    if manifest is None:
        raw: Dict[str, Any] = {}
    elif isinstance(manifest, Mapping):
        raw = dict(manifest)
    else:
        raise SignbackError(
            'Sign-back manifest must be a JSON object or a SignbackLedger.',
            code='invalid_manifest',
        )

    nested_ledger = raw.get('ledger')
    if isinstance(nested_ledger, Mapping):
        merged = dict(nested_ledger)
        merged.update(raw)
        raw = merged

    for key, value in (overrides or {}).items():
        if value is not None:
            raw[key] = value
    return raw


def _parse_manifest(raw: Mapping[str, Any], *, base_dir: str) -> _ParsedManifest:
    schema_version = raw.get('schema_version')
    if schema_version is not None and int(schema_version) != SCHEMA_VERSION:
        raise SignbackError(
            f'Unsupported sign-back schema version: {schema_version!r}.',
            code='unsupported_schema',
        )

    as_of = _timestamp(
        _pick(raw, ('as_of', 'at', 'checked_at', 'verified_at')),
        'as_of',
    )
    require_approval = bool(raw.get('require_approval', True))
    clock_skew_seconds = _as_int(
        _pick(raw, ('clock_skew_tolerance_seconds', 'clock_skew_seconds', 'window_grace_seconds')),
        0,
    )
    if clock_skew_seconds < 0:
        raise SignbackError(
            'clock_skew_tolerance_seconds must be non-negative.',
            code='invalid_clock_skew',
        )

    release_items: List[Mapping[str, Any]] = []
    for index, item in enumerate(_collection(raw, ('releases', 'documents', 'batches'))):
        if not isinstance(item, Mapping):
            raise SignbackError(f'releases[{index}] must be an object.', code='invalid_release')
        nested_releases = item.get('releases')
        if isinstance(nested_releases, (list, tuple, Mapping)):
            parent_batch = _as_text(_pick(item, ('batch_id', 'id', 'name')))
            for nested in _collection(item, ('releases', 'documents')):
                if not isinstance(nested, Mapping):
                    raise SignbackError(
                        f'releases[{index}].releases entries must be objects.',
                        code='invalid_release',
                    )
                nested_item = dict(nested)
                if parent_batch is not None:
                    nested_item.setdefault('batch_id', parent_batch)
                release_items.append(nested_item)
        else:
            release_items.append(item)

    releases: List[DocumentRelease] = []
    candidate_items: List[Mapping[str, Any]] = []
    receipt_items: List[Mapping[str, Any]] = []
    for index, item in enumerate(release_items):
        release, derived = _parse_release(item, index, base_dir=base_dir)
        releases.append(release)
        candidate_items.extend(derived)
        for receipt in _collection(item, ('receipts', 'signbacks', 'sign_backs', 'submissions')):
            if not isinstance(receipt, Mapping):
                raise SignbackError(
                    f'releases[{index}].receipts entries must be objects.',
                    code='invalid_receipt',
                )
            normalized = dict(receipt)
            normalized.setdefault('release_id', release.id)
            normalized.setdefault('batch_id', release.batch_id)
            receipt_items.append(normalized)

    releases_by_id = {release.id: release for release in releases}
    releases_by_batch: Dict[str, List[DocumentRelease]] = {}
    for release in releases:
        releases_by_batch.setdefault(release.batch_id, []).append(release)

    candidate_items.extend(_collection(raw, ('candidates', 'secrets', 'entries')))
    candidates: List[Candidate] = []
    candidate_by_id: Dict[str, Candidate] = {}
    candidate_by_identity: Dict[Tuple[str, str, Tuple[str, str, str]], Candidate] = {}
    candidate_aliases: Dict[str, str] = {}
    for index, item in enumerate(candidate_items):
        candidate = _parse_candidate(
            item,
            index,
            releases_by_id=releases_by_id,
            releases_by_batch=releases_by_batch,
        )
        identity_key = (candidate.batch_id, candidate.release_id, candidate.identity)
        if candidate.id in candidate_by_id:
            if candidate_by_id[candidate.id] != candidate:
                raise SignbackError(
                    f'Candidate id {candidate.id!r} has conflicting identities.',
                    code='duplicate_candidate_id',
                )
            continue
        if identity_key in candidate_by_identity:
            existing = candidate_by_identity[identity_key]
            candidate_aliases[candidate.id] = existing.id
            continue
        candidate_by_id[candidate.id] = candidate
        candidate_by_identity[identity_key] = candidate
        candidates.append(candidate)

    approvals = tuple(
        _parse_approval(item, index)
        for index, item in enumerate(_collection(
            raw,
            ('approvals', 'approval_windows', 'windows'),
        ))
    )
    replacements = tuple(
        _parse_replacement(item, index)
        for index, item in enumerate(_collection(
            raw,
            ('replacements', 'replacement_relations', 'relations'),
        ))
    )
    receipt_items.extend(_collection(raw, ('receipts', 'signbacks', 'sign_backs', 'submissions')))
    if not receipt_items:
        receipt_items.extend(_collection(raw, ('history',)))
    receipts = tuple(_parse_receipt(item, index) for index, item in enumerate(receipt_items))

    return _ParsedManifest(
        releases=tuple(releases),
        candidates=tuple(candidates),
        approvals=approvals,
        replacements=replacements,
        receipts=receipts,
        as_of=as_of,
        require_approval=require_approval,
        clock_skew_seconds=clock_skew_seconds,
        candidate_aliases=candidate_aliases,
    )


class SignbackLedger:
    """Append-only in-memory ledger for offline sign-back receipts."""

    def __init__(
        self,
        *,
        releases: Iterable[DocumentRelease] = (),
        candidates: Iterable[Candidate] = (),
        approvals: Iterable[ApprovalWindow] = (),
        replacements: Iterable[Replacement] = (),
        receipts: Iterable[Receipt] = (),
        as_of: Optional[datetime] = None,
        require_approval: bool = True,
        clock_skew_seconds: int = 0,
        candidate_aliases: Optional[Mapping[str, str]] = None,
    ) -> None:
        self.releases = tuple(releases)
        self.candidates = tuple(candidates)
        self.approvals = tuple(approvals)
        self.replacements = tuple(replacements)
        self.as_of = as_of
        self.require_approval = require_approval
        self.clock_skew_seconds = clock_skew_seconds
        self.candidate_aliases = dict(candidate_aliases or {})

        self._submissions: List[Receipt] = []
        self._submission_statuses: List[str] = []
        self._active: List[Receipt] = []
        self._fingerprints: Set[str] = set()
        self._receipt_ids: Set[str] = set()
        for receipt in receipts:
            self._append(receipt)

        self._release_by_id = {release.id: release for release in self.releases}
        self._candidate_by_id = {candidate.id: candidate for candidate in self.candidates}
        self._approval_by_id = {approval.id: approval for approval in self.approvals}

    @classmethod
    def from_manifest(
        cls,
        manifest: Optional[Union[Mapping[str, Any], str, os.PathLike]] = None,
        *,
        base_dir: Optional[str] = None,
        **overrides: Any,
    ) -> 'SignbackLedger':
        if isinstance(manifest, (str, os.PathLike)):
            manifest_path = os.path.abspath(os.fspath(manifest))
            base_dir = base_dir or os.path.dirname(manifest_path)
            manifest = _load_json_object(manifest_path, 'sign-back manifest')
        raw = _manifest_mapping(manifest, overrides)
        resolved_base_dir = base_dir or _as_text(raw.get('base_dir')) or os.getcwd()
        parsed = _parse_manifest(raw, base_dir=resolved_base_dir)
        return cls(
            releases=parsed.releases,
            candidates=parsed.candidates,
            approvals=parsed.approvals,
            replacements=parsed.replacements,
            receipts=parsed.receipts,
            as_of=parsed.as_of,
            require_approval=parsed.require_approval,
            clock_skew_seconds=parsed.clock_skew_seconds,
            candidate_aliases=parsed.candidate_aliases,
        )

    @property
    def receipts(self) -> Tuple[Receipt, ...]:
        return tuple(self._active)

    @property
    def history(self) -> Tuple[Dict[str, Any], ...]:
        output = []
        for index, receipt in enumerate(self._submissions):
            item = receipt.as_dict()
            item['submission_index'] = index
            item['history_status'] = self._submission_statuses[index]
            output.append(item)
        return tuple(output)

    def candidate_for_id(self, candidate_id: Optional[str]) -> Optional[Candidate]:
        if candidate_id is None:
            return None
        canonical = self.candidate_aliases.get(candidate_id, candidate_id)
        return self._candidate_by_id.get(canonical)

    def _append(self, receipt: Receipt) -> str:
        fingerprint = receipt.fingerprint()
        if fingerprint in self._fingerprints:
            status = 'duplicate'
        elif receipt.id in self._receipt_ids:
            status = 'conflicting_resubmission'
        else:
            self._fingerprints.add(fingerprint)
            self._receipt_ids.add(receipt.id)
            self._active.append(receipt)
            status = 'accepted'
        self._submissions.append(receipt)
        self._submission_statuses.append(status)
        return status

    def submit(
        self,
        receipt: Union[Receipt, Mapping[str, Any]],
        *,
        strict: bool = True,
        as_of: Optional[Union[str, datetime]] = None,
    ) -> Dict[str, Any]:
        if isinstance(receipt, Receipt):
            parsed = replace(receipt, submission_index=len(self._submissions))
        elif isinstance(receipt, Mapping):
            parsed = _parse_receipt(receipt, len(self._submissions))
        else:
            raise SignbackError(
                'Receipt must be an object or a Receipt instance.',
                code='invalid_receipt',
            )

        effective_as_of = self._effective_as_of(as_of)
        effective_as_of = max(
            effective_as_of,
            parsed.signed_at,
            parsed.submitted_at or parsed.signed_at,
        )
        resolution = self._resolve(
            parsed,
            as_of=effective_as_of,
            require_approval=self.require_approval,
            clock_skew_seconds=self.clock_skew_seconds,
        )
        blockers = resolution.blockers
        if strict and blockers:
            issue = blockers[0]
            details = {
                'reason_codes': list(_ISSUE_ALIASES.get(issue.code, (issue.code,))),
            }
            raise SignbackMismatchError(
                issue.message,
                code=issue.code,
                receipt=parsed,
                candidate=resolution.candidate,
                details=details,
            )

        status = self._append(parsed)
        return {
            'accepted': status == 'accepted' and not blockers,
            'status': status,
            'receipt_id': parsed.id,
            'number': parsed.number,
            'batch_id': parsed.batch_id,
            'candidate_id': (
                resolution.candidate.id if resolution.candidate is not None
                else parsed.candidate_id
            ),
            'reason': blockers[0].code if blockers else None,
            'issues': [_issue_dict(issue, parsed) for issue in resolution.issues],
        }

    def record_signback(
        self,
        receipt: Union[Receipt, Mapping[str, Any]],
        **kwargs: Any,
    ) -> Dict[str, Any]:
        return self.submit(receipt, **kwargs)

    def _effective_as_of(self, as_of: Optional[Union[str, datetime]] = None) -> datetime:
        if as_of is not None:
            parsed = _timestamp(as_of, 'as_of')
            assert parsed is not None
            return parsed
        if self.as_of is not None:
            return self.as_of

        times: List[datetime] = []
        times.extend(
            release.published_at for release in self.releases
            if release.published_at is not None
        )
        times.extend(receipt.signed_at for receipt in self._submissions)
        times.extend(
            receipt.submitted_at for receipt in self._submissions
            if receipt.submitted_at is not None
        )
        times.extend(
            replacement.effective_at for replacement in self.replacements
            if replacement.effective_at is not None
        )
        times.extend(
            approval.valid_until for approval in self.approvals
            if approval.valid_until is not None
        )
        return max(times) if times else _NEGATIVE_INFINITY

    def _identity_matches(self, candidate: Candidate, receipt: Receipt) -> bool:
        if receipt.filename is not None and candidate.filename != receipt.filename:
            return False
        if receipt.secret_hash is not None and candidate.secret_hash != receipt.secret_hash:
            return False
        if receipt.type is not None and candidate.type != receipt.type:
            return False
        if (
            receipt.line_number and
            candidate.line_number and
            candidate.line_number != receipt.line_number
        ):
            return False
        return True

    def _number_matches(self, candidate: Candidate, number: Optional[str]) -> bool:
        if number is None:
            return True
        candidates = set()
        if candidate.receipt_number is not None:
            candidates.add(candidate.receipt_number)
        if candidate.line_number:
            candidates.add(str(candidate.line_number))
        return number in candidates

    def _approval_matches(
        self,
        approval: ApprovalWindow,
        candidate: Candidate,
    ) -> bool:
        if approval.candidate_id is not None:
            canonical = self.candidate_aliases.get(
                approval.candidate_id,
                approval.candidate_id,
            )
            if canonical != candidate.id:
                return False

        bound = any((
            approval.candidate_id,
            approval.release_id,
            approval.batch_id,
            approval.filename,
            approval.secret_hash,
            approval.type,
        ))
        if not bound and approval.scope not in {'global', 'any'}:
            return False
        if approval.release_id is not None and approval.release_id != candidate.release_id:
            return False
        if approval.batch_id is not None and approval.batch_id != candidate.batch_id:
            return False
        if approval.filename is not None and approval.filename != candidate.filename:
            return False
        if approval.secret_hash is not None and approval.secret_hash != candidate.secret_hash:
            return False
        if approval.type is not None and approval.type != candidate.type:
            return False
        return True

    def _resolve(
        self,
        receipt: Receipt,
        *,
        as_of: datetime,
        require_approval: bool,
        clock_skew_seconds: int,
    ) -> Resolution:
        issues: List[Issue] = []
        candidate: Optional[Candidate] = None

        if receipt.candidate_id is not None:
            candidate = self.candidate_for_id(receipt.candidate_id)
            if candidate is None:
                issues.append(_issue(
                    'blocker',
                    'candidate_not_found',
                    f'Receipt {receipt.id!r} names unknown candidate '
                    f'{receipt.candidate_id!r}.',
                ))
                return Resolution(None, None, tuple(issues))
        else:
            if receipt.batch_id is None and receipt.release_id is None:
                issues.append(_issue(
                    'blocker',
                    'missing_receipt_batch',
                    f'Receipt {receipt.id!r} has number {receipt.number!r} but no batch '
                    'or release; a number alone is ambiguous across batches.',
                ))
                return Resolution(None, None, tuple(issues))

            pool = list(self.candidates)
            if receipt.batch_id is not None:
                pool = [item for item in pool if item.batch_id == receipt.batch_id]
            if receipt.release_id is not None:
                pool = [item for item in pool if item.release_id == receipt.release_id]
            identity_pool = [
                item for item in pool
                if self._identity_matches(item, receipt)
            ]
            number_pool = [
                item for item in identity_pool
                if self._number_matches(item, receipt.number)
            ]

            if len(number_pool) == 1:
                candidate = number_pool[0]
            elif len(number_pool) > 1:
                issues.append(_issue(
                    'blocker',
                    'ambiguous_candidate_number',
                    f'Receipt {receipt.id!r} number {receipt.number!r} matches '
                    f'{len(number_pool)} candidates in batch {receipt.batch_id!r}; '
                    'candidate identity is required.',
                ))
                return Resolution(None, None, tuple(issues))
            elif identity_pool:
                issues.append(_issue(
                    'blocker',
                    'candidate_not_found',
                    f'Receipt {receipt.id!r} number {receipt.number!r} does not match '
                    'the supplied candidate identity.',
                ))
                return Resolution(None, None, tuple(issues))
            else:
                issues.append(_issue(
                    'blocker',
                    'candidate_not_found',
                    f'Receipt {receipt.id!r} number {receipt.number!r} matches no '
                    f'candidate in batch {receipt.batch_id!r}.',
                ))
                return Resolution(None, None, tuple(issues))

        assert candidate is not None

        if receipt.batch_id is not None and candidate.batch_id != receipt.batch_id:
            issues.append(_issue(
                'blocker',
                'receipt_batch_mismatch',
                f'Receipt {receipt.id!r} belongs to batch {receipt.batch_id!r} and '
                f'cannot be recorded on candidate {candidate.id!r} from batch '
                f'{candidate.batch_id!r}.',
            ))
        if receipt.release_id is not None and candidate.release_id != receipt.release_id:
            issues.append(_issue(
                'blocker',
                'receipt_release_mismatch',
                f'Receipt {receipt.id!r} belongs to release {receipt.release_id!r} '
                f'and cannot be recorded on candidate {candidate.id!r} from release '
                f'{candidate.release_id!r}.',
            ))
        if receipt.candidate_id is not None and not self._identity_matches(candidate, receipt):
            issues.append(_issue(
                'blocker',
                'candidate_identity_mismatch',
                f'Receipt {receipt.id!r} identity fields do not match candidate '
                f'{candidate.id!r}.',
            ))

        release = self._release_by_id.get(candidate.release_id)
        if (
            release is not None and
            release.published_at is not None and
            receipt.signed_at < release.published_at
        ):
            issues.append(_issue(
                'blocker',
                'receipt_before_release',
                f'Receipt {receipt.id!r} was signed before release {release.id!r} '
                f'was published at {_format_timestamp(release.published_at)}.',
            ))

        outgoing = sorted(
            (
                replacement for replacement in self.replacements
                if self.candidate_aliases.get(
                    replacement.old_candidate_id,
                    replacement.old_candidate_id,
                ) == candidate.id
            ),
            key=lambda replacement: (
                replacement.effective_at or _NEGATIVE_INFINITY,
                replacement.id,
            ),
        )
        for replacement in outgoing:
            if replacement.effective_at is not None and replacement.effective_at > as_of:
                continue
            if (
                replacement.effective_at is None or
                receipt.signed_at >= replacement.effective_at
            ):
                issues.append(_issue(
                    'blocker',
                    'receipt_after_replacement',
                    f'Receipt {receipt.id!r} targets candidate {candidate.id!r} '
                    f'after it was replaced by {replacement.new_candidate_id!r}; '
                    'the old sign-back is not transferred to the new candidate.',
                ))

        approval: Optional[ApprovalWindow] = None
        if receipt.approval_id is not None:
            approval = self._approval_by_id.get(receipt.approval_id)
            if approval is None:
                issues.append(_issue(
                    'blocker',
                    'approval_not_found',
                    f'Receipt {receipt.id!r} names unknown approval '
                    f'{receipt.approval_id!r}.',
                ))
            elif not self._approval_matches(approval, candidate):
                issues.append(_issue(
                    'blocker',
                    'approval_candidate_mismatch',
                    f'Approval {approval.id!r} is not bound to candidate '
                    f'{candidate.id!r} or its batch/release.',
                ))
                approval = None
        else:
            applicable = [
                item for item in self.approvals
                if self._approval_matches(item, candidate)
            ]
            applicable.sort(
                key=lambda item: (
                    item.approved_at or item.valid_from,
                    item.id,
                ),
            )
            if applicable:
                approval = applicable[-1]
                if len(applicable) > 1:
                    issues.append(_issue(
                        'warning',
                        'multiple_approvals',
                        f'Candidate {candidate.id!r} has {len(applicable)} applicable '
                        f'approvals; using {approval.id!r}.',
                    ))

        if require_approval and approval is None:
            if not any(issue.code == 'approval_not_found' for issue in issues):
                issues.append(_issue(
                    'blocker',
                    'missing_approval',
                    f'Receipt {receipt.id!r} for candidate {candidate.id!r} has no '
                    'applicable approval window.',
                ))

        if approval is not None:
            grace = timedelta(seconds=clock_skew_seconds)
            if receipt.signed_at < approval.valid_from - grace:
                issues.append(_issue(
                    'blocker',
                    'approval_not_yet_valid',
                    f'Receipt {receipt.id!r} was signed at '
                    f'{_format_timestamp(receipt.signed_at)}, before approval '
                    f'{approval.id!r} became valid at '
                    f'{_format_timestamp(approval.valid_from)}.',
                ))
            if receipt.signed_at > approval.valid_until + grace:
                issues.append(_issue(
                    'blocker',
                    'approval_window_expired',
                    f'Receipt {receipt.id!r} was signed at '
                    f'{_format_timestamp(receipt.signed_at)}, after approval '
                    f'{approval.id!r} expired at '
                    f'{_format_timestamp(approval.valid_until)}.',
                ))
            if (
                approval.approved_at is not None and
                approval.approved_at > receipt.signed_at + grace
            ):
                issues.append(_issue(
                    'blocker',
                    'approval_after_signback',
                    f'Approval {approval.id!r} was recorded at '
                    f'{_format_timestamp(approval.approved_at)}, after receipt '
                    f'{receipt.id!r} was signed.',
                ))
            if (
                approval.decision is not None and
                receipt.decision is not None and
                approval.decision != receipt.decision
            ):
                issues.append(_issue(
                    'warning',
                    'decision_conflict',
                    f'Receipt {receipt.id!r} decision {receipt.decision!r} conflicts '
                    f'with approval {approval.id!r} '
                    f'({approval.decision!r}).',
                ))

        if receipt.decision is None:
            issues.append(_issue(
                'blocker',
                'missing_decision',
                f'Receipt {receipt.id!r} does not contain a sign-back decision.',
            ))

        return Resolution(candidate, approval, tuple(issues))

    def reconcile(
        self,
        *,
        as_of: Optional[Union[str, datetime]] = None,
        include_history: bool = True,
    ) -> Dict[str, Any]:
        """Recompute the whole view from the append-only submission history."""
        as_of_dt = self._effective_as_of(as_of)
        visible = [
            receipt for receipt in self._active
            if receipt.signed_at <= as_of_dt
        ]
        omitted = [
            receipt for receipt in self._active
            if receipt.signed_at > as_of_dt
        ]

        findings: List[Dict[str, Any]] = []
        results: List[Dict[str, Any]] = []
        result_by_key: Dict[Tuple[str, int], Dict[str, Any]] = {}
        applied_by_candidate: Dict[str, List[Tuple[Receipt, Resolution]]] = {}

        for receipt in sorted(
            visible,
            key=lambda item: (item.signed_at, item.id, item.submission_index),
        ):
            resolution = self._resolve(
                receipt,
                as_of=as_of_dt,
                require_approval=self.require_approval,
                clock_skew_seconds=self.clock_skew_seconds,
            )
            candidate_id = (
                resolution.candidate.id if resolution.candidate is not None
                else receipt.candidate_id
            )
            blockers = resolution.blockers
            if blockers:
                status = 'rejected'
                reason = blockers[0].code
            else:
                status = 'applied'
                reason = None
                assert resolution.candidate is not None
                applied_by_candidate.setdefault(
                    resolution.candidate.id,
                    [],
                ).append((receipt, resolution))

            result = {
                'receipt_id': receipt.id,
                'submission_index': receipt.submission_index,
                'number': receipt.number,
                'batch_id': receipt.batch_id,
                'release_id': receipt.release_id,
                'candidate_id': candidate_id,
                'decision': receipt.decision,
                'signed_at': _format_timestamp(receipt.signed_at),
                'approval_id': (
                    resolution.approval.id if resolution.approval is not None
                    else receipt.approval_id
                ),
                'status': status,
                'reason': reason,
                'reason_codes': (
                    list(_ISSUE_ALIASES.get(reason, (reason,))) if reason else []
                ),
            }
            results.append(result)
            result_by_key[(receipt.id, receipt.submission_index)] = result

            for issue in resolution.issues:
                item = _issue_dict(issue, receipt)
                item['candidate_id'] = candidate_id
                findings.append(item)

        final_by_candidate: Dict[str, Receipt] = {}
        for candidate_id, entries in applied_by_candidate.items():
            entries.sort(
                key=lambda item: (
                    item[0].signed_at,
                    item[0].id,
                    item[0].submission_index,
                ),
            )
            final_receipt = entries[-1][0]
            final_by_candidate[candidate_id] = final_receipt
            for earlier, _ in entries[:-1]:
                result = result_by_key[(earlier.id, earlier.submission_index)]
                result['status'] = 'superseded'
                result['reason'] = 'superseded_by_later_receipt'
                result['superseded_by'] = final_receipt.id

            decisions = {entry[0].decision for entry in entries}
            times = {entry[0].signed_at for entry in entries}
            if len(decisions) > 1 and len(times) == 1:
                findings.append({
                    'severity': 'warning',
                    'code': 'conflicting_receipts',
                    'reason_codes': ['conflicting_receipts', 'same_time_conflict'],
                    'message': (
                        f'Candidate {candidate_id!r} has conflicting receipts signed '
                        f'at the same instant; {final_receipt.id!r} was selected '
                        'deterministically by receipt id.'
                    ),
                    'candidate_id': candidate_id,
                })

        replacement_by_old: Dict[str, List[Replacement]] = {}
        for replacement in self.replacements:
            old = self.candidate_for_id(replacement.old_candidate_id)
            new = self.candidate_for_id(replacement.new_candidate_id)
            if old is None or new is None:
                continue
            replacement_by_old.setdefault(old.id, []).append(replacement)

        candidate_outputs = []
        for candidate in sorted(
            self.candidates,
            key=lambda item: (item.batch_id, item.release_id, item.id),
        ):
            candidate_results = [
                result for result in results
                if result['candidate_id'] == candidate.id
            ]
            candidate_results.sort(
                key=lambda item: (item['signed_at'] or '', item['receipt_id']),
            )
            final = final_by_candidate.get(candidate.id)
            outgoing = sorted(
                replacement_by_old.get(candidate.id, []),
                key=lambda item: (
                    item.effective_at or _NEGATIVE_INFINITY,
                    item.id,
                ),
            )
            active_outgoing = [
                replacement for replacement in outgoing
                if replacement.effective_at is None or replacement.effective_at <= as_of_dt
            ]

            if final is None:
                status = 'unsigned'
                decision = None
            elif final.decision:
                status = 'confirmed'
                decision = True
            else:
                status = 'cleared'
                decision = False

            if active_outgoing:
                status = 'replaced'
                findings.append({
                    'severity': 'warning',
                    'code': 'candidate_replaced',
                    'reason_codes': ['candidate_replaced', 'replacement_superseded'],
                    'message': (
                        f'Candidate {candidate.id!r} was replaced by '
                        f'{active_outgoing[-1].new_candidate_id!r}; earlier sign-backs '
                        'remain historical and are not transferred to the new candidate.'
                    ),
                    'candidate_id': candidate.id,
                    'replacement_id': active_outgoing[-1].id,
                    'new_candidate_id': active_outgoing[-1].new_candidate_id,
                })

            candidate_outputs.append({
                'candidate_id': candidate.id,
                'release_id': candidate.release_id,
                'batch_id': candidate.batch_id,
                **candidate.identity_dict(),
                'receipt_number': candidate.receipt_number,
                'status': status,
                'decision': decision,
                'receipt_ids': [
                    result['receipt_id'] for result in candidate_results
                ],
                'approval_ids': sorted({
                    result['approval_id'] for result in candidate_results
                    if result['approval_id'] is not None
                }),
                'replaced_by': (
                    active_outgoing[-1].new_candidate_id if active_outgoing else None
                ),
                'receipts': candidate_results,
            })

        for index, submission_status in enumerate(self._submission_statuses):
            receipt = self._submissions[index]
            if submission_status == 'duplicate':
                findings.append({
                    'severity': 'warning',
                    'code': 'duplicate_submission',
                    'reason_codes': ['duplicate_submission', 'idempotent_resubmission'],
                    'message': (
                        f'Receipt {receipt.id!r} was submitted again with identical '
                        'content; the existing history entry was kept.'
                    ),
                    'receipt_id': receipt.id,
                    'number': receipt.number,
                })
            elif submission_status == 'conflicting_resubmission':
                findings.append({
                    'severity': 'blocker',
                    'code': 'conflicting_resubmission',
                    'reason_codes': ['conflicting_resubmission', 'changed_receipt'],
                    'message': (
                        f'Receipt id {receipt.id!r} was resubmitted with different '
                        'content; the first submission is authoritative.'
                    ),
                    'receipt_id': receipt.id,
                    'number': receipt.number,
                })

        batches = []
        batch_ids = sorted({release.batch_id for release in self.releases})
        for batch_id in batch_ids:
            batch_candidates = [
                candidate for candidate in self.candidates
                if candidate.batch_id == batch_id
            ]
            numbers = set()
            for candidate in batch_candidates:
                if candidate.receipt_number is not None:
                    numbers.add(candidate.receipt_number)
                if candidate.line_number:
                    numbers.add(str(candidate.line_number))
            for receipt in self._active:
                if receipt.batch_id == batch_id and receipt.number is not None:
                    numbers.add(receipt.number)
            batches.append({
                'batch_id': batch_id,
                'release_ids': sorted({
                    release.id for release in self.releases
                    if release.batch_id == batch_id
                }),
                'candidate_count': len(batch_candidates),
                'receipt_numbers': sorted(numbers),
            })

        replacement_outputs = []
        for replacement in sorted(self.replacements, key=lambda item: item.id):
            old = self.candidate_for_id(replacement.old_candidate_id)
            new = self.candidate_for_id(replacement.new_candidate_id)
            item = replacement.as_dict()
            item['old_candidate_canonical_id'] = old.id if old is not None else None
            item['new_candidate_canonical_id'] = new.id if new is not None else None
            if old is None or new is None:
                item['status'] = 'unknown'
            elif replacement.effective_at is None or replacement.effective_at <= as_of_dt:
                item['status'] = 'applied'
            else:
                item['status'] = 'scheduled'
            replacement_outputs.append(item)

        blockers = [item for item in findings if item['severity'] == 'blocker']
        warnings = [item for item in findings if item['severity'] == 'warning']
        status_counts: Dict[str, int] = {}
        for result in results:
            status_counts[result['status']] = status_counts.get(result['status'], 0) + 1

        output: Dict[str, Any] = {
            'schema_version': SCHEMA_VERSION,
            'as_of': _format_timestamp(as_of_dt),
            'summary': {
                'batches': len(batches),
                'releases': len(self.releases),
                'candidates': len(self.candidates),
                'receipts': len(results),
                'history_entries': len(self._submissions),
                'applied': status_counts.get('applied', 0),
                'rejected': status_counts.get('rejected', 0),
                'superseded': status_counts.get('superseded', 0),
                'duplicates': self._submission_statuses.count('duplicate'),
                'conflicts': self._submission_statuses.count('conflicting_resubmission'),
                'omitted_receipts': len(omitted),
                'blockers': len(blockers),
                'warnings': len(warnings),
            },
            'batches': batches,
            'releases': [
                release.as_dict()
                for release in sorted(
                    self.releases,
                    key=lambda item: (item.batch_id, item.id),
                )
            ],
            'approvals': [
                approval.as_dict()
                for approval in sorted(self.approvals, key=lambda item: item.id)
            ],
            'candidates': candidate_outputs,
            'receipts': sorted(
                results,
                key=lambda item: (item['signed_at'] or '', item['receipt_id']),
            ),
            'replacements': replacement_outputs,
            'findings': findings,
            'omitted_receipts': sorted({
                receipt.id for receipt in omitted
            }),
        }

        if include_history:
            history = []
            for index, receipt in enumerate(self._submissions):
                item = receipt.as_dict()
                item['submission_index'] = index
                item['status'] = self._submission_statuses[index]
                item['visible'] = receipt.signed_at <= as_of_dt
                history.append(item)
            output['history'] = history

        return output

    def recompute(
        self,
        *,
        as_of: Optional[Union[str, datetime]] = None,
        include_history: bool = True,
    ) -> Dict[str, Any]:
        return self.reconcile(as_of=as_of, include_history=include_history)

    verify = reconcile
    check = reconcile
    apply_receipt = submit
    add_receipt = submit
    record_receipt = record_signback


SignBackLedger = SignbackLedger


def reconcile_signbacks(
    manifest: Optional[Union[Mapping[str, Any], str, os.PathLike, SignbackLedger]] = None,
    *,
    as_of: Optional[Union[str, datetime]] = None,
    base_dir: Optional[str] = None,
    require_approval: Optional[bool] = None,
    clock_skew_tolerance_seconds: Optional[int] = None,
    releases: Optional[Iterable[Any]] = None,
    documents: Optional[Iterable[Any]] = None,
    batches: Optional[Iterable[Any]] = None,
    candidates: Optional[Iterable[Any]] = None,
    approvals: Optional[Iterable[Any]] = None,
    approval_windows: Optional[Iterable[Any]] = None,
    replacements: Optional[Iterable[Any]] = None,
    relations: Optional[Iterable[Any]] = None,
    receipts: Optional[Iterable[Any]] = None,
    submissions: Optional[Iterable[Any]] = None,
    signbacks: Optional[Iterable[Any]] = None,
    sign_backs: Optional[Iterable[Any]] = None,
) -> Dict[str, Any]:
    """Verify a sign-back manifest (or a stateful ledger) deterministically."""
    if isinstance(manifest, SignbackLedger):
        ledger = manifest
    else:
        overrides = {
            'releases': (
                list(releases) if releases is not None
                else list(documents) if documents is not None
                else list(batches) if batches is not None
                else None
            ),
            'candidates': list(candidates) if candidates is not None else None,
            'approvals': (
                list(approvals) if approvals is not None
                else list(approval_windows) if approval_windows is not None
                else None
            ),
            'replacements': (
                list(replacements) if replacements is not None
                else list(relations) if relations is not None
                else None
            ),
            'receipts': (
                list(receipts) if receipts is not None
                else list(submissions) if submissions is not None
                else list(signbacks) if signbacks is not None
                else list(sign_backs) if sign_backs is not None
                else None
            ),
            'require_approval': require_approval,
            'clock_skew_tolerance_seconds': clock_skew_tolerance_seconds,
        }
        ledger = SignbackLedger.from_manifest(
            manifest,
            base_dir=base_dir,
            **overrides,
        )
    return ledger.reconcile(as_of=as_of)


def record_signback(
    manifest: Union[Mapping[str, Any], str, os.PathLike, SignbackLedger],
    receipt: Union[Receipt, Mapping[str, Any]],
    *,
    strict: bool = True,
    recompute: bool = True,
    as_of: Optional[Union[str, datetime]] = None,
) -> Dict[str, Any]:
    """Record one sign-back through the strict processing entry point.

    With ``strict=True`` (the default), a cross-batch receipt is rejected with
    :class:`SignbackMismatchError` before it can be appended to history.  Use
    ``strict=False`` only when importing a batch for reconciliation, where the
    rejection should be reported in the output instead of aborting the import.
    """
    ledger = (
        manifest if isinstance(manifest, SignbackLedger)
        else SignbackLedger.from_manifest(manifest)
    )
    result = ledger.submit(receipt, strict=strict, as_of=as_of)
    if not recompute:
        return result
    return ledger.reconcile(as_of=as_of)


def load_manifest(filename: Union[str, os.PathLike]) -> Dict[str, Any]:
    return _load_json_object(filename, 'sign-back manifest')


def load_receipt(filename: Union[str, os.PathLike]) -> Dict[str, Any]:
    data = _load_json_object(filename, 'sign-back receipt')
    nested = data.get('receipt')
    if isinstance(nested, Mapping) and len(data) == 1:
        return dict(nested)
    return data


def _load_json_object(
    filename: Union[str, os.PathLike],
    description: str,
) -> Dict[str, Any]:
    try:
        with open(os.fspath(filename), encoding='utf-8') as handle:
            data = json.load(handle)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise SignbackError(
            f'Unable to read {description} {os.fspath(filename)!r}: {error}',
            code='invalid_json',
        )
    if not isinstance(data, dict):
        raise SignbackError(
            f'{description.capitalize()} must be a JSON object.',
            code='invalid_json',
        )
    return data


# Common entry-point spellings.  The primary name is ``reconcile_signbacks``;
# aliases keep callers that use "verify", "check", or "receipt" verbs working.
verify_signbacks = reconcile_signbacks
build_signback_report = reconcile_signbacks
check_signbacks = reconcile_signbacks
reconcile_receipts = reconcile_signbacks
verify_receipts = reconcile_signbacks
check_receipts = reconcile_signbacks
recompute_signbacks = reconcile_signbacks
reconcile_sign_back = reconcile_signbacks
verify_sign_back = reconcile_signbacks
reconcile_ledger = reconcile_signbacks
reconcile = reconcile_signbacks
verify = reconcile_signbacks
submit_receipt = record_signback
submit_signback = record_signback
record_receipt = record_signback
record_sign_back = record_signback
apply_signback = record_signback
load_signback_manifest = load_manifest


def build_signback_ledger(
    manifest: Optional[Union[Mapping[str, Any], str, os.PathLike]] = None,
    **kwargs: Any,
) -> SignbackLedger:
    return SignbackLedger.from_manifest(manifest, **kwargs)


load_ledger = build_signback_ledger
create_ledger = build_signback_ledger


Release = DocumentRelease
Document = DocumentRelease
ReleaseDocument = DocumentRelease
CandidateRecord = Candidate
ApprovalRecord = ApprovalWindow
ReplacementEdge = Replacement
SignBackReceipt = Receipt


__all__ = [
    'SCHEMA_VERSION',
    'SignbackError',
    'SignbackMismatchError',
    'SignBackError',
    'SignBackMismatchError',
    'DocumentRelease',
    'Release',
    'Document',
    'ReleaseDocument',
    'Candidate',
    'CandidateIdentity',
    'CandidateRecord',
    'ApprovalWindow',
    'Approval',
    'ApprovalRecord',
    'Replacement',
    'ReplacementRelation',
    'ReplacementEdge',
    'Receipt',
    'SignBack',
    'Signback',
    'SignBackReceipt',
    'SignbackLedger',
    'SignBackLedger',
    'candidates_from_baseline',
    'load_baseline_candidates',
    'reconcile_signbacks',
    'verify_signbacks',
    'build_signback_report',
    'check_signbacks',
    'reconcile_receipts',
    'verify_receipts',
    'check_receipts',
    'recompute_signbacks',
    'reconcile_sign_back',
    'verify_sign_back',
    'reconcile_ledger',
    'reconcile',
    'verify',
    'record_signback',
    'submit_receipt',
    'submit_signback',
    'record_receipt',
    'record_sign_back',
    'apply_signback',
    'load_manifest',
    'load_receipt',
    'load_signback_manifest',
    'build_signback_ledger',
    'load_ledger',
    'create_ledger',
]
