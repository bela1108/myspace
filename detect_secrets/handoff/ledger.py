"""Core state machine for offline baseline responsibility handoffs.

The package is a portable JSON ledger.  A signature stores an immutable snapshot of the
conclusions in that recipient's explicit plugin scope.  Revocation only changes the current
transfer state and appends an event; it never rewrites or removes the signed snapshot.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from copy import deepcopy
from datetime import datetime
from datetime import timezone
from pathlib import Path
from typing import Any
from typing import Dict
from typing import Iterable
from typing import List
from typing import Mapping
from typing import Optional
from typing import Sequence
from typing import Tuple
from typing import Union
from typing import cast
from typing import Type

from ..__version__ import VERSION

SCHEMA_VERSION = 'detect-secrets.handoff/v1'

# These fields may carry plaintext credentials or source context.  Handoff exports project
# baseline records through an allow-list, and verification rejects them anywhere in a package.
FORBIDDEN_EXPORT_KEYS = {
    'secret',
    'secret_value',
    'raw_secret',
    'raw_secrets',
    'source_line',
    'snippet',
    'code_snippet',
    'context',
}

FINDING_FIELDS = (
    'finding_id',
    'filename',
    'plugin',
    'plugin_type',
    'line_number',
    'hashed_secret',
    'is_verified',
    'is_secret',
    'conclusion',
    'source_reviewer_id',
    'assigned_recipient_ids',
    'responsibility_status',
)

BASELINE_ENTRY_FIELDS = (
    'type',
    'line_number',
    'hashed_secret',
    'is_verified',
    'is_secret',
)

AssignmentInput = Union[str, Mapping[str, Any]]
ReviewerInput = Union[str, Mapping[str, Any]]


class HandoffError(ValueError):
    """Base class for invalid handoff input or state."""


class HandoffPackageError(HandoffError):
    """A handoff package is missing required data or fails integrity checks."""


class HandoffStateError(HandoffError):
    """A requested transition is not valid for the current transfer state."""


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def new_identifier(prefix: str) -> str:
    return f'{prefix}_{uuid.uuid4().hex[:12]}'


def canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(',', ':'),
        ensure_ascii=False,
    )


def content_digest(value: Any) -> str:
    return 'sha256:' + hashlib.sha256(canonical_json(value).encode('utf-8')).hexdigest()


def normalize_scope_name(name: str) -> str:
    return re.sub(r'[^a-z0-9]+', '', str(name).lower())


def conclusion_for(is_secret: Optional[bool]) -> str:
    if is_secret is True:
        return 'confirmed_secret'
    if is_secret is False:
        return 'false_positive'
    return 'unreviewed'


def read_json_file(filename: Union[str, os.PathLike[str]]) -> Any:
    path = Path(filename)
    try:
        with path.open('r', encoding='utf-8') as handle:
            return json.load(handle)
    except FileNotFoundError as exc:
        raise HandoffError(f'File not found: {path}') from exc
    except json.JSONDecodeError as exc:
        raise HandoffError(f'Invalid JSON in {path}: {exc.msg} at line {exc.lineno}') from exc
    except OSError as exc:
        raise HandoffError(f'Unable to read {path}: {exc}') from exc


def load_baseline_file(filename: Union[str, os.PathLike[str]]) -> Dict[str, Any]:
    baseline = read_json_file(filename)
    if not isinstance(baseline, Mapping) or not isinstance(baseline.get('results'), Mapping):
        raise HandoffPackageError('Baseline must be a JSON object with a "results" object.')
    return dict(baseline)


def build_plugin_aliases(extra_names: Iterable[str] = ()) -> Dict[str, str]:
    """Map plugin class names and human-readable secret types to canonical class names."""
    aliases: Dict[str, str] = {}

    for name in extra_names:
        if name:
            aliases.setdefault(normalize_scope_name(str(name)), str(name))

    # Imported lazily so the handoff ledger remains usable by lightweight callers.
    from ..core.plugins.util import get_mapping_from_secret_type_to_class

    plugin_mapping = cast(
        Dict[str, Type[Any]],
        get_mapping_from_secret_type_to_class(),
    )
    for secret_type, plugin_class in plugin_mapping.items():
        canonical_name = plugin_class.__name__
        aliases[normalize_scope_name(canonical_name)] = canonical_name
        aliases[normalize_scope_name(str(secret_type))] = canonical_name

    return aliases


def resolve_plugin_name(name: str, aliases: Mapping[str, str]) -> str:
    normalized = normalize_scope_name(name)
    try:
        return aliases[normalized]
    except KeyError as exc:
        raise HandoffError(
            f'Unknown plugin responsibility scope: {name!r}. '
            'Use a plugin class name such as AWSKeyDetector or its secret type.',
        ) from exc


def parse_assignment_spec(spec: str) -> Tuple[str, List[str]]:
    """Parse ``recipient=PluginA,PluginB`` command-line assignment syntax."""
    if '=' not in spec:
        raise HandoffError(
            f'Invalid assignment {spec!r}; expected RECIPIENT=PLUGIN[,PLUGIN...].',
        )

    recipient, raw_plugins = spec.split('=', 1)
    recipient = recipient.strip()
    plugins = [
        plugin.strip()
        for plugin in re.split(r'[,;]', raw_plugins)
        if plugin.strip()
    ]

    if not recipient:
        raise HandoffError('Assignment recipient must not be empty.')
    if not plugins:
        raise HandoffError(f'Assignment for recipient {recipient!r} must list at least one plugin.')

    return recipient, plugins


def normalize_assignments(
    assignments: Sequence[AssignmentInput],
    aliases: Mapping[str, str],
) -> List[Dict[str, Any]]:
    """Normalize and merge explicit recipient/plugin scope declarations."""
    merged: Dict[str, Dict[str, Any]] = {}
    order: List[str] = []

    for assignment in assignments:
        if isinstance(assignment, str):
            recipient_id, raw_plugins = parse_assignment_spec(assignment)
            recipient_name = recipient_id
        elif isinstance(assignment, Mapping):
            recipient_id = str(
                assignment.get('recipient') or assignment.get('recipient_id') or '',
            ).strip()
            recipient_name = str(
                assignment.get('name')
                or assignment.get('recipient_name')
                or assignment.get('recipient_id')
                or recipient_id,
            ).strip()
            raw_plugins = assignment.get('plugins', [])
            if isinstance(raw_plugins, str):
                raw_plugins = [part.strip() for part in re.split(r'[,;]', raw_plugins)]
            if not isinstance(raw_plugins, Sequence):
                raise HandoffError('Assignment plugins must be a list of plugin names.')
        else:
            raise HandoffError(f'Unsupported assignment value: {assignment!r}')

        if not recipient_id:
            raise HandoffError('Assignment recipient must not be empty.')

        entry = merged.get(recipient_id)
        if entry is None:
            entry = {
                'recipient_id': recipient_id,
                'recipient_name': recipient_name or recipient_id,
                'plugins': [],
            }
            merged[recipient_id] = entry
            order.append(recipient_id)

        for raw_plugin in raw_plugins:
            plugin_name = resolve_plugin_name(str(raw_plugin), aliases)
            if plugin_name not in entry['plugins']:
                entry['plugins'].append(plugin_name)

    if not order:
        raise HandoffError('At least one explicit recipient/plugin assignment is required.')

    return [merged[recipient_id] for recipient_id in order]


def load_assignment_file(
    filename: Union[str, os.PathLike[str]],
    aliases: Mapping[str, str],
) -> List[Dict[str, Any]]:
    data = read_json_file(filename)
    if isinstance(data, Mapping) and 'assignments' in data:
        assignments = data['assignments']
    else:
        assignments = data

    if not isinstance(assignments, Sequence) or isinstance(assignments, (str, bytes)):
        raise HandoffError('Assignment file must contain a list or an object with assignments.')

    return normalize_assignments(list(assignments), aliases)


def normalize_reviewer(reviewer: ReviewerInput) -> Dict[str, str]:
    if isinstance(reviewer, str):
        reviewer_id = reviewer.strip()
        reviewer_name = reviewer_id
    elif isinstance(reviewer, Mapping):
        reviewer_id = str(reviewer.get('id') or reviewer.get('reviewer_id') or '').strip()
        reviewer_name = str(
            reviewer.get('name') or reviewer.get('display_name') or reviewer_id,
        ).strip()
    else:
        raise HandoffError('Source reviewer must be a string or an object with an id.')

    if not reviewer_id:
        raise HandoffError('Source reviewer id is required.')

    return {'id': reviewer_id, 'name': reviewer_name or reviewer_id}


def _optional_int(value: Any) -> Optional[int]:
    if value is None or value == '':
        return None
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise HandoffPackageError(f'Line number must be an integer, got {value!r}.') from exc


def _finding_identifier(filename: str, plugin_name: Optional[str], hashed_secret: str) -> str:
    identity = '\x1f'.join([filename, plugin_name or '', hashed_secret])
    return 'fnd_' + hashlib.sha256(identity.encode('utf-8')).hexdigest()[:16]


def _extract_findings(
    baseline: Mapping[str, Any],
    source_reviewer_id: str,
    aliases: Mapping[str, str],
) -> List[Dict[str, Any]]:
    results = baseline['results']
    findings: Dict[str, Dict[str, Any]] = {}

    for grouped_filename, entries in results.items():
        if not isinstance(entries, list):
            raise HandoffPackageError(
                f'Results for {grouped_filename!r} must be a list of findings.',
            )

        for entry in entries:
            if not isinstance(entry, Mapping):
                raise HandoffPackageError('Each baseline result must be a JSON object.')

            entry_filename = entry.get('filename')
            filename = str(entry_filename) if entry_filename else str(grouped_filename)
            secret_type = str(entry.get('type') or '')
            plugin_name = aliases.get(normalize_scope_name(secret_type))
            hashed_secret = entry.get('hashed_secret')
            if not isinstance(hashed_secret, str) or not hashed_secret:
                raise HandoffPackageError(
                    f'Finding for {filename!r} type {secret_type!r} is missing hashed_secret.',
                )

            is_secret = entry.get('is_secret')
            if is_secret is not None and not isinstance(is_secret, bool):
                raise HandoffPackageError(
                    f'Finding {filename!r}:{entry.get("line_number")} has invalid is_secret.',
                )

            finding_id = _finding_identifier(filename, plugin_name, hashed_secret)
            finding: Dict[str, Any] = {
                'finding_id': finding_id,
                'filename': filename,
                'plugin': plugin_name,
                'plugin_type': secret_type or plugin_name or 'Unknown',
                'line_number': _optional_int(entry.get('line_number')),
                'hashed_secret': hashed_secret,
                'is_verified': bool(entry.get('is_verified', False)),
                'is_secret': is_secret,
                'conclusion': conclusion_for(is_secret),
                'source_reviewer_id': source_reviewer_id,
                'assigned_recipient_ids': [],
                'responsibility_status': 'unclaimed',
            }

            # Baseline collections use filename + hash + type as identity.  A repeated exact
            # entry is redundant; keep the first safe projection.
            findings.setdefault(finding_id, finding)

    return sorted(
        findings.values(),
        key=lambda item: (
            item['filename'],
            item['line_number'] or 0,
            item['plugin_type'],
            item['hashed_secret'],
            item['finding_id'],
        ),
    )


def build_handoff_package(
    baseline: Mapping[str, Any],
    assignments: Sequence[AssignmentInput],
    source_reviewer: ReviewerInput,
    *,
    source_path: str = '',
    created_at: Optional[str] = None,
    plugin_aliases: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """Build a sanitized offline ledger from a baseline and explicit plugin scopes."""
    if not isinstance(baseline, Mapping) or not isinstance(baseline.get('results'), Mapping):
        raise HandoffPackageError('Baseline must contain a results object.')

    reviewer = normalize_reviewer(source_reviewer)
    timestamp = created_at or utc_now()
    extra_plugin_names = [
        str(plugin.get('name', ''))
        for plugin in baseline.get('plugins_used', [])
        if isinstance(plugin, Mapping) and plugin.get('name')
    ]
    aliases = dict(plugin_aliases or build_plugin_aliases(extra_plugin_names))
    normalized_assignments = normalize_assignments(assignments, aliases)
    findings = _extract_findings(baseline, reviewer['id'], aliases)

    plugin_recipients: Dict[str, List[str]] = {}
    for assignment in normalized_assignments:
        for plugin_name in assignment['plugins']:
            plugin_recipients.setdefault(plugin_name, []).append(assignment['recipient_id'])

    for finding in findings:
        recipients = list(plugin_recipients.get(finding['plugin'], [])) if finding['plugin'] else []
        finding['assigned_recipient_ids'] = recipients
        if len(recipients) > 1:
            finding['responsibility_status'] = 'shared_conflict'
        elif recipients:
            finding['responsibility_status'] = 'assigned'
        else:
            finding['responsibility_status'] = 'unclaimed'

    transfers: List[Dict[str, Any]] = []
    for assignment in normalized_assignments:
        recipient_id = assignment['recipient_id']
        transfer_findings = [
            finding['finding_id']
            for finding in findings
            if recipient_id in finding['assigned_recipient_ids']
        ]
        transfers.append({
            'transfer_id': new_identifier('trf'),
            'recipient_id': recipient_id,
            'recipient_name': assignment['recipient_name'],
            'plugins': list(assignment['plugins']),
            'finding_ids': transfer_findings,
            'status': 'offered',
            'created_at': timestamp,
            'updated_at': timestamp,
            'signer_id': None,
            'signed_at': None,
            'receipt_id': None,
        })

    conflicts = _build_conflicts(findings, plugin_recipients)
    unclaimed = [
        {
            'finding_id': finding['finding_id'],
            'filename': finding['filename'],
            'plugin': finding['plugin'],
            'plugin_type': finding['plugin_type'],
            'line_number': finding['line_number'],
            'hashed_secret': finding['hashed_secret'],
            'conclusion': finding['conclusion'],
            'reason': (
                'plugin_mapping_unavailable'
                if finding['plugin'] is None
                else 'plugin_not_included_in_explicit_assignment'
            ),
        }
        for finding in findings
        if not finding['assigned_recipient_ids']
    ]

    handoff_id = new_identifier('hnd')
    package: Dict[str, Any] = {
        'schema': SCHEMA_VERSION,
        'handoff_id': handoff_id,
        'status': 'active',
        'created_at': timestamp,
        'source_reviewer': reviewer,
        'source_baseline': {
            'path': source_path,
            'version': baseline.get('version'),
            'digest': content_digest(dict(baseline)),
        },
        'sanitization': {
            'raw_credentials_included': False,
            'export_projection': 'baseline-safe-finding-fields',
        },
        'assignments': normalized_assignments,
        'findings': findings,
        'transfers': transfers,
        'conflicts': conflicts,
        'unclaimed': unclaimed,
        'receipts': [],
        'events': [
            {
                'event_id': new_identifier('evt'),
                'type': 'handoff_created',
                'at': timestamp,
                'actor': reviewer['id'],
                'details': {
                    'handoff_id': handoff_id,
                    'assignment_count': len(normalized_assignments),
                    'finding_count': len(findings),
                    'transfer_count': len(transfers),
                    'conflict_count': len(conflicts),
                    'unclaimed_count': len(unclaimed),
                },
            },
        ],
    }

    errors = verify_package(package)
    if errors:
        raise HandoffPackageError('; '.join(errors))

    return package


def _build_conflicts(
    findings: Sequence[Mapping[str, Any]],
    plugin_recipients: Mapping[str, Sequence[str]],
) -> List[Dict[str, Any]]:
    conflicts: List[Dict[str, Any]] = []

    for plugin_name, recipient_ids in sorted(plugin_recipients.items()):
        unique_recipients = list(dict.fromkeys(recipient_ids))
        if len(unique_recipients) <= 1:
            continue

        related = [finding for finding in findings if finding.get('plugin') == plugin_name]
        conflicts.append({
            'conflict_id': new_identifier('cfx'),
            'type': 'overlapping_responsibility',
            'severity': 'warning',
            'plugin': plugin_name,
            'recipient_ids': unique_recipients,
            'finding_ids': [finding['finding_id'] for finding in related],
            'message': (
                f'Plugin {plugin_name} is explicitly assigned to multiple recipients: '
                + ', '.join(unique_recipients)
            ),
        })

    occurrence_groups: Dict[Tuple[str, str], List[Mapping[str, Any]]] = {}
    for finding in findings:
        key = (finding['filename'], finding['hashed_secret'])
        occurrence_groups.setdefault(key, []).append(finding)

    for (filename, hashed_secret), group in sorted(occurrence_groups.items()):
        verdicts = {
            finding['conclusion']
            for finding in group
            if finding['conclusion'] != 'unreviewed'
        }
        if len(verdicts) <= 1:
            continue

        conflicts.append({
            'conflict_id': new_identifier('cfx'),
            'type': 'conflicting_conclusions',
            'severity': 'error',
            'filename': filename,
            'hashed_secret': hashed_secret,
            'finding_ids': [finding['finding_id'] for finding in group],
            'conclusions': {
                finding['finding_id']: finding['conclusion']
                for finding in group
            },
            'message': (
                f'Same credential occurrence at {filename} has conflicting audit conclusions: '
                + ', '.join(sorted(verdicts))
            ),
        })

    return conflicts


def verify_package(package: Mapping[str, Any]) -> List[str]:
    """Return a list of package integrity/sanitization problems; empty means valid."""
    errors: List[str] = []

    if package.get('schema') != SCHEMA_VERSION:
        errors.append(f'unsupported schema: {package.get("schema")!r}')

    findings = package.get('findings')
    if not isinstance(findings, list):
        errors.append('findings must be a list')
        findings = []

    finding_ids = [
        finding.get('finding_id')
        for finding in findings
        if isinstance(finding, Mapping)
    ]
    if len(finding_ids) != len(set(finding_ids)):
        errors.append('duplicate finding_id values')
    finding_id_set = set(finding_ids)

    for finding in findings:
        if not isinstance(finding, Mapping):
            errors.append('each finding must be an object')
            continue
        required_fields = ('finding_id', 'filename', 'hashed_secret', 'conclusion')
        missing = [field for field in required_fields if field not in finding]
        if missing:
            errors.append(f'finding {finding.get("finding_id", "<unknown>")} missing {missing}')

    transfers: List[Any] = []
    transfers_value = package.get('transfers', [])
    if isinstance(transfers_value, list):
        transfers = transfers_value
    else:
        errors.append('transfers must be a list')

    for transfer in transfers:
        if not isinstance(transfer, Mapping):
            errors.append('each transfer must be an object')
            continue
        missing_findings = [
            finding_id
            for finding_id in transfer.get('finding_ids', [])
            if finding_id not in finding_id_set
        ]
        if missing_findings:
            errors.append(
                f'transfer {transfer.get("transfer_id", "<unknown>")} references '
                f'missing findings: {missing_findings}',
            )

    for receipt in package.get('receipts', []):
        if not isinstance(receipt, Mapping):
            errors.append('each receipt must be an object')
            continue
        snapshot = receipt.get('snapshot')
        if not isinstance(snapshot, Mapping):
            errors.append(f'receipt {receipt.get("receipt_id", "<unknown>")} missing snapshot')
            continue
        if receipt.get('digest') != content_digest(snapshot):
            errors.append(
                f'receipt {receipt.get("receipt_id", "<unknown>")} snapshot digest mismatch',
            )
        scope_ids = snapshot.get('scope', {}).get('finding_ids', [])
        missing = [finding_id for finding_id in scope_ids if finding_id not in finding_id_set]
        if missing:
            errors.append(
                f'receipt {receipt.get("receipt_id")} references '
                f'missing findings: {missing}',
            )

    for forbidden_path in _find_forbidden_keys(package):
        errors.append(f'forbidden raw-credential field in export: {forbidden_path}')

    return errors


def _find_forbidden_keys(value: Any, path: str = '$') -> List[str]:
    found: List[str] = []
    if isinstance(value, Mapping):
        for key, child in value.items():
            child_path = f'{path}.{key}'
            if key in FORBIDDEN_EXPORT_KEYS:
                found.append(child_path)
            found.extend(_find_forbidden_keys(child, child_path))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            found.extend(_find_forbidden_keys(child, f'{path}[{index}]'))
    return found


def save_package(filename: Union[str, os.PathLike[str]], package: Mapping[str, Any]) -> None:
    errors = verify_package(package)
    if errors:
        raise HandoffPackageError('; '.join(errors))

    path = Path(filename)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = path.with_name(f'.{path.name}.{os.getpid()}.tmp')
    try:
        with temporary_path.open('w', encoding='utf-8') as handle:
            json.dump(package, handle, indent=2, ensure_ascii=False)
            handle.write('\n')
        os.replace(temporary_path, path)
    except OSError as exc:
        raise HandoffError(f'Unable to write handoff package {path}: {exc}') from exc
    finally:
        try:
            temporary_path.unlink()
        except FileNotFoundError:
            pass


def load_package(filename: Union[str, os.PathLike[str]]) -> Dict[str, Any]:
    package = read_json_file(filename)
    if not isinstance(package, Dict):
        raise HandoffPackageError('Handoff package must be a JSON object.')

    errors = verify_package(package)
    if errors:
        raise HandoffPackageError('; '.join(errors))

    return package


def _find_transfer(
    package: Mapping[str, Any],
    *,
    recipient_id: Optional[str] = None,
    transfer_id: Optional[str] = None,
) -> Dict[str, Any]:
    transfers = cast(List[Dict[str, Any]], package.get('transfers', []))
    for transfer in transfers:
        if transfer_id and transfer.get('transfer_id') == transfer_id:
            return transfer
        if recipient_id and transfer.get('recipient_id') == recipient_id and not transfer_id:
            return transfer

    wanted = transfer_id or recipient_id or '<unspecified>'
    raise HandoffError(f'No handoff transfer found for {wanted!r}.')


def _append_event(
    package: Dict[str, Any],
    event_type: str,
    actor: str,
    timestamp: str,
    details: Mapping[str, Any],
) -> None:
    package.setdefault('events', []).append({
        'event_id': new_identifier('evt'),
        'type': event_type,
        'at': timestamp,
        'actor': actor,
        'details': dict(details),
    })


def _refresh_package_status(package: Dict[str, Any]) -> None:
    statuses = [transfer.get('status') for transfer in package.get('transfers', [])]
    if statuses and all(status == 'revoked' for status in statuses):
        package['status'] = 'revoked'
    elif any(status == 'revoked' for status in statuses):
        package['status'] = 'partially_revoked'
    elif statuses and all(status == 'signed' for status in statuses):
        package['status'] = 'signed'
    elif any(status == 'signed' for status in statuses):
        package['status'] = 'partially_signed'
    else:
        package['status'] = 'active'


def sign_transfer(
    package: Dict[str, Any],
    recipient_id: str,
    *,
    signer_id: Optional[str] = None,
    signed_at: Optional[str] = None,
    note: Optional[str] = None,
) -> Dict[str, Any]:
    """Record a recipient signature and return the immutable receipt."""
    transfer = _find_transfer(package, recipient_id=recipient_id)
    if transfer.get('status') == 'signed':
        raise HandoffStateError(
            f'Transfer {transfer["transfer_id"]} has already been signed '
            f'by {transfer.get("signer_id")}.',
        )
    if transfer.get('status') == 'revoked':
        raise HandoffStateError(
            f'Transfer {transfer["transfer_id"]} was revoked before signing and cannot be signed.',
        )

    timestamp = signed_at or utc_now()
    actual_signer = signer_id or recipient_id
    finding_map = {finding['finding_id']: finding for finding in package['findings']}
    snapshot_findings = [
        deepcopy(finding_map[finding_id])
        for finding_id in transfer['finding_ids']
        if finding_id in finding_map
    ]

    snapshot = {
        'handoff_id': package['handoff_id'],
        'source_reviewer': deepcopy(package['source_reviewer']),
        'recipient': {
            'id': transfer['recipient_id'],
            'name': transfer['recipient_name'],
        },
        'scope': {
            'plugins': list(transfer['plugins']),
            'finding_ids': list(transfer['finding_ids']),
        },
        'findings': snapshot_findings,
        'conclusions': [
            {
                'finding_id': finding['finding_id'],
                'plugin': finding['plugin'],
                'conclusion': finding['conclusion'],
                'is_secret': finding['is_secret'],
            }
            for finding in snapshot_findings
        ],
        'signed_at': timestamp,
    }

    receipt = {
        'receipt_id': new_identifier('rcp'),
        'transfer_id': transfer['transfer_id'],
        'handoff_id': package['handoff_id'],
        'recipient_id': transfer['recipient_id'],
        'recipient_name': transfer['recipient_name'],
        'signer_id': actual_signer,
        'signed_at': timestamp,
        'note': note,
        'snapshot': snapshot,
        'digest': content_digest(snapshot),
    }

    package.setdefault('receipts', []).append(receipt)
    transfer['status'] = 'signed'
    transfer['signer_id'] = actual_signer
    transfer['signed_at'] = timestamp
    transfer['receipt_id'] = receipt['receipt_id']
    transfer['updated_at'] = timestamp

    _append_event(
        package,
        'handoff_signed',
        actual_signer,
        timestamp,
        {
            'handoff_id': package['handoff_id'],
            'transfer_id': transfer['transfer_id'],
            'receipt_id': receipt['receipt_id'],
            'recipient_id': recipient_id,
            'finding_count': len(snapshot_findings),
            'note': note,
        },
    )
    _refresh_package_status(package)
    return receipt


def revoke_handoff(
    package: Dict[str, Any],
    *,
    recipient_id: Optional[str] = None,
    transfer_id: Optional[str] = None,
    actor: str = 'baseline-administrator',
    reason: Optional[str] = None,
    revoked_at: Optional[str] = None,
) -> List[str]:
    """Revoke one transfer or the whole handoff, preserving all signed receipts."""
    timestamp = revoked_at or utc_now()
    if transfer_id:
        transfers = [_find_transfer(package, transfer_id=transfer_id)]
        scope = 'transfer'
    elif recipient_id:
        transfers = [_find_transfer(package, recipient_id=recipient_id)]
        scope = 'recipient'
    else:
        transfers = list(package.get('transfers', []))
        scope = 'handoff'

    revoked_transfer_ids: List[str] = []
    for transfer in transfers:
        if transfer.get('status') == 'revoked':
            continue

        transfer['status'] = 'revoked'
        transfer['revoked_at'] = timestamp
        transfer['revoked_by'] = actor
        transfer['revocation_reason'] = reason
        transfer['updated_at'] = timestamp
        revoked_transfer_ids.append(transfer['transfer_id'])

    if scope == 'handoff':
        package['status'] = 'revoked'
        package['revoked_at'] = timestamp
        package['revoked_by'] = actor
        package['revocation_reason'] = reason

    _append_event(
        package,
        'handoff_revoked',
        actor,
        timestamp,
        {
            'scope': scope,
            'recipient_id': recipient_id,
            'transfer_id': transfer_id,
            'transfer_ids': revoked_transfer_ids,
            'reason': reason,
            'receipts_preserved': len(package.get('receipts', [])),
        },
    )
    _refresh_package_status(package)
    return revoked_transfer_ids


def query_history(
    package: Mapping[str, Any],
    *,
    recipient_id: Optional[str] = None,
    signer_id: Optional[str] = None,
    source_reviewer_id: Optional[str] = None,
    reviewer_id: Optional[str] = None,
    plugin: Optional[str] = None,
    conclusion: Optional[str] = None,
    finding_id: Optional[str] = None,
    include_revoked: bool = True,
) -> List[Dict[str, Any]]:
    """Return immutable signed receipt views, including receipts from revoked transfers."""
    transfers_by_id = {
        transfer['transfer_id']: transfer
        for transfer in package.get('transfers', [])
        if isinstance(transfer, Mapping)
    }
    results: List[Dict[str, Any]] = []

    for receipt in package.get('receipts', []):
        if not isinstance(receipt, Mapping):
            continue

        snapshot = receipt.get('snapshot', {})
        source_reviewer = (
            snapshot.get('source_reviewer', {})
            if isinstance(snapshot, Mapping)
            else {}
        )
        source_reviewer_id_value = (
            source_reviewer.get('id')
            if isinstance(source_reviewer, Mapping)
            else None
        )

        if recipient_id and receipt.get('recipient_id') != recipient_id:
            continue
        if signer_id and receipt.get('signer_id') != signer_id:
            continue
        if source_reviewer_id and source_reviewer_id_value != source_reviewer_id:
            continue
        if reviewer_id and reviewer_id not in {receipt.get('signer_id'), source_reviewer_id_value}:
            continue

        findings = list(snapshot.get('findings', [])) if isinstance(snapshot, Mapping) else []
        if plugin or conclusion or finding_id:
            normalized_plugin = normalize_scope_name(plugin) if plugin else None
            findings = [
                finding
                for finding in findings
                if (
                    not plugin
                    or finding.get('plugin') == plugin
                    or normalize_scope_name(
                        str(finding.get('plugin_type', '')),
                    ) == normalized_plugin
                    or normalize_scope_name(
                        str(finding.get('plugin', '')),
                    ) == normalized_plugin
                )
                and (not conclusion or finding.get('conclusion') == conclusion)
                and (not finding_id or finding.get('finding_id') == finding_id)
            ]
            if not findings:
                continue

        transfer = transfers_by_id.get(receipt.get('transfer_id'), {})
        if not include_revoked and transfer.get('status') == 'revoked':
            continue

        view = deepcopy(dict(receipt))
        view['findings'] = deepcopy(findings)
        view['current_transfer'] = {
            'status': transfer.get('status'),
            'revoked_at': transfer.get('revoked_at'),
            'revoked_by': transfer.get('revoked_by'),
            'revocation_reason': transfer.get('revocation_reason'),
        }
        results.append(view)

    return results


def extract_baseline(
    package: Mapping[str, Any],
    *,
    recipient_id: Optional[str] = None,
    receipt_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Project a recipient scope or signed receipt back into a detect-secrets baseline."""
    if receipt_id:
        receipt = next(
            (
                receipt
                for receipt in package.get('receipts', [])
                if isinstance(receipt, Mapping) and receipt.get('receipt_id') == receipt_id
            ),
            None,
        )
        if receipt is None:
            raise HandoffError(f'Receipt not found: {receipt_id}')
        snapshot = receipt['snapshot']
        findings = snapshot['findings']
        plugins = list(snapshot['scope']['plugins'])
    else:
        if not recipient_id:
            raise HandoffError('Either recipient_id or receipt_id is required for extraction.')
        transfer = _find_transfer(package, recipient_id=recipient_id)
        finding_map = {finding['finding_id']: finding for finding in package['findings']}
        findings = [
            finding_map[finding_id]
            for finding_id in transfer['finding_ids']
            if finding_id in finding_map
        ]
        plugins = list(transfer['plugins'])

    results: Dict[str, List[Dict[str, Any]]] = {}
    for finding in findings:
        entry: Dict[str, Any] = {
            'type': finding['plugin_type'],
            'hashed_secret': finding['hashed_secret'],
            'is_verified': bool(finding.get('is_verified', False)),
        }
        if finding.get('line_number'):
            entry['line_number'] = finding['line_number']
        if finding.get('is_secret') is not None:
            entry['is_secret'] = finding['is_secret']
        results.setdefault(finding['filename'], []).append(entry)

    return {
        'version': VERSION,
        'plugins_used': [{'name': plugin} for plugin in plugins],
        'results': {filename: results[filename] for filename in sorted(results)},
    }
