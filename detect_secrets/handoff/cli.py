"""Command-line handlers for offline baseline handoff ledgers."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any
from typing import Dict
from typing import List
from typing import Optional

from . import ledger
from .ledger import HandoffError


def emit_json(value: Any, output: Optional[str] = None) -> None:
    rendered = json.dumps(value, indent=2, ensure_ascii=False) + '\n'
    if output:
        output_path = Path(output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered, encoding='utf-8')
    else:
        print(rendered, end='')


def handle_handoff_action(args: Any) -> int:
    try:
        action = _normalize_action(getattr(args, 'handoff_action', None))
        if action == 'export':
            _handle_export(args)
        elif action == 'sign':
            _handle_sign(args)
        elif action == 'revoke':
            _handle_revoke(args)
        elif action == 'history':
            _handle_history(args)
        elif action == 'list':
            _handle_list(args)
        elif action == 'extract':
            _handle_extract(args)
        elif action == 'verify':
            return _handle_verify(args)
        else:
            raise HandoffError(f'Unknown handoff action: {action!r}')
    except HandoffError as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2
    except OSError as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2

    return 0


def _normalize_action(action: Optional[str]) -> str:
    aliases = {
        'create': 'export',
        'package': 'export',
        'accept': 'sign',
        'acknowledge': 'sign',
        'receive': 'sign',
        'withdraw': 'revoke',
        'query': 'history',
        'log': 'history',
        'show': 'list',
        'baseline': 'extract',
        'import': 'extract',
        'check': 'verify',
    }
    return aliases.get(action or '', action or '')


def _handle_export(args: Any) -> None:
    baseline = ledger.load_baseline_file(args.baseline_file)
    aliases = ledger.build_plugin_aliases([
        str(plugin.get('name', ''))
        for plugin in baseline.get('plugins_used', [])
        if isinstance(plugin, dict) and plugin.get('name')
    ])

    assignments: List[Any] = list(args.assign or [])
    if args.assignment_file:
        assignments.extend(ledger.load_assignment_file(args.assignment_file, aliases))

    if not assignments:
        raise HandoffError(
            'Provide at least one --assign RECIPIENT=PLUGIN,... or --assignment-file.',
        )

    source_reviewer = args.source_reviewer
    source_reviewer_name = args.source_reviewer_name
    if not source_reviewer and args.assignment_file:
        assignment_data = ledger.read_json_file(args.assignment_file)
        reviewer_data = (
            assignment_data.get('source_reviewer')
            if isinstance(assignment_data, dict)
            else None
        )
        if isinstance(reviewer_data, dict):
            source_reviewer = reviewer_data.get('id') or reviewer_data.get('reviewer_id')
            source_reviewer_name = (
                source_reviewer_name
                or reviewer_data.get('name')
                or reviewer_data.get('display_name')
            )
        elif isinstance(reviewer_data, str):
            source_reviewer = reviewer_data

    if not source_reviewer:
        raise HandoffError('--source-reviewer is required unless the assignment file declares one.')

    reviewer = {
        'id': str(source_reviewer),
        'name': source_reviewer_name or str(source_reviewer),
    }

    package = ledger.build_handoff_package(
        baseline,
        assignments,
        reviewer,
        source_path=args.baseline_file,
        plugin_aliases=aliases,
    )
    ledger.save_package(args.output, package)

    emit_json({
        'handoff_id': package['handoff_id'],
        'output': str(args.output),
        'source_reviewer': package['source_reviewer'],
        'assignments': [
            {
                'recipient_id': assignment['recipient_id'],
                'recipient_name': assignment['recipient_name'],
                'plugins': assignment['plugins'],
                'finding_count': len(next(
                    transfer['finding_ids']
                    for transfer in package['transfers']
                    if transfer['recipient_id'] == assignment['recipient_id']
                )),
            }
            for assignment in package['assignments']
        ],
        'counts': {
            'findings': len(package['findings']),
            'conflicts': len(package['conflicts']),
            'unclaimed': len(package['unclaimed']),
        },
    })


def _handle_sign(args: Any) -> None:
    package = ledger.load_package(args.package)
    receipt = ledger.sign_transfer(
        package,
        args.recipient,
        signer_id=args.signer,
        note=args.note,
    )
    ledger.save_package(args.package, package)

    emit_json({
        'receipt_id': receipt['receipt_id'],
        'transfer_id': receipt['transfer_id'],
        'handoff_id': receipt['handoff_id'],
        'recipient_id': receipt['recipient_id'],
        'signer_id': receipt['signer_id'],
        'signed_at': receipt['signed_at'],
        'snapshot_digest': receipt['digest'],
        'finding_count': len(receipt['snapshot']['findings']),
    })


def _handle_revoke(args: Any) -> None:
    package = ledger.load_package(args.package)
    revoked_ids = ledger.revoke_handoff(
        package,
        recipient_id=args.recipient,
        transfer_id=args.transfer_id,
        actor=args.actor,
        reason=args.reason,
    )
    ledger.save_package(args.package, package)

    emit_json({
        'handoff_id': package['handoff_id'],
        'status': package['status'],
        'revoked_transfer_ids': revoked_ids,
        'receipts_preserved': len(package.get('receipts', [])),
    })


def _handle_history(args: Any) -> None:
    package = ledger.load_package(args.package)
    receipts = ledger.query_history(
        package,
        recipient_id=args.recipient,
        signer_id=args.signer,
        source_reviewer_id=args.source_reviewer,
        reviewer_id=args.reviewer,
        plugin=args.plugin,
        conclusion=args.conclusion,
        finding_id=args.finding_id,
        include_revoked=not args.active_only,
    )
    emit_json({'count': len(receipts), 'receipts': receipts}, args.output)


def _handle_list(args: Any) -> None:
    package = ledger.load_package(args.package)
    if args.json:
        emit_json(package_summary(package), getattr(args, 'output', None))
        return

    print(format_summary(package))


def _handle_extract(args: Any) -> None:
    package = ledger.load_package(args.package)
    baseline_output = ledger.extract_baseline(
        package,
        recipient_id=args.recipient,
        receipt_id=args.receipt_id,
    )
    if args.output:
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(baseline_output, indent=2) + '\n', encoding='utf-8')
        emit_json({
            'output': str(output_path),
            'results': len(baseline_output['results']),
            'findings': sum(len(entries) for entries in baseline_output['results'].values()),
        })
    else:
        emit_json(baseline_output)


def _handle_verify(args: Any) -> int:
    package = ledger.read_json_file(args.package)
    errors = ledger.verify_package(package)
    if errors:
        for error in errors:
            print(f'error: {error}', file=sys.stderr)
        return 2

    print(f'OK: {args.package} is a valid sanitized handoff package.')
    return 0


def package_summary(package: Dict[str, Any]) -> Dict[str, Any]:
    transfers_by_recipient = {
        transfer['recipient_id']: transfer
        for transfer in package.get('transfers', [])
    }
    return {
        'handoff_id': package.get('handoff_id'),
        'status': package.get('status'),
        'created_at': package.get('created_at'),
        'source_reviewer': package.get('source_reviewer'),
        'counts': {
            'findings': len(package.get('findings', [])),
            'transfers': len(package.get('transfers', [])),
            'receipts': len(package.get('receipts', [])),
            'conflicts': len(package.get('conflicts', [])),
            'unclaimed': len(package.get('unclaimed', [])),
            'events': len(package.get('events', [])),
        },
        'assignments': [
            {
                'recipient_id': assignment['recipient_id'],
                'recipient_name': assignment['recipient_name'],
                'plugins': assignment['plugins'],
                'transfer': transfers_by_recipient.get(assignment['recipient_id']),
            }
            for assignment in package.get('assignments', [])
        ],
        'conflicts': package.get('conflicts', []),
        'unclaimed': package.get('unclaimed', []),
        'events': package.get('events', []),
    }


def format_summary(package: Dict[str, Any]) -> str:
    summary = package_summary(package)
    reviewer = summary['source_reviewer'] or {}
    lines = [
        f"Handoff: {summary['handoff_id']} [{summary['status']}]",
        f"Created: {summary['created_at']}",
        f"Source reviewer: {reviewer.get('name')} ({reviewer.get('id')})",
        'Responsibility scopes:',
    ]

    for assignment in summary['assignments']:
        transfer = assignment['transfer'] or {}
        lines.append(
            f"  - {assignment['recipient_name']} ({assignment['recipient_id']}): "
            f"{', '.join(assignment['plugins'])} "
            f"[{transfer.get('status', 'unknown')}] "
            f"findings={len(transfer.get('finding_ids', []))} "
            f"receipt={transfer.get('receipt_id') or '-'}",
        )

    counts = summary['counts']
    lines.append(
        'Records: '
        f"findings={counts['findings']}, receipts={counts['receipts']}, "
        f"conflicts={counts['conflicts']}, unclaimed={counts['unclaimed']}",
    )

    for conflict in summary['conflicts']:
        lines.append(f"  conflict [{conflict['type']}]: {conflict['message']}")

    for unclaimed in summary['unclaimed']:
        lines.append(
            f"  unclaimed: {unclaimed['filename']} "
            f"{unclaimed['plugin_type']} ({unclaimed['reason']})",
        )

    return '\n'.join(lines)
