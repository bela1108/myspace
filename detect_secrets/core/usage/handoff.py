import argparse
from typing import cast


def add_handoff_action(parent: argparse._SubParsersAction) -> argparse.ArgumentParser:
    parser = parent.add_parser(
        'handoff',
        aliases=['handover'],
        help='Transfer baseline conclusions by explicit plugin responsibility.',
        description=(
            'Create sanitized offline handoff packages, record recipient signatures, '
            'revoke transfers, and query immutable signed history.'
        ),
    )
    subparsers = parser.add_subparsers(dest='handoff_action')

    export_parser = subparsers.add_parser(
        'export',
        aliases=['create', 'package'],
        help='Build a sanitized handoff package from a baseline.',
    )
    export_parser.add_argument(
        'baseline_file',
        help='Path to the historical detect-secrets baseline JSON file.',
    )
    export_parser.add_argument(
        '--assign',
        action='append',
        default=[],
        metavar='RECIPIENT=PLUGIN[,PLUGIN...]',
        help=(
            'Explicit plugin scope for one recipient. Repeat for each employee. '
            'Plugin values may be class names (AWSKeyDetector) or secret types '
            '(AWS Access Key).'
        ),
    )
    export_parser.add_argument(
        '--assignment-file',
        metavar='FILE',
        help='JSON file containing an assignments list or {"assignments": [...]}.',
    )
    export_parser.add_argument(
        '--source-reviewer',
        help='Identifier of the outsourced reviewer who owned the historical baseline.',
    )
    export_parser.add_argument(
        '--source-reviewer-name',
        help='Display name for the source reviewer.',
    )
    export_parser.add_argument(
        '--output',
        '-o',
        required=True,
        metavar='FILE',
        help='Path for the portable handoff JSON package.',
    )

    sign_parser = subparsers.add_parser(
        'sign',
        aliases=['accept', 'acknowledge', 'receive'],
        help='Sign for a recipient-scoped transfer and create an immutable receipt.',
    )
    sign_parser.add_argument('package', help='Handoff package JSON file.')
    sign_parser.add_argument('--recipient', required=True, help='Recipient identifier.')
    sign_parser.add_argument('--signer', help='Actual signer identifier; defaults to recipient.')
    sign_parser.add_argument('--note', help='Optional signature note.')

    revoke_parser = subparsers.add_parser(
        'revoke',
        aliases=['withdraw'],
        help='Revoke one recipient transfer or the complete handoff.',
    )
    revoke_parser.add_argument('package', help='Handoff package JSON file.')
    revoke_scope = revoke_parser.add_mutually_exclusive_group()
    revoke_scope.add_argument('--recipient', help='Revoke only this recipient transfer.')
    revoke_scope.add_argument('--transfer-id', help='Revoke only this transfer id.')
    revoke_parser.add_argument(
        '--actor',
        default='baseline-administrator',
        help='Revocation actor.',
    )
    revoke_parser.add_argument('--reason', help='Reason for revocation, retained in the event log.')

    history_parser = subparsers.add_parser(
        'history',
        aliases=['query', 'log'],
        help='Query immutable signed receipts, including after revocation.',
    )
    history_parser.add_argument('package', help='Handoff package JSON file.')
    history_parser.add_argument('--recipient', help='Filter by recipient identifier.')
    history_parser.add_argument('--signer', help='Filter by signing person identifier.')
    history_parser.add_argument('--reviewer', help='Match either signer or source reviewer id.')
    history_parser.add_argument('--source-reviewer', help='Filter by source reviewer identifier.')
    history_parser.add_argument('--plugin', help='Filter snapshot findings by plugin name/type.')
    history_parser.add_argument(
        '--conclusion',
        choices=['confirmed_secret', 'false_positive', 'unreviewed'],
        help='Filter snapshot findings by normalized audit conclusion.',
    )
    history_parser.add_argument('--finding-id', help='Filter snapshot findings by finding id.')
    history_parser.add_argument(
        '--active-only',
        action='store_true',
        help='Exclude receipts attached to revoked transfers.',
    )
    history_parser.add_argument('--output', '-o', help='Write history JSON to this file.')

    list_parser = subparsers.add_parser(
        'list',
        aliases=['show'],
        help='Show handoff counts, scopes, conflicts, and unclaimed records.',
    )
    list_parser.add_argument('package', help='Handoff package JSON file.')
    list_parser.add_argument('--json', action='store_true', help='Print machine-readable summary.')

    extract_parser = subparsers.add_parser(
        'extract',
        aliases=['baseline', 'import'],
        help='Extract a recipient scope or signed receipt as a detect-secrets baseline.',
    )
    extract_parser.add_argument('package', help='Handoff package JSON file.')
    extract_scope = extract_parser.add_mutually_exclusive_group(required=True)
    extract_scope.add_argument('--recipient', help='Extract current scope for this recipient.')
    extract_scope.add_argument('--receipt-id', help='Extract the immutable signed snapshot.')
    extract_parser.add_argument('--output', '-o', help='Write baseline JSON to this file.')

    verify_parser = subparsers.add_parser(
        'verify',
        aliases=['check'],
        help='Validate package structure, receipt digests, and sanitization.',
    )
    verify_parser.add_argument('package', help='Handoff package JSON file.')

    return cast(argparse.ArgumentParser, parser)


def parse_args(args: argparse.Namespace) -> None:
    if getattr(args, 'action', None) == 'handover':
        args.action = 'handoff'

    if getattr(args, 'action', None) != 'handoff' or not hasattr(args, 'handoff_action'):
        return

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
        'handover': 'handoff',
    }
    args.handoff_action = aliases.get(args.handoff_action, args.handoff_action)
