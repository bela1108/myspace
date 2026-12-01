import argparse
from typing import cast

from .common import valid_path


def add_signback_action(parent: argparse._SubParsersAction) -> argparse.ArgumentParser:
    parser = parent.add_parser(
        'signback',
        help='Reconcile offline audit sign-back receipts with redacted releases.',
        description=(
            'Binds audit receipts to a release/batch, candidate identity, approval '
            'window, and replacement chain before applying a decision.'
        ),
    )
    subparsers = parser.add_subparsers(dest='signback_action')

    verify = subparsers.add_parser(
        'verify',
        help='Recompute the sign-back view from a manifest or ledger.',
    )
    verify.add_argument('filename', type=valid_path, help='Sign-back manifest JSON.')
    _add_options(verify)

    submit = subparsers.add_parser(
        'submit',
        help='Record one receipt through the strict batch-identity entry point.',
    )
    submit.add_argument('filename', type=valid_path, help='Sign-back manifest JSON.')
    submit.add_argument('receipt', type=valid_path, help='Offline receipt JSON.')
    _add_options(submit)

    parser.set_defaults(signback_action='verify')
    return cast(argparse.ArgumentParser, parser)


def _add_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        '--as-of',
        '--at',
        dest='as_of',
        default=None,
        help='Recompute using only events known at this ISO-8601 instant.',
    )
    parser.add_argument(
        '--strict',
        action='store_true',
        help='Return a non-zero status for warnings as well as blockers.',
    )


def parse_args(args: argparse.Namespace) -> None:
    if args.action != 'signback':
        return

    if not getattr(args, 'signback_action', None):
        raise argparse.ArgumentTypeError('Specify signback verify or signback submit.')
