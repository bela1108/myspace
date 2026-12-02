import argparse
from typing import cast

from .common import valid_path


def add_permission_action(parent: argparse._SubParsersAction) -> argparse.ArgumentParser:
    parser = parent.add_parser(
        'permission',
        help=(
            'Projects a baseline, potential-secret list or audit export onto '
            'the team-scoped view defined by an ownership manifest.'
        ),
        description=(
            'Permission projection removes evidence belonging to other teams '
            'and limits exported fields to a public allowlist, while keeping '
            'historical entries transferred into the requesting team.'
        ),
    )

    parser.add_argument(
        'filename',
        nargs=1,
        type=valid_path,
        help='Baseline (or audit export) file to project.',
    )
    parser.add_argument(
        '--team',
        required=True,
        help='Team whose view should be produced.',
    )
    parser.add_argument(
        '--ownership',
        required=True,
        metavar='FILENAME',
        type=valid_path,
        help='Repository-maintained ownership manifest (YAML).',
    )
    parser.add_argument(
        '--stats',
        action='store_true',
        help=(
            'Print statistics computed under both legacy and projected '
            'permissions, with an explicit reason per hidden entry.'
        ),
    )
    parser.add_argument(
        '--audit-export',
        action='store_true',
        help=(
            'Treat the input as an audit export rather than a baseline, and '
            'strip plaintext secret values and source lines.'
        ),
    )
    parser.add_argument(
        '--today',
        default=None,
        help='Override the current ISO date (used for late-correction checks).',
    )
    return cast(argparse.ArgumentParser, parser)
