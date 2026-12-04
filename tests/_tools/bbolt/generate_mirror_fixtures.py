'''Generate the two bbolt exports used by the mirror-review evaluation.

This is the bbolt counterpart of tests/_tools/sqlite3/generate_sqlite.py.
It writes a previous small library and a rebuilt export that encode the
mirror-review scenario:

- an entire bucket (app/events) is moved to a deeper path
  (platform/audit/events) with byte-identical records but new page ids;
- a new bucket with the same name (legacy/events) is added elsewhere and
  must stay independent;
- app/rollup has a partial mirror at ops/rollup.

Usage:

    python tests/_tools/bbolt/generate_mirror_fixtures.py [--out DIR]

The default output directory is tests/_data/bbolt/mirror.
'''

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mirror_review.scenario import CURRENT_FILENAME, PREVIOUS_FILENAME, generate_fixtures

DEFAULT_OUTPUT = Path(__file__).resolve().parent / '../../_data/bbolt/mirror'


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        '--out',
        default=str(DEFAULT_OUTPUT.resolve()),
        help='Directory for prev_export.db, current_export.db and scenario_manifest.json',
    )
    args = parser.parse_args()

    manifest = generate_fixtures(args.out)
    print(f'Wrote {PREVIOUS_FILENAME} and {CURRENT_FILENAME} to {Path(args.out).resolve()}')
    print(f'Previous layout: {manifest["exports"]["previous"]["bucket_root_pgids"]}')
    print(f'Current layout:  {manifest["exports"]["current"]["bucket_root_pgids"]}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
