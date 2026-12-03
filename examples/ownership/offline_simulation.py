#!/usr/bin/env python3
"""
Offline simulation of path-based responsibility tracking.

This demo never contacts a vulnerability service. It builds a small dependency
graph where two direct dependencies share one vulnerable package, generates a
responsibility sheet, records independent acceptances, then removes one entry
point and reconciles the ledger. Only the team still associated with the risk
keeps an open acceptance; the exited team's history stays bound to its original
fingerprints.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

from packaging.version import Version

import pip_audit._service as service
from pip_audit._format import ResponsibilityFormat
from pip_audit._ownership import (
    DependencyGraph,
    OwnershipMap,
    SignOffLedger,
    build_responsibility_items,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
ASSETS = REPO_ROOT / 'test' / 'assets'


def audit_results():
    """Stand-in for pip-audit service results, fully offline and deterministic."""
    return {
        service.ResolvedDependency(name='shared-risk', version=Version('0.9.0')): [
            service.VulnerabilityResult(
                id='VULN-SHARED-1',
                description='shared-risk 0.9.0 contains a known vulnerability',
                fix_versions=[Version('1.0.0')],
                aliases=set(),
            )
        ]
    }


def main() -> int:
    with tempfile.TemporaryDirectory() as directory:
        workdir = Path(directory)
        ownership_file = workdir / 'owners.json'
        ownership_file.write_text(
            json.dumps({'entry-a': 'team-a', 'entry-b': 'team-b'})
        )
        ownership = OwnershipMap.from_file(ownership_file)
        ledger_path = workdir / 'sign-off-ledger.json'
        result = audit_results()

        print('=== 1. Initial lockfile: two entry points share one risk ===')
        initial_graph = DependencyGraph.from_pylock([ASSETS / 'pylock.responsibility.toml'])
        initial_items = build_responsibility_items(result, initial_graph, ownership)
        ledger = SignOffLedger().reconcile(initial_items, now='2026-12-01T00:00:00+00:00')
        print(ResponsibilityFormat(initial_graph, ownership, ledger).format(result, []))

        print('=== 2. Independent acceptance: only team-b signs ===')
        team_b = next(item for item in initial_items if item.owner == 'team-b')
        ledger.sign_off(team_b.item_fingerprint, 'team-b', now='2026-12-01T10:00:00+00:00')
        pending_before = {record.owner for record in ledger.pending_items()}
        print('pending owners before exit:', sorted(pending_before))

        print('=== 3. team-b removes its direct dependency and the ledger is reconciled ===')
        exited_graph = DependencyGraph.from_pylock([ASSETS / 'pylock.responsibility-exit.toml'])
        current_items = build_responsibility_items(result, exited_graph, ownership)
        ledger.reconcile(current_items, now='2026-12-02T00:00:00+00:00')
        pending_after = {record.owner for record in ledger.pending_items()}
        print('pending owners after exit:', sorted(pending_after))

        historical = [record for record in ledger.records.values() if not record.current]
        print('historical records retained:', len(historical))
        for record in historical:
            print(
                ' -',
                record.owner,
                record.status,
                record.item_fingerprint[:12],
                record.risk_fingerprint[:12],
                '->',
                ' > '.join(record.path),
            )

        ledger.save(ledger_path)
        saved = json.loads(ledger_path.read_text())
        assert pending_after == {'team-a'}
        assert len(historical) == 1 and historical[0].owner == 'team-b'
        assert len(saved['records']) == 2
        print('ledger written to:', ledger_path)

    return 0


if __name__ == '__main__':
    sys.exit(main())
