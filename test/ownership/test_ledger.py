import pytest
from packaging.version import Version

import pip_audit._service as service
from pip_audit._ownership import (
    DependencyGraph,
    LedgerError,
    OwnershipMap,
    SignOffLedger,
    build_responsibility_items,
)


def _vulnerable_result():
    return {
        service.ResolvedDependency(name='shared-risk', version=Version('0.9.0')): [
            service.VulnerabilityResult(
                id='VULN-SHARED-1',
                description='shared risk package is vulnerable',
                fix_versions=[Version('1.0.0')],
                aliases=set(),
            )
        ]
    }


def _items(asset, tmp_path, asset_name):
    ownership_file = tmp_path / 'owners.json'
    ownership_file.write_text('{"entry-a": "team-a", "entry-b": "team-b"}')
    graph = DependencyGraph.from_pylock([asset(asset_name)])
    ownership = OwnershipMap.from_file(ownership_file)
    return build_responsibility_items(_vulnerable_result(), graph, ownership)


def test_reconcile_marks_exited_path_historical_and_keeps_fingerprint(asset, tmp_path):
    initial_items = _items(asset, tmp_path, 'pylock.responsibility.toml')
    exited_items = _items(asset, tmp_path, 'pylock.responsibility-exit.toml')

    ledger = SignOffLedger().reconcile(initial_items, now='2026-12-01T00:00:00+00:00')
    initial_by_owner = {item.owner: item for item in initial_items}
    team_b_fingerprint = initial_by_owner['team-b'].item_fingerprint
    team_a_fingerprint = initial_by_owner['team-a'].item_fingerprint

    ledger.reconcile(exited_items, now='2026-12-02T00:00:00+00:00')

    pending = {record.item_fingerprint for record in ledger.pending_items()}
    assert pending == {team_a_fingerprint}
    team_b_record = ledger.records[team_b_fingerprint]
    assert team_b_record.current is False
    assert team_b_record.owner == 'team-b'
    assert team_b_record.item_fingerprint == team_b_fingerprint
    assert team_b_record.risk_fingerprint == initial_by_owner['team-b'].risk_fingerprint
    assert team_a_fingerprint != team_b_fingerprint


def test_sign_off_is_independent_and_refuses_historical_items(asset, tmp_path):
    initial_items = _items(asset, tmp_path, 'pylock.responsibility.toml')
    exited_items = _items(asset, tmp_path, 'pylock.responsibility-exit.toml')
    ledger = SignOffLedger().reconcile(initial_items, now='2026-12-01T00:00:00+00:00')

    team_a = next(item for item in initial_items if item.owner == 'team-a')
    team_b = next(item for item in initial_items if item.owner == 'team-b')
    ledger.sign_off(team_b.item_fingerprint, 'team-b', now='2026-12-01T10:00:00+00:00')
    ledger.reconcile(exited_items, now='2026-12-02T00:00:00+00:00')

    assert {record.item_fingerprint for record in ledger.pending_items()} == {
        team_a.item_fingerprint
    }
    assert ledger.records[team_b.item_fingerprint].status == 'signed'
    with pytest.raises(LedgerError, match='no longer present'):
        ledger.sign_off(team_b.item_fingerprint, 'team-b')


def test_ledger_round_trip_and_merge_preserves_fingerprints(asset, tmp_path):
    initial_items = _items(asset, tmp_path, 'pylock.responsibility.toml')
    ledger_path = tmp_path / 'ledger.json'

    local = SignOffLedger().reconcile(initial_items, now='2026-12-01T00:00:00+00:00')
    team_a = next(item for item in initial_items if item.owner == 'team-a')
    local.sign_off(team_a.item_fingerprint, 'team-a', now='2026-12-01T10:00:00+00:00')
    local.save(ledger_path)

    reloaded = SignOffLedger.load(ledger_path)
    assert reloaded.records[team_a.item_fingerprint].signed_off_by == 'team-a'

    other = SignOffLedger().reconcile(initial_items, now='2026-12-01T00:00:00+00:00')
    team_b = next(item for item in initial_items if item.owner == 'team-b')
    other.sign_off(team_b.item_fingerprint, 'team-b', now='2026-12-01T11:00:00+00:00')
    reloaded.merge(other)

    assert reloaded.records[team_a.item_fingerprint].status == 'signed'
    assert reloaded.records[team_b.item_fingerprint].status == 'signed'
    assert set(reloaded.records) == {item.item_fingerprint for item in initial_items}


def test_unknown_owner_is_an_error(asset, tmp_path):
    ownership_file = tmp_path / 'owners.json'
    ownership_file.write_text('{"entry-a": "team-a"}')
    graph = DependencyGraph.from_pylock([asset('pylock.responsibility.toml')])
    ownership = OwnershipMap.from_file(ownership_file)

    with pytest.raises(Exception, match='entry-b'):
        build_responsibility_items(_vulnerable_result(), graph, ownership)
