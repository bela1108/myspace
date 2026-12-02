import pytest

from detect_secrets.exceptions import InvalidFile
from detect_secrets.permission.ownership import OwnershipManifest


def test_longest_prefix_wins(manifest):
    nested = OwnershipManifest.from_dict(
        {
            'paths': [
                {'prefix': 'services', 'team': 'platform'},
                {'prefix': 'services/payments', 'team': 'payments'},
            ],
        },
    )
    assert nested.owner_of('services/payments/app.py') == 'payments'
    assert nested.owner_of('services/other/app.py') == 'platform'


def test_unowned_path_returns_none(manifest):
    assert manifest.owner_of('random/scratch.py') is None


def test_transfer_owner_changes_by_date(manifest):
    filename = 'services/archive/handoff/billing.py'
    assert manifest.owner_of(filename, date='2025-12-31') == 'growth'
    assert manifest.owner_of(filename, date='2026-03-01') == 'payments'
    assert manifest.owner_of(filename, date='2026-07-01') == 'growth'


def test_open_ended_transfer(manifest):
    manifest = OwnershipManifest.from_dict(
        {
            'paths': [{'prefix': 'svc', 'team': 'growth'}],
            'transfers': [
                {
                    'prefix': 'svc',
                    'from_team': 'growth',
                    'to_team': 'payments',
                    'effective_from': '2026-01-01',
                },
            ],
        },
    )
    assert manifest.owner_of('svc/x.py', date='2030-01-01') == 'payments'


def test_inverted_transfer_window_rejected():
    with pytest.raises(InvalidFile):
        OwnershipManifest.from_dict(
            {
                'paths': [{'prefix': 'svc', 'team': 'a'}],
                'transfers': [
                    {
                        'prefix': 'svc',
                        'from_team': 'a',
                        'to_team': 'b',
                        'effective_from': '2026-06-01',
                        'effective_to': '2026-01-01',
                    },
                ],
            },
        )


def test_empty_manifest_rejected():
    with pytest.raises(InvalidFile):
        OwnershipManifest.from_dict({})


def test_loads_yaml_manifest(manifest_file):
    parsed = OwnershipManifest.load_from_file(manifest_file)
    assert parsed.owner_of('services/payments/x.py') == 'payments'
