import os

import pytest

from detect_secrets.permission.ownership import OwnershipManifest


MANIFEST_DICT = {
    'version': 1,
    'teams': ['payments', 'growth'],
    'paths': [
        {'prefix': 'services/payments', 'team': 'payments'},
        {'prefix': 'services/growth', 'team': 'growth'},
        {'prefix': 'services/archive', 'team': 'growth'},
    ],
    'transfers': [
        {
            'prefix': 'services/archive/handoff',
            'from_team': 'growth',
            'to_team': 'payments',
            'effective_from': '2026-01-01',
            'effective_to': '2026-06-30',
        },
    ],
}


@pytest.fixture
def manifest():
    return OwnershipManifest.from_dict(MANIFEST_DICT)


@pytest.fixture
def manifest_file(tmp_path):
    import yaml

    filename = tmp_path / 'ownership.yaml'
    filename.write_text(yaml.safe_dump(MANIFEST_DICT))
    return str(filename)


@pytest.fixture
def three_false_positive_baseline():
    """
    Three pieces of evidence, every one labelled as a false positive (all
    ``is_secret`` values are false), spread across both teams plus the
    transferred prefix.
    """
    return {
        'version': '1.5.0',
        'plugins_used': [{'name': 'AWSKeyDetector'}],
        'filters_used': [],
        'results': {
            'services/payments/checkout.py': [
                {
                    'type': 'AWS Access Key',
                    'filename': 'services/payments/checkout.py',
                    'hashed_secret': 'hash-payments-1',
                    'is_verified': False,
                    'line_number': 12,
                    'is_secret': False,
                    'observed_on': '2026-03-01',
                },
            ],
            'services/growth/onboarding.py': [
                {
                    'type': 'AWS Access Key',
                    'filename': 'services/growth/onboarding.py',
                    'hashed_secret': 'hash-growth-1',
                    'is_verified': False,
                    'line_number': 30,
                    'is_secret': False,
                    'observed_on': '2026-03-01',
                },
            ],
            'services/archive/handoff/billing.py': [
                {
                    'type': 'AWS Access Key',
                    'filename': 'services/archive/handoff/billing.py',
                    'hashed_secret': 'hash-handoff-in-window',
                    'is_verified': False,
                    'line_number': 7,
                    'is_secret': False,
                    'observed_on': '2026-03-15',
                    'corrections': [
                        {
                            'status': 'false_positive',
                            'reason': 'test-fixture-string',
                            'recorded_on': '2026-04-10',
                            'applied_at': '2026-03-15',
                            'source_line': 'AKIAEXAMPLE',
                        },
                    ],
                },
            ],
        },
    }
