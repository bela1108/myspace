import json

import pytest
import yaml

from detect_secrets import main as main_module
from detect_secrets.exceptions import InvalidFile
from detect_secrets.main import main
from testing.mocks import mock_printer
from testing.mocks import PrinterShim


@pytest.fixture
def files(tmp_path, manifest_file, three_false_positive_baseline):
    baseline_path = tmp_path / 'baseline.json'
    baseline_path.write_text(json.dumps(three_false_positive_baseline))
    return str(baseline_path), manifest_file


def test_permission_baseline_projection(files):
    baseline_path, manifest_path = files
    printer = PrinterShim()
    with mock_printer(main_module, shim=printer):
        main([
            'permission', baseline_path,
            '--team', 'payments',
            '--ownership', manifest_path,
        ])

    output = json.loads(printer.message)
    assert output['projection']['team'] == 'payments'
    assert output['projection']['evidence_count'] == 2
    assert 'services/growth/onboarding.py' not in output['results']


def test_permission_stats_mode(files):
    baseline_path, manifest_path = files
    printer = PrinterShim()
    with mock_printer(main_module, shim=printer):
        main([
            'permission', baseline_path,
            '--team', 'payments',
            '--ownership', manifest_path,
            '--stats',
        ])

    output = json.loads(printer.message)
    assert output['legacy_permissions']['counts']['total'] == 3
    assert output['projected_permissions']['counts']['total'] == 2


def test_permission_audit_export_mode(tmp_path, manifest_file):
    export_path = tmp_path / 'audit.json'
    export_path.write_text(
        json.dumps(
            {
                'results': [
                    {
                        'filename': 'services/growth/onboarding.py',
                        'types': ['AWS Access Key'],
                        'secrets': 'AKIA-DO-NOT-LEAK',
                        'lines': {30: 'token = AKIA-DO-NOT-LEAK'},
                        'category': 'VERIFIED_FALSE',
                        'hashed_secret': 'hash-growth-1',
                        'observed_on': '2026-03-01',
                    },
                ],
            },
        ),
    )
    printer = PrinterShim()
    with mock_printer(main_module, shim=printer):
        main([
            'permission', str(export_path),
            '--team', 'payments',
            '--ownership', manifest_file,
            '--audit-export',
        ])

    output = json.loads(printer.message)
    assert output['results'] == []
    assert 'AKIA-DO-NOT-LEAK' not in printer.message


def test_manifest_must_be_yaml_mapping(tmp_path):
    broken = tmp_path / 'ownership.yaml'
    broken.write_text(yaml.safe_dump(['not', 'a', 'mapping']))
    baseline = tmp_path / 'baseline.json'
    baseline.write_text(json.dumps({'version': '1.5.0', 'results': {}}))

    with pytest.raises(InvalidFile):
        main([
            'permission', str(baseline),
            '--team', 'payments',
            '--ownership', str(broken),
        ])


def test_missing_manifest_rejected_at_parse_time(
    tmp_path,
    three_false_positive_baseline,
):
    baseline = tmp_path / 'baseline.json'
    baseline.write_text(json.dumps(three_false_positive_baseline))

    with pytest.raises(SystemExit):
        main([
            'permission', str(baseline),
            '--team', 'payments',
            '--ownership', str(tmp_path / 'does-not-exist.yaml'),
        ])


def test_invalid_json_input_raises_invalid_file(tmp_path, manifest_file):
    broken = tmp_path / 'baseline.json'
    broken.write_text('not-json')

    with pytest.raises(InvalidFile):
        main([
            'permission', str(broken),
            '--team', 'payments',
            '--ownership', manifest_file,
        ])
