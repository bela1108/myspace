import json

import pytest

from detect_secrets.core import baseline as baseline_module
from detect_secrets.handoff import HandoffStateError
from detect_secrets.handoff import build_handoff_package
from detect_secrets.handoff import extract_baseline
from detect_secrets.handoff import load_package
from detect_secrets.handoff import query_history
from detect_secrets.handoff import revoke_handoff
from detect_secrets.handoff import save_package
from detect_secrets.handoff import sign_transfer
from detect_secrets.handoff import verify_package
from detect_secrets.main import main

NOW = '2026-12-02T00:00:00Z'
SIGNED_AT = '2026-12-02T01:00:00Z'
REVOKED_AT = '2026-12-02T02:00:00Z'
REVIEWER = {'id': 'contractor-7', 'name': 'Outsourced Reviewer'}
ASSIGNMENTS = [
    'alice=AWSKeyDetector,SlackDetector',
    'bob=KeywordDetector,PrivateKeyDetector',
]

BASELINE = {
    'version': '1.5.0',
    'plugins_used': [
        {'name': 'AWSKeyDetector'},
        {'name': 'KeywordDetector'},
        {'name': 'PrivateKeyDetector'},
        {'name': 'SlackDetector'},
    ],
    'results': {
        'app/config.py': [
            {
                'type': 'AWS Access Key',
                'line_number': 10,
                'hashed_secret': 'a' * 40,
                'is_verified': False,
                'is_secret': True,
            },
            {
                'type': 'Secret Keyword',
                'line_number': 11,
                'hashed_secret': 'b' * 40,
                'is_verified': False,
                'is_secret': False,
            },
            {
                'type': 'AWS Access Key',
                'line_number': 12,
                'hashed_secret': 'b' * 40,
                'is_verified': False,
                'is_secret': False,
            },
        ],
        'app/keys.pem': [
            {
                'type': 'Private Key',
                'line_number': 3,
                'hashed_secret': 'c' * 40,
                'is_secret': None,
            },
        ],
        'app/slack.txt': [
            {
                'type': 'Slack Token',
                'line_number': 4,
                'hashed_secret': 'd' * 40,
                'is_secret': True,
            },
        ],
        'app/future.txt': [
            {
                'type': 'Future Plugin',
                'line_number': 5,
                'hashed_secret': 'e' * 40,
            },
        ],
    },
}


@pytest.fixture
def baseline_file(tmp_path):
    path = tmp_path / 'baseline.json'
    path.write_text(json.dumps(BASELINE), encoding='utf-8')
    return path


def _transfer(package, recipient_id):
    return next(
        transfer
        for transfer in package['transfers']
        if transfer['recipient_id'] == recipient_id
    )


def _findings_for_recipient(package, recipient_id):
    transfer = _transfer(package, recipient_id)
    finding_map = {finding['finding_id']: finding for finding in package['findings']}
    return [finding_map[finding_id] for finding_id in transfer['finding_ids']]


def test_build_scopes_conclusions_and_preserves_unclaimed():
    package = build_handoff_package(
        BASELINE,
        ASSIGNMENTS,
        REVIEWER,
        source_path='baseline.json',
        created_at=NOW,
    )

    assert verify_package(package) == []
    assert package['schema'] == 'detect-secrets.handoff/v1'
    assert package['source_reviewer'] == REVIEWER

    alice_findings = _findings_for_recipient(package, 'alice')
    bob_findings = _findings_for_recipient(package, 'bob')

    assert [finding['plugin'] for finding in alice_findings] == [
        'AWSKeyDetector',
        'AWSKeyDetector',
        'SlackDetector',
    ]
    assert [finding['conclusion'] for finding in alice_findings] == [
        'confirmed_secret',
        'false_positive',
        'confirmed_secret',
    ]
    assert [finding['plugin'] for finding in bob_findings] == [
        'KeywordDetector',
        'PrivateKeyDetector',
    ]

    assert len(package['unclaimed']) == 1
    assert package['unclaimed'][0]['plugin_type'] == 'Future Plugin'
    assert package['conflicts'] == []
    assert all(finding['source_reviewer_id'] == 'contractor-7' for finding in package['findings'])

    exported = json.dumps(package)
    assert 'secret_value' not in exported
    assert 'raw_secret' not in exported
    assert '"secret"' not in exported


def test_export_projection_drops_plaintext_fields_from_dirty_baseline():
    dirty_baseline = json.loads(json.dumps(BASELINE))
    dirty_baseline['results']['app/config.py'][0]['secret_value'] = 'AKIA-RAW-CREDENTIAL'
    dirty_baseline['results']['app/config.py'][0]['snippet'] = 'AWS_KEY=AKIA-RAW-CREDENTIAL'

    package = build_handoff_package(dirty_baseline, ASSIGNMENTS, REVIEWER, created_at=NOW)

    exported = json.dumps(package)
    assert 'AKIA-RAW-CREDENTIAL' not in exported
    assert 'secret_value' not in exported
    assert 'snippet' not in exported
    assert verify_package(package) == []


def test_overlapping_scope_and_conflicting_conclusions_are_retained():
    baseline = {
        'version': '1.5.0',
        'plugins_used': [
            {'name': 'AWSKeyDetector'},
            {'name': 'KeywordDetector'},
        ],
        'results': {
            'app/a.py': [
                {
                    'type': 'AWS Access Key',
                    'line_number': 1,
                    'hashed_secret': 'x' * 40,
                    'is_secret': True,
                },
                {
                    'type': 'Secret Keyword',
                    'line_number': 1,
                    'hashed_secret': 'x' * 40,
                    'is_secret': False,
                },
            ],
        },
    }

    package = build_handoff_package(
        baseline,
        ['alice=AWSKeyDetector', 'bob=AWSKeyDetector,KeywordDetector'],
        REVIEWER,
        created_at=NOW,
    )

    conflict_types = {
        (conflict['type'], conflict.get('plugin'))
        for conflict in package['conflicts']
    }
    assert ('overlapping_responsibility', 'AWSKeyDetector') in conflict_types
    assert any(conflict['type'] == 'conflicting_conclusions' for conflict in package['conflicts'])

    aws_finding = next(
        finding
        for finding in package['findings']
        if finding['plugin'] == 'AWSKeyDetector'
    )
    assert aws_finding['assigned_recipient_ids'] == ['alice', 'bob']
    assert aws_finding['responsibility_status'] == 'shared_conflict'
    assert _transfer(package, 'alice')['finding_ids'] == [aws_finding['finding_id']]
    assert set(_transfer(package, 'bob')['finding_ids']) == {
        finding['finding_id'] for finding in package['findings']
    }


def test_sign_revoke_then_history_recovers_signed_reviewer_scope(tmp_path):
    package = build_handoff_package(BASELINE, ASSIGNMENTS, REVIEWER, created_at=NOW)
    alice_transfer = _transfer(package, 'alice')
    expected_finding_ids = list(alice_transfer['finding_ids'])

    receipt = sign_transfer(
        package,
        'alice',
        signer_id='alice-z',
        signed_at=SIGNED_AT,
        note='Alice accepted plugin scope',
    )

    assert receipt['snapshot']['scope']['finding_ids'] == expected_finding_ids
    assert [finding['plugin'] for finding in receipt['snapshot']['findings']] == [
        'AWSKeyDetector',
        'AWSKeyDetector',
        'SlackDetector',
    ]

    # Later changes to the mutable ledger must not alter the signed snapshot.
    package['findings'][0]['conclusion'] = 'later-changed-conclusion'

    revoked_ids = revoke_handoff(
        package,
        actor='baseline-manager',
        reason='Contractor departure handoff revoked',
        revoked_at=REVOKED_AT,
    )

    assert set(revoked_ids) == {
        transfer['transfer_id'] for transfer in package['transfers']
    }
    assert package['status'] == 'revoked'
    assert all(transfer['status'] == 'revoked' for transfer in package['transfers'])
    assert receipt['snapshot']['findings'][0]['conclusion'] != 'later-changed-conclusion'

    history = query_history(package, reviewer_id='contractor-7')
    assert len(history) == 1
    view = history[0]
    assert view['receipt_id'] == receipt['receipt_id']
    assert view['signer_id'] == 'alice-z'
    assert view['current_transfer']['status'] == 'revoked'
    assert view['current_transfer']['revocation_reason'] == (
        'Contractor departure handoff revoked'
    )
    assert view['snapshot']['source_reviewer'] == REVIEWER
    assert {finding['plugin'] for finding in view['findings']} == {
        'AWSKeyDetector',
        'SlackDetector',
    }

    assert len(query_history(package, signer_id='alice-z')) == 1
    assert query_history(package, include_revoked=False) == []

    with pytest.raises(HandoffStateError):
        sign_transfer(package, 'alice', signed_at=REVOKED_AT)

    package_path = tmp_path / 'handoff.json'
    save_package(package_path, package)
    reloaded = load_package(package_path)
    assert reloaded['receipts'][0]['digest'] == receipt['digest']
    assert len(query_history(reloaded, source_reviewer_id='contractor-7')) == 1


def test_extract_signed_receipt_is_compatible_with_baseline_loader():
    package = build_handoff_package(BASELINE, ASSIGNMENTS, REVIEWER, created_at=NOW)
    receipt = sign_transfer(package, 'alice', signer_id='alice-z', signed_at=SIGNED_AT)

    extracted = extract_baseline(package, receipt_id=receipt['receipt_id'])

    assert extracted['plugins_used'] == [
        {'name': 'AWSKeyDetector'},
        {'name': 'SlackDetector'},
    ]
    assert sum(len(entries) for entries in extracted['results'].values()) == 3
    assert all(
        'secret_value' not in entry
        for entries in extracted['results'].values()
        for entry in entries
    )

    loaded = baseline_module.load(extracted, filename='extracted-handoff.json')
    assert len(loaded) == 3
    assert {secret.type for _, secret in loaded} == {'AWS Access Key', 'Slack Token'}


def test_cli_export_sign_revoke_history_and_extract(tmp_path, baseline_file, capsys):
    package_path = tmp_path / 'ledger.json'
    export_result = main([
        'handoff', 'export', str(baseline_file),
        '--assign', 'alice=AWSKeyDetector,SlackDetector',
        '--assign', 'bob=KeywordDetector,PrivateKeyDetector',
        '--source-reviewer', 'contractor-7',
        '--source-reviewer-name', 'Outsourced Reviewer',
        '--output', str(package_path),
    ])
    assert export_result == 0
    export_output = json.loads(capsys.readouterr().out)
    assert export_output['counts'] == {'findings': 6, 'conflicts': 0, 'unclaimed': 1}
    assert package_path.is_file()

    assert main([
        'handoff', 'sign', str(package_path),
        '--recipient', 'alice',
        '--signer', 'alice-z',
        '--note', 'Accepted',
    ]) == 0
    sign_output = json.loads(capsys.readouterr().out)
    assert sign_output['finding_count'] == 3

    assert main([
        'handoff', 'revoke', str(package_path),
        '--actor', 'baseline-manager',
        '--reason', 'Outsourced reviewer departed',
    ]) == 0
    revoke_output = json.loads(capsys.readouterr().out)
    assert revoke_output['status'] == 'revoked'
    assert revoke_output['receipts_preserved'] == 1

    assert main([
        'handoff', 'history', str(package_path),
        '--reviewer', 'contractor-7',
    ]) == 0
    history_output = json.loads(capsys.readouterr().out)
    assert history_output['count'] == 1
    receipt_view = history_output['receipts'][0]
    assert receipt_view['signer_id'] == 'alice-z'
    assert receipt_view['current_transfer']['status'] == 'revoked'
    assert {finding['plugin'] for finding in receipt_view['findings']} == {
        'AWSKeyDetector',
        'SlackDetector',
    }

    assert main([
        'handoff', 'query', str(package_path),
        '--signer', 'alice-z',
    ]) == 0
    assert json.loads(capsys.readouterr().out)['count'] == 1

    extracted_path = tmp_path / 'alice-signed-baseline.json'
    assert main([
        'handoff', 'extract', str(package_path),
        '--receipt-id', receipt_view['receipt_id'],
        '--output', str(extracted_path),
    ]) == 0
    extracted = json.loads(extracted_path.read_text(encoding='utf-8'))
    assert {
        entry['type']
        for entries in extracted['results'].values()
        for entry in entries
    } == {'AWS Access Key', 'Slack Token'}

    assert main(['handoff', 'verify', str(package_path)]) == 0
    assert 'OK' in capsys.readouterr().out

    assert main(['handover', 'verify', str(package_path)]) == 0
    assert 'OK' in capsys.readouterr().out

    assert main(['handoff', 'list', str(package_path), '--json']) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary['counts']['receipts'] == 1
    assert summary['counts']['unclaimed'] == 1
    assert summary['counts']['conflicts'] == 0


def test_cli_rejects_unknown_plugin_scope(tmp_path, baseline_file, capsys):
    output_path = tmp_path / 'invalid.json'
    result = main([
        'handoff', 'export', str(baseline_file),
        '--assign', 'alice=DefinitelyNotAPlugin',
        '--source-reviewer', 'contractor-7',
        '--output', str(output_path),
    ])

    assert result == 2
    assert 'Unknown plugin responsibility scope' in capsys.readouterr().err
    assert not output_path.exists()


def test_assignment_file_supports_reviewer_and_scopes(tmp_path, baseline_file):
    assignment_file = tmp_path / 'assignments.json'
    assignment_file.write_text(json.dumps({
        'source_reviewer': {'id': 'file-reviewer', 'name': 'File Reviewer'},
        'assignments': [
            {'recipient': 'carol', 'name': 'Carol', 'plugins': ['GitHub Token']},
        ],
    }), encoding='utf-8')

    package_path = tmp_path / 'file-package.json'
    result = main([
        'handoff', 'export', str(baseline_file),
        '--assignment-file', str(assignment_file),
        '--output', str(package_path),
    ])

    assert result == 0
    package = load_package(package_path)
    assert package['source_reviewer'] == {'id': 'file-reviewer', 'name': 'File Reviewer'}
    assert package['assignments'][0]['plugins'] == ['GitHubTokenDetector']
    assert _transfer(package, 'carol')['finding_ids'] == []
    assert len(package['unclaimed']) == 6
