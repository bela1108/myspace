import json

import pretend  # type: ignore
from packaging.version import Version

import pip_audit._cli
import pip_audit._service as service


def _run_cli(monkeypatch, capsys, argv):
    parser = pip_audit._cli._parser()
    monkeypatch.setattr(pip_audit._cli, '_parse_args', lambda *a: parser.parse_args(argv))

    vulnerable = service.ResolvedDependency(name='shared-risk', version=Version('0.9.0'))
    result = [
        (
            vulnerable,
            [
                service.VulnerabilityResult(
                    id='VULN-SHARED-1',
                    description='shared risk package is vulnerable',
                    fix_versions=[Version('1.0.0')],
                    aliases=set(),
                )
            ],
        )
    ]
    auditor = pretend.stub(audit=lambda source: iter(result))
    monkeypatch.setattr(pip_audit._cli, 'Auditor', lambda *a, **kw: auditor)

    try:
        pip_audit._cli.audit()
    except SystemExit as exit_error:
        return exit_error.code, capsys.readouterr()
    return 0, capsys.readouterr()


def test_cli_responsibility_sheet_and_ledger_reconciliation(monkeypatch, capsys, asset, tmp_path):
    ownership_file = tmp_path / 'owners.json'
    ownership_file.write_text('{"entry-a": "team-a", "entry-b": "team-b"}')
    ledger = tmp_path / 'ledger.json'
    base_args = [
        '-f',
        'responsibility',
        '--ownership',
        str(ownership_file),
        '--ledger',
        str(ledger),
    ]

    initial_args = [
        *base_args,
        '--lockfile',
        str(asset('pylock.responsibility.toml')),
    ]
    code, captured = _run_cli(monkeypatch, capsys, initial_args)
    assert code == 1
    sheet = json.loads(captured.out)
    assert len(sheet['items']) == 2
    assert len(sheet['acceptance']['pending_item_fingerprints']) == 2

    team_b_item = next(item for item in sheet['items'] if item['owner'] == 'team-b')
    sign_args = [
        *initial_args,
        '--sign-off',
        team_b_item['item_fingerprint'],
        '--signer',
        'team-b-oncall',
    ]
    code, captured = _run_cli(monkeypatch, capsys, sign_args)
    assert code == 1
    saved = json.loads(ledger.read_text())
    assert len(saved['records']) == 2

    exit_args = [
        *base_args,
        '--lockfile',
        str(asset('pylock.responsibility-exit.toml')),
    ]
    code, captured = _run_cli(monkeypatch, capsys, exit_args)
    assert code == 1
    final_sheet = json.loads(captured.out)
    assert len(final_sheet['items']) == 1
    assert final_sheet['items'][0]['owner'] == 'team-a'
    assert len(final_sheet['acceptance']['pending_item_fingerprints']) == 1

    final_ledger = json.loads(ledger.read_text())
    historical = [record for record in final_ledger['records'] if not record['current']]
    assert len(historical) == 1
    assert historical[0]['owner'] == 'team-b'
    assert historical[0]['item_fingerprint'] == team_b_item['item_fingerprint']
