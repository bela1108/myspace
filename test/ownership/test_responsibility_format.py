import json
from packaging.version import Version

import pip_audit._service as service
from pip_audit._format import ResponsibilityFormat
from pip_audit._ownership import DependencyGraph, OwnershipMap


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


def test_responsibility_sheet_groups_shared_risk_with_independent_items(asset, tmp_path):
    ownership_file = tmp_path / 'owners.json'
    ownership_file.write_text('{"entry-a": "team-a", "entry-b": "team-b"}')
    graph = DependencyGraph.from_pylock([asset('pylock.responsibility.toml')])
    ownership = OwnershipMap.from_file(ownership_file)
    formatter = ResponsibilityFormat(graph, ownership)

    sheet = json.loads(formatter.format(_vulnerable_result(), []))

    assert sheet['schema'] == 'pip-audit-responsibility/v1'
    assert len(sheet['risks']) == 1
    risk = sheet['risks'][0]
    assert risk['affected_owners'] == ['team-a', 'team-b']
    assert risk['affected_roots'] == ['entry-a', 'entry-b']
    assert len(sheet['items']) == 2
    assert {item['owner'] for item in sheet['items']} == {'team-a', 'team-b'}
    assert {item['risk_fingerprint'] for item in sheet['items']} == {risk['risk_fingerprint']}
