from packaging.version import Version

import pip_audit._service as service
from pip_audit._ownership import DependencyGraph, OwnershipMap, build_responsibility_items


def test_default_owner_covers_unmapped_entry_point(asset, tmp_path):
    ownership_file = tmp_path / 'owners.toml'
    ownership_file.write_text('[owners]\nentry-a = "team-a"\n')
    graph = DependencyGraph.from_pylock([asset('pylock.responsibility.toml')])
    ownership = OwnershipMap.from_file(ownership_file, default_owner='security-triage')

    result = {
        service.ResolvedDependency(name='shared-risk', version=Version('0.9.0')): [
            service.VulnerabilityResult(
                id='VULN-SHARED-1',
                description='shared risk package is vulnerable',
                fix_versions=[Version('1.0.0')],
                aliases=set(),
            )
        ]
    }

    items = build_responsibility_items(result, graph, ownership)
    assert {item.owner for item in items} == {'team-a', 'security-triage'}


def test_clean_audit_produces_no_items(asset, tmp_path):
    ownership_file = tmp_path / 'owners.json'
    ownership_file.write_text('{"entry-a": "team-a", "entry-b": "team-b"}')
    graph = DependencyGraph.from_pylock([asset('pylock.responsibility.toml')])
    ownership = OwnershipMap.from_file(ownership_file)

    assert build_responsibility_items({}, graph, ownership) == []
