from packaging.version import Version

import pip_audit._service as service
from pip_audit._ownership import (
    DependencyGraph,
    OwnershipMap,
    build_responsibility_items,
    group_by_risk,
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


def test_graph_enumerates_paths_from_both_entry_points(asset):
    graph = DependencyGraph.from_pylock([asset('pylock.responsibility.toml')])

    assert graph.roots == frozenset({'entry-a', 'entry-b'})
    paths = graph.paths_to('shared-risk')
    assert [path.nodes for path in paths] == [
        ('entry-a', 'middle-a', 'shared-risk'),
        ('entry-b', 'shared-risk'),
    ]
    assert graph.roots_for('shared-risk') == frozenset({'entry-a', 'entry-b'})


def test_graph_reflects_an_entry_point_exit(asset):
    graph = DependencyGraph.from_pylock([asset('pylock.responsibility-exit.toml')])

    assert graph.roots == frozenset({'entry-a'})
    assert [path.nodes for path in graph.paths_to('shared-risk')] == [
        ('entry-a', 'middle-a', 'shared-risk')
    ]


def test_shared_risk_creates_independent_items_per_owner(asset, tmp_path):
    ownership_file = tmp_path / 'owners.json'
    ownership_file.write_text('{"entry-a": "team-a", "entry-b": "team-b"}')
    graph = DependencyGraph.from_pylock([asset('pylock.responsibility.toml')])
    ownership = OwnershipMap.from_file(ownership_file)

    items = build_responsibility_items(_vulnerable_result(), graph, ownership)

    assert len(items) == 2
    assert {item.owner for item in items} == {'team-a', 'team-b'}
    assert {item.item_fingerprint for item in items} != {item.path_fingerprint for item in items}
    assert len({item.risk_fingerprint for item in items}) == 1
    grouped = group_by_risk(items)
    assert len(grouped) == 1
    risk_items = next(iter(grouped.values()))
    assert {item.root for item in risk_items} == {'entry-a', 'entry-b'}


def test_fingerprints_are_stable_across_independent_builds(asset, tmp_path):
    ownership_file = tmp_path / 'owners.json'
    ownership_file.write_text('{"entry-a": "team-a", "entry-b": "team-b"}')
    graph = DependencyGraph.from_pylock([asset('pylock.responsibility.toml')])
    ownership = OwnershipMap.from_file(ownership_file)

    first = build_responsibility_items(_vulnerable_result(), graph, ownership)
    second = build_responsibility_items(_vulnerable_result(), graph, ownership)

    assert [item.item_fingerprint for item in first] == [
        item.item_fingerprint for item in second
    ]
