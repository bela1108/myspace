import json

import pytest

from stix2 import MemoryStore
from stix2.sharing import (
    PUBLIC, RESTRICTED, Justification, SharingClosure, export_bundle,
    filter_exportable, load_justifications, paginate,
)
from stix2.v21 import Malware, Relationship


def _malware(name):
    return Malware(name=name, is_family=False)


def _relationship(source, target):
    return Relationship(
        source_ref=source.id,
        relationship_type="related-to",
        target_ref=target.id,
    )


@pytest.fixture
def graph():
    """Synthetic exchange graph shared by several parties.

    - r_ab, r_bc, r_ca: a cycle of public justifications that only
      support each other, so none of them is grounded.
    - r_ad: a shortcut edge whose only justification is restricted.
    - r_bd: an edge with a restricted justification *and* an
      independent public justification.
    - r_cd: a public justification chained through r_bd.
    - r_da: an edge with no recorded justification (default policy).
    - r_ac: a public justification inferred through the restricted
      shortcut r_ad, so exporting it would expose that inference path.
    """
    nodes = {
        name: _malware("malware-" + name) for name in "abcd"
    }
    edges = {
        edge_id: _relationship(nodes[edge_id[0]], nodes[edge_id[1]])
        for edge_id in ("ab", "bc", "ca", "ad", "bd", "cd", "da", "ac")
    }
    rel_ids = {key: edge.id for key, edge in edges.items()}
    justifications = [
        Justification(
            rel_ids["ab"], PUBLIC, [rel_ids["bc"]], "vendor graph inference",
        ),
        Justification(
            rel_ids["bc"], PUBLIC, [rel_ids["ca"]], "vendor graph inference",
        ),
        Justification(
            rel_ids["ca"], PUBLIC, [rel_ids["ab"]], "vendor graph inference",
        ),
        Justification(
            rel_ids["ad"], RESTRICTED, summary="internal honeypot observation",
        ),
        Justification(
            rel_ids["bd"], RESTRICTED, summary="internal sandbox detonation",
        ),
        Justification(
            rel_ids["bd"], PUBLIC, summary="public report ACME-2026-114",
        ),
        Justification(
            rel_ids["cd"], PUBLIC, [rel_ids["bd"]],
            "public expansion of ACME-2026-114",
        ),
        Justification(
            rel_ids["ac"], PUBLIC, [rel_ids["ad"]], "analyst triangulation",
        ),
    ]
    return nodes, edges, rel_ids, justifications


@pytest.fixture
def closure(graph):
    return SharingClosure(graph[3])


def test_edge_with_independent_public_justification_is_shareable(
    closure, graph,
):
    rel_ids = graph[2]
    assert closure.is_shareable(rel_ids["bd"])
    decision = closure.explain(rel_ids["bd"])
    assert decision.shareable
    assert "public report ACME-2026-114" in decision.reason


def test_transitive_closure_through_public_chain(closure, graph):
    rel_ids = graph[2]
    assert closure.is_shareable(rel_ids["cd"])
    decision = closure.explain(rel_ids["cd"])
    assert decision.shareable
    assert rel_ids["bd"] in decision.reason


def test_ungrounded_cycle_stays_internal(closure, graph):
    rel_ids = graph[2]
    for key in ("ab", "bc", "ca"):
        assert not closure.is_shareable(rel_ids[key])
    decision = closure.explain(rel_ids["ab"])
    assert not decision.shareable
    assert "non-shareable" in decision.reason
    assert rel_ids["bc"] in decision.reason


def test_restricted_only_shortcut_stays_internal(closure, graph):
    rel_ids = graph[2]
    assert not closure.is_shareable(rel_ids["ad"])
    decision = closure.explain(rel_ids["ad"])
    assert not decision.shareable
    assert "restricted" in decision.reason


def test_public_path_through_restricted_upstream_stays_internal(
    closure, graph,
):
    rel_ids = graph[2]
    assert not closure.is_shareable(rel_ids["ac"])
    decision = closure.explain(rel_ids["ac"])
    assert not decision.shareable
    assert rel_ids["ad"] in decision.reason


def test_unjustified_relationship_uses_default_policy(graph):
    rel_ids = graph[2]
    justifications = graph[3]

    restrictive = SharingClosure(justifications)
    assert not restrictive.is_shareable(rel_ids["da"])
    decision = restrictive.explain(rel_ids["da"])
    assert "default policy 'restricted'" in decision.reason

    permissive = SharingClosure(
        justifications, default_classification=PUBLIC,
    )
    assert permissive.is_shareable(rel_ids["da"])
    decision = permissive.explain(rel_ids["da"])
    assert decision.shareable
    assert "default policy 'public'" in decision.reason


def test_grounded_cycle_becomes_shareable():
    justifications = [
        Justification("rel-1", PUBLIC, ["rel-2"], "seeded by rel-2"),
        Justification("rel-2", PUBLIC, ["rel-1"], "seeded by rel-1"),
        Justification("rel-2", PUBLIC, summary="public sighting"),
    ]
    closure = SharingClosure(justifications)
    assert closure.is_shareable("rel-1")
    assert closure.is_shareable("rel-2")


def test_paginate_splits_into_pages():
    pages = list(paginate(range(8), 3))
    assert pages == [[0, 1, 2], [3, 4, 5], [6, 7]]
    with pytest.raises(ValueError):
        list(paginate([], 0))


def test_load_justifications_from_paginated_source(graph):
    justifications = graph[3]
    calls = []

    def fetch_page(offset, limit):
        calls.append((offset, limit))
        return justifications[offset:offset + limit]

    loaded = load_justifications(fetch_page, page_size=3)
    assert loaded == justifications
    assert calls == [(0, 3), (3, 3), (6, 3)]


def test_closure_from_paginated_source_matches_direct(graph):
    justifications = graph[3]

    def fetch_page(offset, limit):
        return justifications[offset:offset + limit]

    paged = SharingClosure.from_source(fetch_page, page_size=2)
    direct = SharingClosure(justifications)
    assert paged.shareable_ids == direct.shareable_ids


def test_summary_covers_every_justified_relationship(closure, graph):
    rel_ids = graph[2]
    summary = closure.summary()
    assert set(summary) == {
        rel_ids[key] for key in ("ab", "bc", "ca", "ad", "bd", "cd", "ac")
    }
    shareable = {
        rel_id for rel_id, decision in summary.items() if decision.shareable
    }
    assert shareable == {rel_ids["bd"], rel_ids["cd"]}


def test_filter_exportable_keeps_endpoints_and_public_edges(closure, graph):
    nodes, edges, rel_ids, _ = graph
    objects = list(nodes.values()) + list(edges.values())
    exportable = filter_exportable(objects, closure)
    exportable_ids = {obj.id for obj in exportable}

    assert {node.id for node in nodes.values()} <= exportable_ids
    kept_edges = exportable_ids & {edge.id for edge in edges.values()}
    assert kept_edges == {rel_ids["bd"], rel_ids["cd"]}


def test_export_bundle_strips_shortcut_keeps_publicly_supported_edges(
    closure, graph,
):
    nodes, edges, rel_ids, _ = graph
    store = MemoryStore()
    store.add(list(nodes.values()) + list(edges.values()))

    bundle = export_bundle(store.query(), closure)
    parsed = json.loads(bundle.serialize())
    exported_ids = {obj["id"] for obj in parsed["objects"]}

    assert rel_ids["ad"] not in exported_ids
    assert rel_ids["ac"] not in exported_ids
    assert rel_ids["da"] not in exported_ids
    assert {rel_ids["ab"], rel_ids["bc"], rel_ids["ca"]}.isdisjoint(
        exported_ids,
    )
    assert {rel_ids["bd"], rel_ids["cd"]} <= exported_ids
    assert {node.id for node in nodes.values()} <= exported_ids
