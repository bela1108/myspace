import json
import os

import stix2
from stix2.datastore import CompositeDataSource, _relationship_refs
from stix2.datastore.filters import Filter, FilterSet


TEAM_A = "identity--11111111-1111-4111-8111-111111111111"
TEAM_B = "identity--22222222-2222-4222-8222-222222222222"
TARGET = "malware--33333333-3333-4333-8333-333333333333"
REL_A = "relationship--44444444-4444-4444-8444-444444444444"
REL_B = "relationship--55555555-5555-4555-8555-555555555555"


def _team_objects(created_by_a=None):
    """Build two teams which share one target and one relationship each.

    When created_by_a is given, all Team A objects are stamped with that
    creator so object-level visibility filters can be exercised.
    """
    a_kwargs = {}
    b_kwargs = {}
    target_kwargs = {}
    rel_a_kwargs = {}
    if created_by_a is not None:
        a_kwargs["created_by_ref"] = created_by_a
        target_kwargs["created_by_ref"] = created_by_a
        rel_a_kwargs["created_by_ref"] = created_by_a
        b_kwargs["created_by_ref"] = TEAM_B

    return [
        stix2.v21.Identity(
            id=TEAM_A, name="Team A", identity_class="organization",
            **a_kwargs,
        ),
        stix2.v21.Identity(
            id=TEAM_B, name="Team B", identity_class="organization",
            **b_kwargs,
        ),
        stix2.v21.Malware(
            id=TARGET, name="shared target", is_family=False,
            **target_kwargs,
        ),
        stix2.v21.Relationship(
            id=REL_A, relationship_type="targets",
            source_ref=TEAM_A, target_ref=TARGET, **rel_a_kwargs,
        ),
        stix2.v21.Relationship(
            id=REL_B, relationship_type="uses",
            source_ref=TEAM_B, target_ref=TARGET,
            **b_kwargs,
        ),
    ]


def test_relationship_policy_separates_scopes_on_one_store():
    store = stix2.MemoryStore(_team_objects())

    view_a = stix2.MemorySource(
        stix_data=store._data, _store=True,
        relationship_filters=Filter("id", "=", REL_A),
    )
    view_b = stix2.MemorySource(
        stix_data=store._data, _store=True,
        relationship_filters=Filter("id", "=", REL_B),
    )

    assert [rel.id for rel in view_a.relationships(TARGET)] == [REL_A]
    assert [rel.id for rel in view_b.relationships(TARGET)] == [REL_B]
    assert [obj.id for obj in view_a.related_to(TARGET)] == [TEAM_A]
    assert [obj.id for obj in view_b.related_to(TARGET)] == [TEAM_B]


def test_archive_keeps_relationships_hidden_by_read_policy(tmp_path):
    store = stix2.MemoryStore(
        _team_objects(),
        relationship_filters=Filter("id", "=", REL_A),
    )

    # The consumer-facing view only exposes Team A's edge...
    assert [rel.id for rel in store.relationships(TARGET)] == [REL_A]

    # ...but archival serialization retains the complete original set.
    archive = store.save_to_file(str(tmp_path / "archive.json"))
    with open(archive) as f:
        bundle = json.load(f)

    archived_ids = {obj["id"] for obj in bundle["objects"]}
    assert {TEAM_A, TEAM_B, TARGET, REL_A, REL_B} <= archived_ids


def test_missing_endpoint_is_skipped_then_resolved_when_added_later():
    missing = "malware--77777777-7777-4777-8777-777777777777"
    a = stix2.v21.Identity(
        id=TEAM_A, name="Team A", identity_class="organization",
    )
    dangling = stix2.v21.Relationship(
        id="relationship--66666666-6666-4666-8666-666666666666",
        relationship_type="targets", source_ref=TEAM_A, target_ref=missing,
    )
    store = stix2.MemoryStore([a, dangling])

    # The relationship exists, but its endpoint is not in the store yet.
    assert [rel.id for rel in store.relationships(TEAM_A)] == [dangling.id]
    # related_to(A) has no returnable endpoint; no exception is raised.
    assert store.related_to(TEAM_A) == []

    late = stix2.v21.Malware(id=missing, name="late", is_family=False)
    store.add(late)

    assert [obj.id for obj in store.related_to(TEAM_A)] == [missing]


def test_versioned_endpoint_resolves_to_latest_version(tmp_path):
    created = "2020-01-01T00:00:00.000Z"
    malware_id = "malware--88888888-8888-4888-8888-888888888888"

    a = stix2.v21.Identity(
        id=TEAM_A, name="Team A", identity_class="organization",
    )
    v1 = stix2.v21.Malware(
        id=malware_id, name="v1", is_family=False,
        created=created, modified="2020-01-01T00:00:00.000Z",
    )
    v2 = stix2.v21.Malware(
        id=malware_id, name="v2", is_family=False,
        created=created, modified="2020-06-01T00:00:00.000Z",
    )
    rel = stix2.v21.Relationship(
        id="relationship--99999999-9999-4999-8999-999999999999",
        relationship_type="targets", source_ref=TEAM_A, target_ref=malware_id,
    )
    store = stix2.MemoryStore([a, v1, v2, rel])

    related = store.related_to(TEAM_A)
    assert len(related) == 1
    assert related[0].name == "v2"

    # Archiving still preserves both revisions.
    archive = store.save_to_file(str(tmp_path / "archive.json"))
    with open(archive) as f:
        bundle = json.load(f)
    revisions = {
        obj.get("modified")
        for obj in bundle["objects"]
        if obj["id"] == malware_id
    }
    assert len(revisions) == 2


def test_versioned_relationship_is_collapsed_to_latest():
    created = "2020-01-01T00:00:00.000Z"
    a = stix2.v21.Identity(
        id=TEAM_A, name="Team A", identity_class="organization",
    )
    target = stix2.v21.Malware(id=TARGET, name="t", is_family=False)
    rel_id = "relationship--aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

    old = stix2.v21.Relationship(
        id=rel_id, relationship_type="targets",
        source_ref=TEAM_A, target_ref=TARGET,
        created=created, modified="2020-01-01T00:00:00.000Z",
    )
    new = stix2.v21.Relationship(
        id=rel_id, relationship_type="indicates",
        source_ref=TEAM_A, target_ref=TARGET,
        created=created, modified="2021-01-01T00:00:00.000Z",
    )
    store = stix2.MemoryStore([a, target, old, new])

    rels = store.relationships(TEAM_A)
    assert len(rels) == 1
    assert rels[0].relationship_type == "indicates"


def test_multi_valued_relationship_refs_are_normalized():
    assert list(
        _relationship_refs([TEAM_B, [TARGET], None]),
    ) == [TEAM_B, TARGET]


def test_existing_filters_compose_with_relationship_policy():
    # Object visibility is expressed through ordinary filters; edge
    # eligibility is expressed separately through the relationship policy.
    store = stix2.MemoryStore(_team_objects(created_by_a=TEAM_A))
    view = stix2.MemorySource(
        stix_data=store._data, _store=True,
        filters=Filter("created_by_ref", "=", TEAM_A),
        relationship_filters=Filter("id", "=", REL_A),
    )

    assert [rel.id for rel in view.relationships(TARGET)] == [REL_A]
    assert [obj.id for obj in view.related_to(TARGET)] == [TEAM_A]

    # Per-call object filters are AND'ed with attached object filters, and
    # still never receive the relationship policy.
    assert view.related_to(
        TARGET, filters=Filter("type", "=", "malware"),
    ) == []

    # A per-call relationship policy composes with the attached one.
    assert view.relationships(
        TARGET, relationship_filters=Filter("id", "=", REL_B),
    ) == []


def test_file_system_store_policy_and_complete_archive(tmp_path):
    stix_dir = tmp_path / "archive"
    stix_dir.mkdir()
    store = stix2.FileSystemStore(str(stix_dir))
    store.add(_team_objects())

    view_a = stix2.FileSystemSource(
        str(stix_dir), relationship_filters=Filter("id", "=", REL_A),
    )
    view_b = stix2.FileSystemSource(
        str(stix_dir), relationship_filters=Filter("id", "=", REL_B),
    )

    assert [rel.id for rel in view_a.relationships(TARGET)] == [REL_A]
    assert [rel.id for rel in view_b.relationships(TARGET)] == [REL_B]
    assert [obj.id for obj in view_a.related_to(TARGET)] == [TEAM_A]
    assert [obj.id for obj in view_b.related_to(TARGET)] == [TEAM_B]

    archived_ids = set()
    for root, _, files in os.walk(str(stix_dir)):
        for filename in files:
            if filename.endswith(".json"):
                with open(os.path.join(root, filename)) as f:
                    archived_ids.add(json.load(f)["id"])

    assert {TEAM_A, TEAM_B, TARGET, REL_A, REL_B} <= archived_ids


def test_composite_and_environment_propagate_relationship_policy():
    store = stix2.MemoryStore(_team_objects())

    composite = CompositeDataSource()
    composite.add_data_source(store.source)
    composite.relationship_filters.add(Filter("id", "=", REL_A))

    assert [rel.id for rel in composite.relationships(TARGET)] == [REL_A]
    assert [obj.id for obj in composite.related_to(TARGET)] == [TEAM_A]

    env = stix2.Environment(store=store)
    env.source.filters.add(FilterSet([Filter("id", "in", [REL_A, REL_B])]))
    env.source.relationship_filters.add(Filter("id", "=", REL_A))

    assert [rel.id for rel in env.relationships(TARGET)] == [REL_A]


def test_attached_policy_is_not_applied_to_endpoint_objects():
    store = stix2.MemoryStore(_team_objects())
    view = stix2.MemorySource(
        stix_data=store._data, _store=True,
        relationship_filters=Filter("id", "=", REL_A),
    )

    # The relationship policy would match nothing among endpoint objects,
    # but related_to still resolves Team A.
    assert view.relationships(TARGET) != []
    assert [obj.id for obj in view.related_to(TARGET)] == [TEAM_A]
