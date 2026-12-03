"""Demonstrate an explicit Relationship read policy for local STIX storage.

Two investigation groups share one in-memory object store.  Each group gets
its own MemorySource view over the same underlying data, with a
relationship_filters allow-list.  The archive written afterwards still
contains every object and Relationship.

Run with:

    python examples/relationship_policy_example.py
"""

import json
import tempfile

import stix2


TEAM_A = "identity--11111111-1111-4111-8111-111111111111"
TEAM_B = "identity--22222222-2222-4222-8222-222222222222"
TARGET = "malware--33333333-3333-4333-8333-333333333333"
RELATIONSHIP_A = "relationship--44444444-4444-4444-8444-444444444444"
RELATIONSHIP_B = "relationship--55555555-5555-4555-8555-555555555555"


def build_store():
    team_a = stix2.v21.Identity(
        id=TEAM_A, name="Investigation Group A",
        identity_class="organization",
    )
    team_b = stix2.v21.Identity(
        id=TEAM_B, name="Investigation Group B",
        identity_class="organization",
    )
    target = stix2.v21.Malware(id=TARGET, name="Shared Malware", is_family=False)

    rel_a = stix2.v21.Relationship(
        id=RELATIONSHIP_A, relationship_type="targets",
        source_ref=TEAM_A, target_ref=TARGET,
    )
    rel_b = stix2.v21.Relationship(
        id=RELATIONSHIP_B, relationship_type="uses",
        source_ref=TEAM_B, target_ref=TARGET,
    )

    return stix2.MemoryStore([team_a, team_b, target, rel_a, rel_b])


def view_for(store, relationship_id):
    """Create an independent read view over the shared in-memory data."""
    return stix2.MemorySource(
        stix_data=store._data,
        _store=True,
        relationship_filters=stix2.Filter("id", "=", relationship_id),
    )


def main():
    store = build_store()

    group_a = view_for(store, RELATIONSHIP_A)
    group_b = view_for(store, RELATIONSHIP_B)

    for name, view in (("Group A", group_a), ("Group B", group_b)):
        rels = view.relationships(TARGET)
        related = view.related_to(TARGET)
        print(
            "{} sees relationships {} and related objects {}".format(
                name,
                [rel.id for rel in rels],
                [obj.name for obj in related],
            ),
        )

    archive_path = tempfile.mkdtemp() + "/complete-archive.json"
    archive = store.save_to_file(archive_path)
    with open(archive) as f:
        bundle = json.load(f)

    print(
        "Archive {} retains {} objects, including both relationships: {}".format(
            archive,
            len(bundle["objects"]),
            sorted(
                obj["id"] for obj in bundle["objects"]
                if obj["type"] == "relationship"
            ),
        ),
    )


if __name__ == "__main__":
    main()
