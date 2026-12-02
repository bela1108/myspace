"""Joint-review namespace contract demo.

Two parties jointly review STIX content.  Both use an extension named
"x-source-review-ext" carrying a field governed by the review label
"来源等级" -- but party A means a fact level while party B means a personal
score.  The demo:

1. registers one namespace contract per party,
2. registers the same-named extension separately under each namespace,
3. parses each party's object under its own contract,
4. detects the cross-source semantic conflict and blocks the merge of
   the managed field (and only that field),
5. applies the approved mapping for the conflicting label, and
6. serializes the result, preserving each object's registration identity.

Run with:  python examples/joint_review_demo.py
"""

import collections
import json

from stix2.base import _Extension
from stix2.exceptions import NamespaceConflictError
from stix2.jointreview import (
    JointReviewSession, NamespaceContract, find_semantic_conflicts,
    parse_reviewed, register_contract, serialize_reviewed,
)
from stix2.properties import StringProperty

SOURCE_LABEL = "来源等级"
EXT_TYPE = "x-source-review-ext"


def make_extension_class(class_name, extra_prop):
    return type(
        class_name, (_Extension,), {
            "_type": EXT_TYPE,
            "_properties": collections.OrderedDict([
                ("source_level", StringProperty()),
                (extra_prop, StringProperty()),
            ]),
        },
    )


def make_sco(source_level, extra_prop, extra_value):
    return {
        "type": "ipv4-addr",
        "spec_version": "2.1",
        "value": "10.0.0.1",
        "extensions": {
            EXT_TYPE: {
                "source_level": source_level,
                extra_prop: extra_value,
            },
        },
    }


def main():
    # 1. One namespace contract per party.  The shared label keeps its
    #    original full name in both contracts.
    contract_a = NamespaceContract("party-a", managed_fields=["source_level"])
    contract_a.declare_label(SOURCE_LABEL, "fact-level", field="source_level")
    contract_b = NamespaceContract("party-b", managed_fields=["source_level"])
    contract_b.declare_label(SOURCE_LABEL, "personal-score", field="source_level")
    register_contract(contract_a)
    register_contract(contract_b)

    # 2. Two same-named extensions, registered separately per namespace.
    contract_a.register_extension(EXT_TYPE, make_extension_class("PartyASourceReviewExt", "note"))
    contract_b.register_extension(EXT_TYPE, make_extension_class("PartyBSourceReviewExt", "reviewer"))

    # 3. Each party's object is parsed under its own contract.
    reviewed_a = parse_reviewed(make_sco("high", "note", "verified fact"), "party-a")
    reviewed_b = parse_reviewed(make_sco("7", "reviewer", "analyst-42"), "party-b")
    print("Parsed registrations:")
    for reviewed in (reviewed_a, reviewed_b):
        for record in reviewed.registrations:
            print("  ", record)

    # 4. The cross-source semantic conflict is found, and merging the
    #    managed field is blocked until a mapping is approved.
    session = JointReviewSession(contract_a, contract_b)
    for conflict in find_semantic_conflicts(contract_a, contract_b):
        print("Conflict on label %r: %s" % (conflict.label, conflict.meanings))
    try:
        session.merge(reviewed_a.review_fields(), reviewed_b.review_fields())
    except NamespaceConflictError as exc:
        print("Merge blocked:", exc)
        print("Partial merge (unmanaged fields only):", exc.partial)

    # 5. Apply the approved mapping for the conflicting label.
    session.approve_mapping(
        SOURCE_LABEL,
        rule="keep both values, keyed by namespace",
        resolver=lambda current, incoming: {
            "party-a": current,
            "party-b": incoming,
        },
        approved_by="review-board",
    )
    merged = session.merge(
        reviewed_a.review_fields(), reviewed_b.review_fields(),
    )
    print("Merged after approval:", merged)

    # 6. Final output preserves each object's registration identity.
    output = {
        "reviewed": [
            json.loads(serialize_reviewed(reviewed_a)),
            json.loads(serialize_reviewed(reviewed_b)),
        ],
        "merged": merged,
    }
    print(json.dumps(output, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()

