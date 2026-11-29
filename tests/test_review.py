import Evtx.review as review
from Evtx.review import ReviewRecord, review_pair, route_approval_receipt


SHARED_TEMPLATE = (
    "<Event><System><EventID>[Normal Substitution(index=0, type=8)]</EventID>"
    "<Provider Name='[Normal Substitution(index=1, type=1)]'/>"
    "</System></Event>\n"
)


def make_record(record_id, template_id, event_id, provider, declarations=None):
    return ReviewRecord(
        record_id=record_id,
        template_id=template_id,
        template=SHARED_TEMPLATE,
        substitutions=(
            ("UnsignedDwordTypeNode", str(event_id)),
            ("WstringTypeNode", provider),
        ),
        declarations=review.canonical_declarations(declarations or {}),
    )


def test_reindexed_identical_record_allows_id_only_differences():
    old = make_record(100, 10, 4624, "Security", {"review": "approved", "record_id": 100})
    new = make_record(200, 20, 4624, "Security", {"review": "approved", "record_id": 200})

    result = review_pair(old, new)

    assert result.status == "id_remapped"
    assert not result.requires_review
    assert result.transferable_record_id == 200
    assert {difference.field: difference.kind for difference in result.differences} == {
        "template_id": "id_only",
        "declaration.record_id": "id_only",
    }


def test_changed_substitution_requires_review():
    old = make_record(100, 10, 4624, "Security")
    preserved = make_record(200, 20, 4624, "Security")
    changed = make_record(201, 20, 4625, "Security")

    preserved_result = review_pair(old, preserved)
    changed_result = review_pair(old, changed)

    assert not preserved_result.requires_review
    assert changed_result.requires_review
    assert changed_result.transferable_record_id is None
    assert [difference.field for difference in changed_result.differences if difference.kind == "semantic"] == [
        "substitution[0]"
    ]


def test_non_identifier_declaration_change_requires_review():
    old = make_record(100, 10, 4624, "Security", {"review": "approved", "record_id": 100})
    new = make_record(200, 20, 4624, "Security", {"review": "rejected", "record_id": 200})

    result = review_pair(old, new)

    assert result.requires_review
    assert result.transferable_record_id is None
    assert any(
        difference.field == "declaration.review" and difference.kind == "semantic"
        for difference in result.differences
    )


def test_approval_receipt_only_routes_to_semantically_matching_record():
    source = make_record(100, 10, 4624, "Security", {"review": "approved"})
    matching = make_record(200, 20, 4624, "Security", {"review": "approved"})
    changed = make_record(201, 20, 4625, "Security", {"review": "approved"})

    assert route_approval_receipt(source, [matching, changed]) == 200
    duplicate = make_record(202, 20, 4624, "Security", {"review": "approved"})
    assert route_approval_receipt(source, [matching, duplicate]) is None


def test_nested_declaration_id_only_change_is_provable():
    old = make_record(100, 10, 4624, "Security", {"approval": {"receipt_id": 7, "state": "accepted"}})
    new = make_record(200, 20, 4624, "Security", {"approval": {"receipt_id": 8, "state": "accepted"}})

    result = review_pair(old, new)

    assert not result.requires_review
    assert result.status == "id_remapped"
    assert [difference.field for difference in result.differences] == [
        "template_id",
        "declaration.approval.receipt_id",
    ]


def test_review_record_builds_from_real_evtx_record(system):
    import Evtx.Evtx as evtx

    file_header = evtx.FileHeader(system, 0)
    record = next(next(file_header.chunks()).records())

    review_record = ReviewRecord.from_evtx_record(record, {"review": "approved"})

    assert review_record.record_id == record.record_num()
    assert review_record.template
    assert review_record.substitutions
    assert review_record.declarations == (("review", "approved"),)
    assert review_pair(review_record, review_record).status == "identical"
