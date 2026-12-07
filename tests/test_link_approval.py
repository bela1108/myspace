from bleach.link_approval import (
    ADDED,
    MODIFIED,
    PENDING,
    REMOVED,
    UNCHANGED,
    LinkSemantic,
    compare_links,
    extract_link_semantics,
)
from bleach.linkifier import Linker


APPROVED = (
    'Read the <a href="https://example.com/policy">Policy '
    "<strong>details</strong></a> before submitting."
)


def test_bold_formatting_keeps_approved_link_semantics():
    candidate = (
        '<strong>Read the</strong> <a href="https://example.com/policy">'
        "<em>Policy\n details</em></a> before submitting."
    )

    comparison = compare_links(APPROVED, candidate, callbacks=[])

    assert comparison.status == UNCHANGED
    assert comparison.is_unchanged is True
    assert comparison.changes == ()


def test_same_label_going_to_another_domain_requires_approval():
    candidate = APPROVED.replace(
        '"https://example.com/policy"', '"https://demo.example/policy"'
    )

    comparison = compare_links(APPROVED, candidate, callbacks=[])

    assert comparison.status == MODIFIED
    assert len(comparison.changes) == 1
    change = comparison.changes[0]
    assert change.status == MODIFIED
    assert change.label == "Policy details"
    assert change.old.href == "https://example.com/policy"
    assert change.new.href == "https://demo.example/policy"


def test_splitting_one_link_into_two_returns_approval_entries():
    candidate = (
        'Read the <a href="https://example.com/policy">Policy</a> '
        '<a href="https://example.com/details">details</a> before submitting.'
    )

    comparison = compare_links(APPROVED, candidate, callbacks=[])

    assert comparison.status == MODIFIED
    assert [change.status for change in comparison.changes] == [
        REMOVED,
        ADDED,
        ADDED,
    ]
    assert comparison.changes[0].old == LinkSemantic(
        text="Policy details",
        href="https://example.com/policy",
        index=0,
        origin="existing",
    )
    assert comparison.changes[1].new == LinkSemantic(
        text="Policy",
        href="https://example.com/policy",
        index=0,
        origin="existing",
    )
    assert comparison.changes[2].new == LinkSemantic(
        text="details",
        href="https://example.com/details",
        index=1,
        origin="existing",
    )


def test_generated_and_existing_anchors_are_extracted_together():
    html = (
        "See http://generated.com and "
        '<a href="https://existing.example/path"><b>Existing</b> link</a>.'
    )

    links = extract_link_semantics(html, callbacks=[])

    assert links == (
        LinkSemantic(
            text="http://generated.com",
            href="http://generated.com",
            index=0,
            origin="generated",
        ),
        LinkSemantic(
            text="Existing link",
            href="https://existing.example/path",
            index=1,
            origin="existing",
        ),
    )


def test_dropped_generated_anchor_does_not_shift_existing_anchor_origin():
    def drop_generated_links(attrs, is_new):
        if is_new:
            return None
        return attrs

    html = (
        "See http://generated.com and "
        '<a href="https://existing.example/path">Existing link</a>.'
    )

    links = extract_link_semantics(html, callbacks=[drop_generated_links])

    assert links == (
        LinkSemantic(
            text="Existing link",
            href="https://existing.example/path",
            index=0,
            origin="existing",
        ),
    )


def test_callback_failure_is_pending_and_not_unchanged():
    def failing_callback(attrs, is_new):
        raise RuntimeError("callback unavailable")

    candidate = APPROVED.replace(
        '"https://example.com/policy"', '"https://demo.example/policy"'
    )

    comparison = compare_links(APPROVED, candidate, callbacks=[failing_callback])

    assert comparison.status == PENDING
    assert comparison.is_unchanged is False
    assert all(change.status == PENDING for change in comparison.changes)
    assert all(
        "callback unavailable" in change.message for change in comparison.changes
    )


def test_failure_after_successful_callback_is_pending():
    def successful_callback(attrs, is_new):
        attrs[(None, "data-checked")] = "true"
        return attrs

    def failing_callback(attrs, is_new):
        raise RuntimeError("callback unavailable")

    comparison = compare_links(
        APPROVED,
        APPROVED,
        callbacks=[successful_callback, failing_callback],
    )

    assert comparison.status == PENDING
    assert comparison.is_unchanged is False
    assert comparison.changes[0].status == PENDING


def test_default_callback_destination_is_part_of_semantic_comparison():
    approved = "See http://example.com/policy"
    candidate = "See <b>http://example.com/policy</b>"

    comparison = compare_links(approved, candidate)

    assert comparison.status == UNCHANGED
    assert comparison.old_links[0].origin == "generated"
    assert comparison.old_links[0].href == "http://example.com/policy"


def test_linker_entry_uses_its_linkify_configuration():
    def no_new_links(attrs, is_new):
        if is_new:
            return None
        return attrs

    linker = Linker(callbacks=[no_new_links])
    approved = "See http://generated.com and <a href='https://example.com'>Policy</a>"
    candidate = (
        "See <strong>http://generated.com</strong> and "
        "<a href='https://demo.example'>Policy</a>"
    )

    comparison = linker.compare_links(approved, candidate)

    assert comparison.status == MODIFIED
    assert len(comparison.old_links) == 1
    assert comparison.old_links[0].origin == "existing"
    assert comparison.changes[0].new.href == "https://demo.example"
