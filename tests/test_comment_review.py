import io

import pytest

import pcapng.blocks as blocks
from pcapng import FileWriter, summarize_packet_comments
from pcapng.comment_review import (
    REASON_AUTHOR_MISMATCH,
    REASON_INTERFACE_DESCRIPTION,
    REASON_PACKET_NOT_MAPPED,
)


def build_capture(packets, idb_options=None, endianness="<"):
    """
    Build an ordinary in-memory pcapng capture.

    :param packets: list of lists of comment strings, one list per
        enhanced packet block.
    :param idb_options: extra options for the interface description.
    """
    shb = blocks.SectionHeader(endianness=endianness)
    shb.new_member(
        blocks.InterfaceDescription,
        link_type=1,
        snaplen=65535,
        options=idb_options or {},
    )
    out = io.BytesIO()
    writer = FileWriter(out, shb)
    for comments in packets:
        blk = shb.new_member(blocks.EnhancedPacket)
        blk.packet_data = b"Test data 123 XYZ"
        if comments:
            blk.options["opt_comment"] = list(comments)
        writer.write_block(blk)
    out.seek(0)
    return out


def summarize(alpha, beta, mapping=None):
    return summarize_packet_comments(
        sources={"alpha": alpha, "beta": beta},
        packet_mapping=mapping or {"flow-1": {"alpha": 0, "beta": 0}},
    )


@pytest.mark.parametrize("endianness", ["<", ">"])
def test_joint_confirmation_requires_both_sides(endianness):
    alpha = build_capture([["status=confirmed"]], endianness=endianness)
    beta = build_capture([["status=confirmed"]], endianness=endianness)

    report = summarize(alpha, beta).packets["flow-1"]

    assert report.jointly_confirmed is True
    assert report.missing_confirmations == ()
    assert report.sides["alpha"].confirmed is True
    assert report.sides["beta"].confirmed is True


@pytest.mark.parametrize("endianness", ["<", ">"])
def test_one_side_missing_means_no_joint_confirmation(endianness):
    alpha = build_capture([["status=confirmed"]], endianness=endianness)
    beta = build_capture([["just an observation"]], endianness=endianness)

    report = summarize(alpha, beta).packets["flow-1"]

    assert report.jointly_confirmed is False
    assert report.missing_confirmations == ("beta",)
    # On-site text is kept as provenance, but is not testimony.
    assert report.sides["beta"].comments[0].status is None
    assert report.sides["beta"].comments[0].authoritative is True


def test_withdrawal_keeps_text_but_requires_reconfirmation():
    alpha = build_capture(
        [["status=confirmed flow looks fine", "status=withdrawn typo in notes"]]
    )
    beta = build_capture([["status=confirmed"]])

    report = summarize(alpha, beta).packets["flow-1"]

    assert report.jointly_confirmed is False
    # The summary shows exactly which side still owes re-confirmation.
    assert report.missing_confirmations == ("alpha",)
    assert report.sides["alpha"].status == "withdrawn"
    # The original on-site text is retained in the provenance trail.
    texts = [c.text for c in report.sides["alpha"].comments]
    assert texts == [
        "status=confirmed flow looks fine",
        "status=withdrawn typo in notes",
    ]
    # The withdrawal took effect against the standing confirmation.
    assert len(report.effective_withdrawals) == 1
    withdrawal = report.effective_withdrawals[0]
    assert withdrawal.source == "alpha"
    assert withdrawal.withdrawn.text == "status=confirmed flow looks fine"
    assert withdrawal.withdrawal.text == "status=withdrawn typo in notes"


def test_reconfirmation_restores_joint_confirmation():
    alpha = build_capture(
        [["status=confirmed", "status=withdrawn", "status=confirmed"]]
    )
    beta = build_capture([["status=confirmed"]])

    report = summarize(alpha, beta).packets["flow-1"]

    assert report.jointly_confirmed is True
    assert report.missing_confirmations == ()
    assert len(report.effective_withdrawals) == 1


def test_withdrawal_without_confirmation_is_not_effective():
    alpha = build_capture([["status=withdrawn"]])
    beta = build_capture([["status=confirmed"]])

    report = summarize(alpha, beta).packets["flow-1"]

    assert report.effective_withdrawals == ()
    assert report.missing_confirmations == ("alpha",)


def test_interface_description_cannot_substitute_confirmation():
    alpha = build_capture([["status=confirmed"]])
    beta = build_capture(
        [[]],
        idb_options={
            "opt_comment": ["status=confirmed"],
            "if_description": "status=confirmed by the interface",
        },
    )

    summary = summarize(alpha, beta)
    report = summary.packets["flow-1"]

    assert report.jointly_confirmed is False
    assert report.missing_confirmations == ("beta",)
    assert report.sides["beta"].comments == ()

    idb_records = [
        r for r in summary.disregarded if r.reason == REASON_INTERFACE_DESCRIPTION
    ]
    assert len(idb_records) == 2
    assert all(r.block_type == "interface_description" for r in idb_records)
    assert all(not r.authoritative for r in idb_records)


def test_same_name_author_cannot_substitute_confirmation():
    # Beta's capture claims alpha confirmed; alpha's own capture says
    # nothing. The claim must not count for either side.
    alpha = build_capture([["still looking at this one"]])
    beta = build_capture([["author=alpha status=confirmed"]])

    summary = summarize(alpha, beta)
    report = summary.packets["flow-1"]

    assert report.jointly_confirmed is False
    assert report.missing_confirmations == ("alpha", "beta")
    assert report.sides["beta"].comments == ()

    (record,) = [
        r for r in summary.disregarded if r.reason == REASON_AUTHOR_MISMATCH
    ]
    assert record.source == "beta"
    assert record.claimed_author == "alpha"
    assert record.authoritative is False


def test_own_author_tag_is_accepted():
    alpha = build_capture([["author=alpha status=confirmed"]])
    beta = build_capture([["status=confirmed"]])

    report = summarize(alpha, beta).packets["flow-1"]

    assert report.jointly_confirmed is True


def test_pending_review_is_reported():
    alpha = build_capture([["status=confirmed", "status=needs-review recheck"]])
    beta = build_capture([["status=confirmed"]])

    report = summarize(alpha, beta).packets["flow-1"]

    # Pending review does not break an existing confirmation...
    assert report.jointly_confirmed is True
    # ...but it is surfaced as pending review.
    assert report.sides["alpha"].needs_review is True
    assert len(report.pending_review) == 1
    assert report.pending_review[0].source == "alpha"
    assert report.pending_review[0].status == "needs-review"


def test_explicit_packet_mapping_aligns_different_indexes():
    alpha = build_capture(
        [
            ["status=confirmed unrelated packet"],
            ["status=confirmed the shared one"],
        ]
    )
    beta = build_capture(
        [
            ["noise"],
            ["more noise"],
            ["status=confirmed the shared one"],
        ]
    )

    summary = summarize(
        alpha, beta, mapping={"shared": {"alpha": 1, "beta": 2}}
    )
    report = summary.packets["shared"]

    assert report.jointly_confirmed is True
    assert report.sides["alpha"].packet_index == 1
    assert report.sides["beta"].packet_index == 2

    # Comments on packets outside the mapping are listed as provenance
    # only, and never leak into the packet report.
    unmapped = [
        r for r in summary.disregarded if r.reason == REASON_PACKET_NOT_MAPPED
    ]
    assert {r.text for r in unmapped} == {
        "status=confirmed unrelated packet",
        "noise",
        "more noise",
    }


def test_side_missing_from_mapping_cannot_confirm():
    alpha = build_capture([["status=confirmed"]])
    beta = build_capture([["status=confirmed"]])

    report = summarize(alpha, beta, mapping={"flow-1": {"alpha": 0}}).packets[
        "flow-1"
    ]

    assert report.jointly_confirmed is False
    assert report.missing_confirmations == ("beta",)
    assert report.sides["beta"].packet_index is None


def test_incomplete_testimony_does_not_count():
    alpha = build_capture([["status=confrmed typo"]])
    beta = build_capture([["status=confirmed"]])

    report = summarize(alpha, beta).packets["flow-1"]

    assert report.missing_confirmations == ("alpha",)
    assert report.sides["alpha"].status == "none"


def test_summary_is_read_only():
    alpha = build_capture([["status=confirmed", "status=withdrawn"]])
    beta = build_capture([["status=confirmed"]])
    alpha_bytes = alpha.getvalue()
    beta_bytes = beta.getvalue()
    mapping = {"flow-1": {"alpha": 0, "beta": 0}}

    summary = summarize_packet_comments(
        sources={"alpha": alpha, "beta": beta}, packet_mapping=mapping
    )

    assert alpha.getvalue() == alpha_bytes
    assert beta.getvalue() == beta_bytes
    assert mapping == {"flow-1": {"alpha": 0, "beta": 0}}
    # Returned records are immutable.
    with pytest.raises(AttributeError):
        summary.packets["flow-1"].sides["alpha"].comments[0].text = "x"


def test_unknown_source_in_mapping_raises():
    with pytest.raises(ValueError):
        summarize_packet_comments(
            sources={"alpha": build_capture([[]])},
            packet_mapping={"flow-1": {"alpha": 0, "ghost": 0}},
        )


def test_packet_index_out_of_range_raises():
    with pytest.raises(ValueError):
        summarize_packet_comments(
            sources={"alpha": build_capture([[]])},
            packet_mapping={"flow-1": {"alpha": 5}},
        )
