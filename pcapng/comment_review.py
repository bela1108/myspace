"""
Read-only reconciliation of review comments stored in pcap-ng captures.

This module provides a *read-only* summary entry point,
summarize_packet_comments(), for the situation where two (or more)
teams each wrote review comments on the *same* packets, stored in
separate captures, and some confirmations may later have been
withdrawn while the original on-site text was kept.

The correspondence between packets in the different captures is never
guessed: the caller supplies an explicit packet mapping.

Authority rules
---------------

A joint confirmation for a packet can only come from each side's own
complete, authoritative testimony:

- A comment only speaks for the side whose own capture contains it,
  and only when it is attached to a *packet* block.
- An interface description (comments or if_description text on an
  InterfaceDescription block) is never testimony, no matter what it
  says.
- An author= tag naming a side cannot substitute for that side's own
  testimony: a comment claiming a (same-named) author other than the
  source side is disregarded as testimony.
- A comment is only *complete* testimony when it carries a recognized
  status= directive; anything else is kept as on-site text but does
  not confirm, withdraw, or flag anything.

Comment directive syntax
------------------------

Review directives are written inside ordinary opt_comment text as
whitespace-separated key=value tokens (keys are case-insensitive):

- status=confirmed -- the source side confirms the packet.
- status=withdrawn -- the source side withdraws its earlier
  confirmation. The original comment text is left in place; the
  withdrawal is *effective* only when the same side had a standing
  confirmation to retract.
- status=needs-review -- the source side flags the packet for another
  look (pending review). Does not change confirmation state.
- author=<name> -- optional claimed author. Never confers authority;
  if it does not exactly match the source side name, the comment is
  disregarded as testimony.

Example
-------

.. code-block:: python

    from pcapng.comment_review import summarize_packet_comments

    summary = summarize_packet_comments(
        sources={"alpha": open("alpha.pcapng", "rb"),
                 "beta": open("beta.pcapng", "rb")},
        packet_mapping={"flow-1": {"alpha": 0, "beta": 3}},
    )
    report = summary.packets["flow-1"]
    report.jointly_confirmed      # True only if *both* sides confirmed
    report.missing_confirmations  # e.g. ("alpha",) -- who must re-confirm
"""

import io
from collections import OrderedDict

from pcapng._compat import namedtuple
from pcapng.blocks import BasePacketBlock, InterfaceDescription
from pcapng.scanner import FileScanner

#: Recognized review statuses (normalized form).
STATUS_CONFIRMED = "confirmed"
STATUS_WITHDRAWN = "withdrawn"
STATUS_NEEDS_REVIEW = "needs-review"

_RECOGNIZED_STATUSES = {
    STATUS_CONFIRMED: STATUS_CONFIRMED,
    STATUS_WITHDRAWN: STATUS_WITHDRAWN,
    STATUS_NEEDS_REVIEW: STATUS_NEEDS_REVIEW,
    # Be liberal in what we accept for the flag spelling.
    "needs_review": STATUS_NEEDS_REVIEW,
    "needsreview": STATUS_NEEDS_REVIEW,
}

#: Reasons for which a comment is disregarded as testimony.
REASON_INTERFACE_DESCRIPTION = "interface_description_not_testimony"
REASON_AUTHOR_MISMATCH = "claimed_author_not_source"
REASON_PACKET_NOT_MAPPED = "packet_not_in_mapping"

#: A single comment found while scanning, with full provenance.
CommentRecord = namedtuple(
    "CommentRecord",
    [
        "source",  # name of the side whose capture contains the comment
        "packet",  # logical packet key from the mapping, or None
        "packet_index",  # ordinal of the packet block in the source, or None
        "block_type",  # e.g. "enhanced_packet" / "interface_description"
        "interface_id",  # interface the packet was captured on, or None
        "text",  # the raw comment text (on-site text is always kept)
        "status",  # normalized status directive, or None if none/invalid
        "claimed_author",  # value of an author= tag, or None
        "authoritative",  # True if this comment counts as testimony
        "reason",  # why it was disregarded, or None
    ],
)

#: Per-side, per-packet outcome.
SideReport = namedtuple(
    "SideReport",
    [
        "packet_index",  # ordinal of the mapped packet block, or None
        "comments",  # tuple of authoritative CommentRecords, in file order
        "status",  # "confirmed" / "withdrawn" / "none"
        "confirmed",  # True iff status == "confirmed"
        "needs_review",  # True if the side flagged the packet for review
    ],
)

#: A withdrawal that actually retracted a standing confirmation.
WithdrawalRecord = namedtuple(
    "WithdrawalRecord",
    [
        "source",  # side that withdrew
        "packet",  # logical packet key
        "withdrawal",  # CommentRecord of the status=withdrawn comment
        "withdrawn",  # CommentRecord of the confirmation it retracted
    ],
)

#: Reconciled report for one logical packet.
PacketReport = namedtuple(
    "PacketReport",
    [
        "packet",  # logical packet key
        "sides",  # {side name: SideReport}
        "jointly_confirmed",  # True iff every side currently confirms
        "missing_confirmations",  # tuple of sides still owed re-confirmation
        "pending_review",  # tuple of needs-review CommentRecords
        "effective_withdrawals",  # tuple of WithdrawalRecords
    ],
)

#: Top-level, read-only summary.
ReviewSummary = namedtuple(
    "ReviewSummary",
    [
        "packets",  # {packet key: PacketReport}
        "disregarded",  # tuple of CommentRecords that are not testimony
    ],
)


def _parse_directives(text):
    """
    Parse key=value tokens out of a comment text.

    Returns a (status, claimed_author) tuple. status is the normalized
    status of the first recognized status= token, or None if the
    comment carries no complete status directive.
    """
    status = None
    claimed_author = None
    for token in text.split():
        key, sep, value = token.partition("=")
        if not sep:
            continue
        key = key.strip().lower()
        value = value.strip()
        if key == "status" and status is None:
            status = _RECOGNIZED_STATUSES.get(value.lower())
        elif key == "author" and claimed_author is None:
            claimed_author = value
    return status, claimed_author


def _comment_records(source, packet, packet_index, block, texts):
    """Build CommentRecords for raw comment texts found on a block."""
    type_names = {
        0x00000001: "interface_description",
        0x00000002: "packet",
        0x00000003: "simple_packet",
        0x00000006: "enhanced_packet",
    }
    block_type = type_names.get(getattr(block, "magic_number", None), "unknown")
    interface_id = None
    if isinstance(block, BasePacketBlock) and hasattr(block, "interface_id"):
        interface_id = block.interface_id
    records = []
    for text in texts:
        status, claimed_author = _parse_directives(text)
        records.append(
            CommentRecord(
                source=source,
                packet=packet,
                packet_index=packet_index,
                block_type=block_type,
                interface_id=interface_id,
                text=text,
                status=status,
                claimed_author=claimed_author,
                authoritative=False,
                reason=None,
            )
        )
    return records


def _block_comments(block):
    """All opt_comment values of a block, as a list of strings."""
    try:
        return list(block.options.get_all("opt_comment"))
    except (KeyError, AttributeError):
        return []


def _scan_source(stream):
    """
    Scan one capture (read-only) and return its packet blocks in order
    plus any interface-description blocks found along the way.

    Packet ordinals count only packet blocks (enhanced, simple and
    obsolete packet blocks), across all sections of the stream.
    """
    packets = []
    idbs = []
    for block in FileScanner(stream):
        if isinstance(block, InterfaceDescription):
            idbs.append(block)
        elif isinstance(block, BasePacketBlock):
            packets.append(block)
    return packets, idbs


def _iter_streams(sources):
    """
    Yield (name, stream, should_close) for each source.

    Sources may be file-like objects or filesystem paths; paths are
    opened read-only and closed again afterwards.
    """
    for name, src in sources.items():
        if hasattr(src, "read"):
            yield name, src, False
        else:
            stream = io.open(src, "rb")
            yield name, stream, True


def summarize_packet_comments(sources, packet_mapping):
    """
    Build a read-only summary reconciling review comments from several
    captures under an explicit packet mapping.

    :param sources:
        Mapping of side name -> capture, where a capture is either a
        binary file-like object or a filesystem path. Each capture is
        the authoritative testimony channel for its side; it is only
        ever read, never modified.
    :param packet_mapping:
        Mapping of logical packet key -> {side name: packet index}.
        Packet indexes are 0-based ordinals among the packet blocks of
        that side's capture. A side omitted from a packet's entry has
        no testimony for that packet and therefore cannot confirm it.
    :return:
        A ReviewSummary. For each packet, report.missing_confirmations
        names exactly the sides whose (re-)confirmation is still
        outstanding.
    :raises ValueError:
        If the mapping references an unknown side or a packet index
        that does not exist in the corresponding capture.
    """
    sources = OrderedDict(sources)
    packet_mapping = OrderedDict(packet_mapping)

    for packet, entries in packet_mapping.items():
        for side in entries:
            if side not in sources:
                raise ValueError(
                    "packet {0!r} references unknown source {1!r}".format(
                        packet, side
                    )
                )

    scanned = {}
    disregarded = []

    for name, stream, should_close in _iter_streams(sources):
        try:
            scanned[name] = _scan_source(stream)
        finally:
            if should_close:
                stream.close()

    # Interface descriptions are provenance only, never testimony.
    for name, (_packets, idbs) in scanned.items():
        for idb in idbs:
            texts = _block_comments(idb)
            try:
                description = idb.options["if_description"]
            except (KeyError, AttributeError):
                description = None
            if description is not None:
                texts.append(description)
            for record in _comment_records(name, None, None, idb, texts):
                disregarded.append(
                    record._replace(reason=REASON_INTERFACE_DESCRIPTION)
                )

    reports = OrderedDict()
    for packet, entries in packet_mapping.items():
        side_reports = OrderedDict()
        pending_review = []
        effective_withdrawals = []

        for side in sources:
            packet_index = entries.get(side)
            packets = scanned[side][0]
            if packet_index is None:
                side_reports[side] = SideReport(
                    packet_index=None,
                    comments=(),
                    status="none",
                    confirmed=False,
                    needs_review=False,
                )
                continue
            if not 0 <= packet_index < len(packets):
                raise ValueError(
                    "packet {0!r}: source {1!r} has no packet "
                    "index {2} (found {3})".format(
                        packet, side, packet_index, len(packets)
                    )
                )

            block = packets[packet_index]
            records = _comment_records(
                side, packet, packet_index, block, _block_comments(block)
            )

            comments = []
            state = "none"
            needs_review = False
            last_confirmation = None

            for record in records:
                if (
                    record.claimed_author is not None
                    and record.claimed_author != side
                ):
                    # A same-named author tag cannot speak for another
                    # side, nor for this one.
                    disregarded.append(
                        record._replace(reason=REASON_AUTHOR_MISMATCH)
                    )
                    continue

                record = record._replace(authoritative=True)
                comments.append(record)

                if record.status == STATUS_CONFIRMED:
                    state = "confirmed"
                    last_confirmation = record
                elif record.status == STATUS_WITHDRAWN:
                    if state == "confirmed":
                        effective_withdrawals.append(
                            WithdrawalRecord(
                                source=side,
                                packet=packet,
                                withdrawal=record,
                                withdrawn=last_confirmation,
                            )
                        )
                        state = "withdrawn"
                        last_confirmation = None
                elif record.status == STATUS_NEEDS_REVIEW:
                    needs_review = True
                    pending_review.append(record)

            side_reports[side] = SideReport(
                packet_index=packet_index,
                comments=tuple(comments),
                status=state,
                confirmed=state == "confirmed",
                needs_review=needs_review,
            )

        missing = tuple(
            side for side, report in side_reports.items() if not report.confirmed
        )
        reports[packet] = PacketReport(
            packet=packet,
            sides=side_reports,
            jointly_confirmed=not missing,
            missing_confirmations=missing,
            pending_review=tuple(pending_review),
            effective_withdrawals=tuple(effective_withdrawals),
        )

    # Provenance for packet comments on packets outside the mapping.
    mapped_indexes = {
        (side, index)
        for entries in packet_mapping.values()
        for side, index in entries.items()
    }
    for side, (packets, _idbs) in scanned.items():
        for index, block in enumerate(packets):
            if (side, index) in mapped_indexes:
                continue
            for record in _comment_records(
                side, None, index, block, _block_comments(block)
            ):
                disregarded.append(
                    record._replace(reason=REASON_PACKET_NOT_MAPPED)
                )

    return ReviewSummary(packets=reports, disregarded=tuple(disregarded))
