"""Document previewer entry gate and historical ledger replay.

The previewer tightens its entry rule and only accepts addresses whose
origin can be explicitly proven: the reference must carry a present,
non-empty authority that parses into a concrete host. Addresses without a
provable origin (path-only references, opaque references, empty-authority
references such as ``file:///...``, or unparseable authorities) are refused
and flagged separately for historical review instead of being silently
accepted.

The replay machinery keeps both the parsed facts and the historical decision
of every ledger record untouched, while independently recomputing the local
decision under the tightened rule. Both verdicts are returned together so an
old ledger and the new local conclusion can be replayed side by side.
"""

from __future__ import annotations

import typing as t

from . import exceptions
from . import parseresult

__all__ = (
    "ALLOWED",
    "DENIED",
    "REVIEW",
    "PROVENANCE_VERIFIED",
    "PROVENANCE_UNPROVEN",
    "LedgerRecord",
    "PreviewDecision",
    "provenance_status",
    "replay_record",
    "replay_ledger",
)

#: Historical/new local decision when the address may enter the previewer.
ALLOWED: t.Final = "allowed"
#: Historical/new local decision when the address must not enter.
DENIED: t.Final = "denied"
#: Marker attached to data whose origin cannot be proven.
REVIEW: t.Final = "needs_historical_review"

#: The authority proves where the address belongs.
PROVENANCE_VERIFIED: t.Final = "verified_authority"
#: The origin cannot be proven from the parsed facts.
PROVENANCE_UNPROVEN: t.Final = "unproven_origin"


class LedgerRecord(t.NamedTuple):
    """A single entry from an existing (legacy) ledger.

    The ledger only owns the raw address and the decision it made in the
    past. Both facts are retained; the new rule never rewrites them.
    """

    record_id: str
    uri: t.Union[str, bytes]
    historical_decision: bool


class PreviewDecision(t.NamedTuple):
    """The replayed outcome for one ledger record.

    Parsed facts and the historical decision are preserved alongside the
    independently recomputed local decision. Records whose origin cannot be
    proven carry the review marker instead of being treated as proven.
    """

    record_id: str
    uri: t.Union[str, bytes]
    scheme: t.Optional[str]
    authority: t.Optional[str]
    host: t.Optional[str]
    port: t.Optional[int]
    path: t.Optional[str]
    query: t.Optional[str]
    fragment: t.Optional[str]
    historical_decision: bool
    local_decision: bool
    provenance: str
    review_marker: t.Optional[str]
    conflicts_with_history: bool


def provenance_status(
    uri: t.Union[str, bytes],
    encoding: str = "utf-8",
) -> str:
    """Return whether the address explicitly proves its origin.

    Origin is proven only when a strict parse yields a present, non-empty
    authority with a concrete host. Missing, empty, or unparseable
    authorities cannot prove where the address belongs.

    :param uri: The candidate previewer address.
    :param encoding: The encoding of the value when it is bytes.
    :returns: Either :data:`PROVENANCE_VERIFIED` or
        :data:`PROVENANCE_UNPROVEN`.
    :rtype: str
    """
    try:
        parsed = parseresult.ParseResult.from_string(
            uri, encoding=encoding, strict=True
        )
    except (exceptions.InvalidAuthority, exceptions.InvalidPort):
        return PROVENANCE_UNPROVEN

    if parsed.authority and parsed.host:
        return PROVENANCE_VERIFIED
    return PROVENANCE_UNPROVEN


def replay_record(
    record: LedgerRecord,
    encoding: str = "utf-8",
) -> PreviewDecision:
    """Replay one ledger record under the tightened entry rule.

    The parsed facts and the historical decision are preserved exactly as
    recorded, while the local decision is recomputed from the parsed
    authority. Unproven records are denied and flagged for historical review;
    the historical decision is still returned for comparison.

    :param record: The legacy ledger record to replay.
    :param encoding: The encoding of the address when it is bytes.
    :rtype: PreviewDecision
    """
    reference = parseresult.ParseResult.from_string(
        record.uri, encoding=encoding, strict=False
    )
    provenance = provenance_status(record.uri, encoding=encoding)

    local_decision = provenance == PROVENANCE_VERIFIED
    review_marker = None if local_decision else REVIEW

    return PreviewDecision(
        record_id=record.record_id,
        uri=record.uri,
        scheme=reference.scheme,
        authority=reference.authority,
        host=reference.host,
        port=reference.port,
        path=reference.path,
        query=reference.query,
        fragment=reference.fragment,
        historical_decision=record.historical_decision,
        local_decision=local_decision,
        provenance=provenance,
        review_marker=review_marker,
        conflicts_with_history=(local_decision != record.historical_decision),
    )


def replay_ledger(
    records: t.Iterable[LedgerRecord],
    encoding: str = "utf-8",
) -> t.List[PreviewDecision]:
    """Replay every ledger record, preserving facts and old decisions.

    Records with unproven origins are denied locally and flagged for
    historical review without dropping or rewriting any recorded fact.

    :param records: The legacy ledger records to replay.
    :param encoding: The encoding of addresses when they are bytes.
    :returns: One :class:`PreviewDecision` per record, in input order.
    :rtype: list
    """
    return [replay_record(record, encoding=encoding) for record in records]
