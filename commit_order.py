"""Derive provable commit ordering of audit events from independent evidence.

Scenario: an employee changed an archive approval group twice. The
application stamps audit rows with its own local clock, while the peer
system only retains transaction-completion notices. To review which
permission changes were actually visible to someone browsing the system,
this module combines three evidence sources:

* the auditlog event source (application rows with local-clock timestamps),
* database transaction read-back (completion notices with commit sequence),
* the local receive log (arrival of those notices).

Rules implemented:

1. Several records written in one transaction share a single completion
   notice -- one testimony per transaction.
2. Orderings that lack independent evidence stay pending (undecided).
3. When application timestamps are inverted but the commit order is
   provable, the commit order wins and the real effects are kept.
4. Adjacent transactions whose evidence chain is broken can only be
   listed as possible orders; they are never proof that a revocation
   (or any other effect) already happened.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass(frozen=True)
class AuditEvent:
    """One auditlog row. app_timestamp comes from the application's
    local clock and is therefore untrusted for ordering."""

    event_id: str
    txid: str
    app_timestamp: datetime
    action: str
    detail: str = ""


@dataclass(frozen=True)
class CommitNotice:
    """A transaction-completion notice obtained from database transaction
    read-back and corroborated by the local receive log. All events sharing
    the same txid are covered by this single testimony."""

    txid: str
    commit_seq: int
    source: str = "db-readback+receive-log"


@dataclass(frozen=True)
class PendingPair:
    """Two adjacent transactions whose relative commit order cannot be
    proven. Only the possible orders may be listed."""

    tx_before_candidate: str
    tx_after_candidate: str
    possible_orders: tuple
    reason: str = "missing independent completion evidence"


@dataclass
class OrderReport:
    confirmed_chain: list = field(default_factory=list)  # txids by commit_seq
    proven_pairs: list = field(default_factory=list)  # (before_tx, after_tx)
    pending_pairs: list = field(default_factory=list)  # list[PendingPair]
    timestamp_inversions: list = field(default_factory=list)  # (tx_a, tx_b)
    visible_effects: list = field(default_factory=list)  # list[AuditEvent]
    unconfirmed_events: list = field(default_factory=list)  # list[AuditEvent]

    def is_effect_proven(self, event_id: str) -> bool:
        """An effect counts as actually visible only if its transaction
        has independent completion evidence."""
        return any(e.event_id == event_id for e in self.visible_effects)


def group_by_transaction(events):
    txs = {}
    for event in events:
        txs.setdefault(event.txid, []).append(event)
    for grouped in txs.values():
        grouped.sort(key=lambda e: (e.app_timestamp, e.event_id))
    return txs


def derive_order(events, notices):
    """Combine audit events and completion notices into a partial order.

    Application timestamps are only used to find adjacent transactions
    on the tentative timeline; they never establish commit order.
    """
    txs = group_by_transaction(events)
    notice_by_tx = {n.txid: n for n in notices}

    noticed = sorted(
        (tx for tx in txs if tx in notice_by_tx),
        key=lambda tx: notice_by_tx[tx].commit_seq,
    )
    unnoticed = [tx for tx in txs if tx not in notice_by_tx]

    report = OrderReport(confirmed_chain=list(noticed))

    # Proven pairs: both sides carry a commit sequence from the notices.
    for i, before in enumerate(noticed):
        for after in noticed[i + 1:]:
            report.proven_pairs.append((before, after))

    # Tentative timeline by (untrusted) application time, used only to
    # locate adjacent transactions and to detect inversions.
    def tentative_key(tx):
        return min(e.app_timestamp for e in txs[tx])

    timeline = sorted(txs, key=tentative_key)

    # Timestamp inversions: application time disagrees with proven commit
    # order. The commit order wins; the real effects are kept as committed.
    seq_of = {tx: notice_by_tx[tx].commit_seq for tx in noticed}
    for earlier_tx in timeline:
        for later_tx in timeline:
            if (
                tentative_key(later_tx) > tentative_key(earlier_tx)
                and earlier_tx in seq_of
                and later_tx in seq_of
                and seq_of[earlier_tx] > seq_of[later_tx]
            ):
                report.timestamp_inversions.append((earlier_tx, later_tx))

    # Pending pairs: adjacent transactions on the tentative timeline whose
    # evidence chain is broken. Only possible orders may be listed.
    for left, right in zip(timeline, timeline[1:]):
        if left in seq_of and right in seq_of:
            continue
        report.pending_pairs.append(
            PendingPair(
                tx_before_candidate=left,
                tx_after_candidate=right,
                possible_orders=((left, right), (right, left)),
            )
        )

    # Visible effects: only events whose transaction has completion
    # evidence, ordered by proven commit sequence.
    for tx in noticed:
        report.visible_effects.extend(txs[tx])
    for tx in unnoticed:
        report.unconfirmed_events.extend(txs[tx])

    return report


def format_report(report):
    lines = []
    lines.append("confirmed commit chain: " + (" -> ".join(report.confirmed_chain) or "(none)"))
    for before, after in report.proven_pairs:
        lines.append(f"proven: {before} committed before {after}")
    for earlier, later in report.timestamp_inversions:
        lines.append(
            f"app timestamps inverted for {earlier}/{later}; "
            "commit order kept (real effects preserved)"
        )
    for pair in report.pending_pairs:
        options = " or ".join(f"{a} before {b}" for a, b in pair.possible_orders)
        lines.append(
            f"pending: {pair.tx_before_candidate} vs {pair.tx_after_candidate} "
            f"({pair.reason}); possible orders: {options}"
        )
    lines.append("visible effects (proven order):")
    for event in report.visible_effects:
        lines.append(f"  [{event.txid}] {event.action} {event.detail}".rstrip())
    if report.unconfirmed_events:
        lines.append("unconfirmed events (order pending, not proof of effect):")
        for event in report.unconfirmed_events:
            lines.append(f"  [{event.txid}] {event.action} {event.detail}".rstrip())
    return "\n".join(lines)


def _demo():
    from datetime import timedelta

    t = datetime(2026, 12, 7, 10, 0, 0)
    events = [
        # First adjustment: grant. Local clock already skewed ahead.
        AuditEvent("E1", "T1", t + timedelta(seconds=5), "grant", "add employee to approval group"),
        # Second adjustment: revoke. App timestamp is earlier (inverted).
        AuditEvent("E2", "T2", t + timedelta(seconds=3), "revoke", "remove employee from approval group"),
        # Neighbouring transaction with broken evidence (no notice kept).
        AuditEvent("E3", "T3", t + timedelta(seconds=4), "revoke", "remove employee from archive readers"),
    ]
    notices = [
        CommitNotice("T1", commit_seq=101),
        CommitNotice("T2", commit_seq=102),
    ]
    print(format_report(derive_order(events, notices)))


if __name__ == "__main__":
    _demo()
