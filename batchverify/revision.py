"""Plan revision support.

When plan dates are revised, only the approvals for items whose
planned publish time or business deadline changed (or that were added
or removed) need to be reviewed again. Evidence for unaffected items
carries over; evidence for affected items is marked superseded but
stays in the store where it remains viewable.
"""

from dataclasses import dataclass
from typing import FrozenSet, List, Tuple

from batchverify.evidence import STATUS_VALID, EvidenceStore
from batchverify.model import BatchPlan


def affected_item_ids(old_plan, new_plan):
    # type: (BatchPlan, BatchPlan) -> FrozenSet[str]
    """Items whose approval-relevant dates changed between plans."""
    old_items = {item.item_id: item for item in old_plan.items}
    new_items = {item.item_id: item for item in new_plan.items}
    affected = set()
    for item_id in old_items.keys() | new_items.keys():
        old_item = old_items.get(item_id)
        new_item = new_items.get(item_id)
        if old_item is None or new_item is None:
            affected.add(item_id)
        elif (
            old_item.planned_publish_at != new_item.planned_publish_at
            or old_item.business_deadline != new_item.business_deadline
        ):
            affected.add(item_id)
    return frozenset(affected)


@dataclass(frozen=True)
class RevisionSummary:
    """What a plan revision means for previously recorded approvals."""

    old_version: int
    new_version: int
    affected_item_ids: FrozenSet[str]
    superseded_evidence_ids: Tuple[str, ...]
    carried_over_evidence_ids: Tuple[str, ...]


def apply_plan_revision(store, old_plan, new_plan):
    # type: (EvidenceStore, BatchPlan, BatchPlan) -> RevisionSummary
    """Mark approvals of affected items superseded, carry over the rest."""
    affected = affected_item_ids(old_plan, new_plan)
    superseded = []  # type: List[str]
    carried_over = []  # type: List[str]
    for record in store.all():
        if record.approval.get("batch_id") != old_plan.batch_id:
            continue
        if record.status != STATUS_VALID:
            continue
        item_id = record.approval.get("item_id")
        if item_id in affected:
            superseded.append(record.evidence_id)
        else:
            carried_over.append(record.evidence_id)
    store.mark_superseded(superseded)
    return RevisionSummary(
        old_version=old_plan.plan_version,
        new_version=new_plan.plan_version,
        affected_item_ids=affected,
        superseded_evidence_ids=tuple(sorted(superseded)),
        carried_over_evidence_ids=tuple(sorted(carried_over)),
    )
