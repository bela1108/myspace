"""Optional two-person review rules for audit decisions.

Scan findings may be explained by the author of the code as benign examples, but
that explanation is not enough on its own.  When a review policy is enabled, a
benign finding is only moved into the approved set after a second, independent
reviewer confirms it.  Independence is based on reviewer identity: signing the
same finding twice with the same identity is still only one signature.

The module is deliberately free of any import from the rest of ``detect_secrets``
so that it can be used from ``PotentialSecret`` without creating a cycle.
"""
from dataclasses import dataclass
from enum import Enum
from typing import Any
from typing import Dict
from typing import List
from typing import Mapping
from typing import Optional
from typing import Tuple


APPROVE = 'approve'      # the finding is a benign example / false positive
REJECT = 'reject'        # the finding is a real secret and must stay blocked
DECISIONS = (APPROVE, REJECT)


class ReviewStatus(Enum):
    """The current disposition of a single finding under a review policy."""

    UNREVIEWED = 'unreviewed'
    PENDING = 'pending'
    APPROVED = 'approved'
    CONFLICT = 'conflict'
    BLOCKED = 'blocked'
    LEGACY = 'legacy'


@dataclass(frozen=True)
class Review:
    """One sign-off recorded against a finding.

    ``reviewer`` is an opaque identity supplied by the caller.  Re-signing with
    the same identity is retained as evidence, but it never counts as an
    independent confirmation.
    """

    reviewer: str
    decision: str
    created_at: Optional[str] = None

    def __post_init__(self) -> None:
        if not self.reviewer:
            raise ValueError('A review requires a reviewer identity.')
        if self.decision not in DECISIONS:
            raise ValueError(f'Unsupported review decision: {self.decision!r}')

    def json(self) -> Dict[str, Any]:
        output: Dict[str, Any] = {
            'reviewer': self.reviewer,
            'decision': self.decision,
        }
        if self.created_at:
            output['created_at'] = self.created_at
        return output

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> 'Review':
        return cls(
            reviewer=str(data['reviewer']),
            decision=str(data['decision']),
            created_at=str(data['created_at']) if data.get('created_at') else None,
        )


@dataclass(frozen=True)
class ReviewPolicy:
    """Configuration for the optional two-person review rule.

    The default is disabled, which preserves the historical single-auditor
    behaviour.  ``ReviewPolicy.dual()`` turns the rule on.
    """

    enabled: bool = False
    required_approvals: int = 2

    def __post_init__(self) -> None:
        if self.required_approvals < 1:
            raise ValueError('required_approvals must be at least 1.')

    @classmethod
    def dual(cls, required_approvals: int = 2) -> 'ReviewPolicy':
        return cls(enabled=True, required_approvals=required_approvals)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> 'ReviewPolicy':
        enabled = data.get(
            'enabled',
            data.get('require_dual_review', data.get('dual_review', False)),
        )
        return cls(
            enabled=bool(enabled),
            required_approvals=int(data.get('required_approvals', 2)),
        )

    @classmethod
    def from_baseline(cls, baseline: Mapping[str, Any]) -> 'ReviewPolicy':
        data = baseline.get('review_policy') or baseline.get('review')
        if not data:
            return cls()
        return cls.from_dict(data)

    def json(self) -> Dict[str, Any]:
        return {
            'enabled': self.enabled,
            'required_approvals': self.required_approvals,
        }


def latest_decisions(reviews: List[Review]) -> Dict[str, Review]:
    """Collapse evidence to the newest decision for each reviewer identity."""
    latest: Dict[str, Review] = {}
    for review in reviews:
        latest[review.reviewer] = review
    return latest


def _reviewer_breakdown(reviews: List[Review]) -> Tuple[List[str], List[str]]:
    latest = latest_decisions(reviews)
    approvers = [reviewer for reviewer, review in latest.items() if review.decision == APPROVE]
    rejecters = [reviewer for reviewer, review in latest.items() if review.decision == REJECT]
    return approvers, rejecters


def assess(
    reviews: List[Review],
    is_secret: Optional[bool],
    policy: ReviewPolicy,
) -> ReviewStatus:
    """Return the status of a finding, given its evidence and current policy."""
    if not policy.enabled:
        if is_secret is False:
            return ReviewStatus.APPROVED
        if is_secret is True:
            return ReviewStatus.BLOCKED
        return ReviewStatus.UNREVIEWED

    approvers, rejecters = _reviewer_breakdown(reviews)

    if not approvers and not rejecters:
        # Older baselines carry labels but no reviewer evidence.  We keep the
        # label queryable, but it is not trusted as independently confirmed.
        if is_secret is False:
            return ReviewStatus.LEGACY
        if is_secret is True:
            return ReviewStatus.BLOCKED
        return ReviewStatus.UNREVIEWED

    if rejecters and approvers:
        if len(approvers) == len(rejecters):
            return ReviewStatus.CONFLICT
        if len(approvers) > len(rejecters) and len(approvers) >= policy.required_approvals:
            return ReviewStatus.APPROVED
        return ReviewStatus.BLOCKED

    if rejecters:
        return ReviewStatus.BLOCKED

    if len(approvers) >= policy.required_approvals:
        return ReviewStatus.APPROVED
    return ReviewStatus.PENDING


def _format_identities(identities: List[str]) -> str:
    return ', '.join(sorted(identities)) if identities else 'none'


def explain(
    reviews: List[Review],
    is_secret: Optional[bool],
    policy: ReviewPolicy,
) -> str:
    """Explain the current status and, when blocked, who can unblock it."""
    status = assess(reviews, is_secret, policy)
    approvers, rejecters = _reviewer_breakdown(reviews)
    known = sorted(set(approvers) | set(rejecters))

    if status == ReviewStatus.APPROVED:
        return f'Approved by independent reviewers: {_format_identities(approvers)}.'

    if status == ReviewStatus.PENDING:
        needed = policy.required_approvals - len(approvers)
        return (
            f'Pending: explained as a sample by {_format_identities(approvers)}; '
            f'{needed} more independent approval(s) required. '
            f'Any reviewer other than {_format_identities(approvers)} can unblock it.'
        )

    if status == ReviewStatus.CONFLICT:
        return (
            f'Conflict: approvals from {_format_identities(approvers)} and rejections '
            f'from {_format_identities(rejecters)}. An independent reviewer other than '
            f'{_format_identities(known)} must adjudicate by breaking the tie.'
        )

    if status == ReviewStatus.BLOCKED:
        if not rejecters:
            return (
                'Blocked: this finding is labelled as a real secret without reviewer '
                'evidence. An independent reviewer must reject it to keep it blocked '
                'under the two-person rule.'
            )
        return (
            f'Blocked: confirmed as a real secret by {_format_identities(rejecters)}. '
            'No additional sign-off can unblock it under the current policy.'
        )

    if status == ReviewStatus.LEGACY:
        return (
            'Legacy label: this baseline marked the finding as a sample before the '
            f'two-person rule existed, with no reviewer evidence. Manual migration by '
            f'{policy.required_approvals} independent reviewers is required; the original '
            'evidence remains available under `legacy_review_evidence`.'
        )

    return (
        f'Unreviewed: {policy.required_approvals} independent approvals required. '
        'Any reviewer can begin the review.'
    )
