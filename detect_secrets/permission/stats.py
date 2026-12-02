"""
Statistics computed under both the legacy and the projected permission models.

The two views intentionally count from the same baseline:

* ``legacy_permissions`` reproduces the pre-projection world: every team could
  read every entry, so all evidence is counted.
* ``projected_permissions`` counts only evidence visible to one team, and
  accounts for every hidden entry with an explicit reason.

Comparing the two explains *why* a team's remediation numbers changed rather
than merely reporting different totals.
"""
from dataclasses import dataclass
from typing import Any
from typing import Dict
from typing import List
from typing import Optional

from .ownership import OwnershipManifest
from .projection import BaselineCapability
from .projection import PermissionProjection
from .projection import ReviewStatus


REASON_OTHER_TEAM_OWNED = 'owned_by_another_team'
REASON_OUTSIDE_TRANSFER_WINDOW = 'outside_transfer_window'
REASON_NO_CLAIM = 'no_ownership_claim'
# In legacy mode, transferred-path entries stay visible: without an
# observed_on date there is no evidence to exclude them. Their interval is
# instead reported as exact=False by the projection itself.


@dataclass
class LabelCounter:
    confirmed_secret: int = 0
    false_positive: int = 0
    unreviewed: int = 0

    def record(self, entry: Dict[str, Any]) -> None:
        status = ReviewStatus.from_entry(entry)
        if status == ReviewStatus.CONFIRMED_SECRET:
            self.confirmed_secret += 1
        elif status == ReviewStatus.FALSE_POSITIVE:
            self.false_positive += 1
        else:
            self.unreviewed += 1

    def json(self) -> Dict[str, int]:
        return {
            'confirmed_secret': self.confirmed_secret,
            'false_positive': self.false_positive,
            'unreviewed': self.unreviewed,
            'total': self.total,
        }

    @property
    def total(self) -> int:
        return self.confirmed_secret + self.false_positive + self.unreviewed


class PermissionStatistics:
    def __init__(self, manifest: OwnershipManifest, today: Optional[str] = None) -> None:
        self.manifest = manifest
        self.today = today

    def calculate(
        self,
        baseline_data: Dict[str, Any],
        team: str,
    ) -> Dict[str, Any]:
        capability = BaselineCapability.detect(baseline_data)
        projection = PermissionProjection(
            manifest=self.manifest,
            capability=capability,
            today=self.today,
        )

        legacy = LabelCounter()
        projected = LabelCounter()
        hidden_reasons: Dict[str, LabelCounter] = {}
        hidden_evidence: List[Dict[str, str]] = []

        for filename, entries in baseline_data.get('results', {}).items():
            for entry in entries:
                legacy.record(entry)
                observed_on = entry.get('observed_on')
                visible, interval = projection.can_see(team, filename, observed_on)
                if visible:
                    projected.record(entry)
                    continue

                reason = self._hidden_reason(team, filename, observed_on)
                hidden_reasons.setdefault(reason, LabelCounter()).record(entry)
                hidden_evidence.append(
                    {
                        'filename': filename,
                        'reason': reason,
                        'status': ReviewStatus.from_entry(entry).value,
                    },
                )

        return {
            'team': team,
            'capability': capability.value,
            'legacy_permissions': {
                'description': 'unpartitioned baseline: all entries were readable',
                'counts': legacy.json(),
            },
            'projected_permissions': {
                'description': 'entries visible to this team after projection',
                'counts': projected.json(),
            },
            'hidden': {
                'total': legacy.total - projected.total,
                'reasons': {
                    reason: counter.json()
                    for reason, counter in sorted(hidden_reasons.items())
                },
                'evidence': hidden_evidence,
            },
        }

    def _hidden_reason(
        self,
        team: str,
        filename: str,
        observed_on: Optional[str],
    ) -> str:
        owner = self.manifest.owner_of(filename, date=observed_on)
        chain = self.manifest.ownership_chain(filename)
        transferred_into_team = any(transfer.to_team == team for transfer in chain)

        if transferred_into_team and observed_on is not None:
            return REASON_OUTSIDE_TRANSFER_WINDOW

        if owner is None and not transferred_into_team:
            return REASON_NO_CLAIM

        return REASON_OTHER_TEAM_OWNED
