"""
Permission projection over detect-secrets baselines.

A projection contains only the evidence a given team is allowed to see:
statically owned entries plus historical entries transferred into the team.
Plaintext-sensitive and context-bearing fields are stripped so a projected
document can be shared with engineering groups without leaking another team's
secret context.
"""
import hashlib
from dataclasses import dataclass
from dataclasses import field
from enum import Enum
from typing import Any
from typing import Dict
from typing import List
from typing import Optional
from typing import Tuple

from .ownership import OwnershipManifest

# Fields safe to publish in a projected baseline. Notably absent:
#   * hashed_secret   -> replaced by a stable, non-reversible evidence id
#   * line_number     -> points at the exact source context (see slim mode)
#   * any free-form correction detail beyond a status/enumerated reason
PUBLIC_ENTRY_FIELDS: Tuple[str, ...] = (
    'evidence_id',
    'type',
    'filename',
    'is_verified',
    'is_secret',
    'status',
    'observed_on',
    'visibility',
    'corrections',
)

PUBLIC_BASELINE_KEYS: Tuple[str, ...] = (
    'version',
    'plugins_used',
    'filters_used',
    'results',
    'projection',
)

# Correction history is part of the review workflow but only enumerated,
# non-context fields are allowed to travel with the projection.
PUBLIC_CORRECTION_FIELDS: Tuple[str, ...] = (
    'status',
    'reason',
    'recorded_on',
    'applied_at',
    'is_late',
)


class BaselineCapability(Enum):
    """
    What the source baseline can prove about an entry's history.

    Newer baselines carry per-entry ``observed_on`` timestamps, so the exact
    transfer window can be evaluated. Older baselines only carry a filename
    and a hash, therefore only path-based ownership is confirmable.
    """

    TIMED = 'timed'
    LEGACY = 'legacy'

    @classmethod
    def detect(cls, baseline_data: Dict[str, Any]) -> 'BaselineCapability':
        for entries in baseline_data.get('results', {}).values():
            for entry in entries:
                if 'observed_on' in entry:
                    return cls.TIMED
        return cls.LEGACY


class ReviewStatus(Enum):
    UNREVIEWED = 'unreviewed'
    CONFIRMED_SECRET = 'confirmed_secret'
    FALSE_POSITIVE = 'false_positive'

    @staticmethod
    def from_entry(entry: Dict[str, Any]) -> 'ReviewStatus':
        if entry.get('is_secret') is True:
            return ReviewStatus.CONFIRMED_SECRET
        if entry.get('is_secret') is False:
            return ReviewStatus.FALSE_POSITIVE
        return ReviewStatus.UNREVIEWED


@dataclass(frozen=True)
class VisibleInterval:
    """
    The time range for which a team may see an entry.

    ``start``/``end`` are ISO dates (inclusive); either may be ``None`` for an
    open-ended range. ``exact`` is False when legacy baselines force the
    projection to fall back to path ownership only.
    """

    start: Optional[str]
    end: Optional[str]
    exact: bool
    basis: str

    def covers(self, date: Optional[str]) -> bool:
        if date is None:
            return True
        if self.start is not None and date < self.start:
            return False
        if self.end is not None and date > self.end:
            return False
        return True

    def json(self) -> Dict[str, Any]:
        return {
            'start': self.start,
            'end': self.end,
            'exact': self.exact,
            'basis': self.basis,
        }


@dataclass
class ProjectedEvidence:
    evidence_id: str
    entry: Dict[str, Any]
    interval: VisibleInterval
    correction_history: List[Dict[str, Any]] = field(default_factory=list)

    def json(self) -> Dict[str, Any]:
        output = {
            key: value
            for key, value in self.entry.items()
            if key in PUBLIC_ENTRY_FIELDS
        }
        output['evidence_id'] = self.evidence_id
        output['status'] = ReviewStatus.from_entry(self.entry).value
        output['visibility'] = self.interval.json()
        output['corrections'] = [
            {
                key: item[key]
                for key in PUBLIC_CORRECTION_FIELDS
                if key in item
            }
            for item in self.correction_history
        ]
        return output


class PermissionProjection:
    """
    Produces team-scoped views of a baseline.

    :param manifest: repository-maintained ownership/transfer manifest
    :param capability: timed vs. legacy source baseline
    :param today: override for "late correction" comparisons (ISO date)
    """

    def __init__(
        self,
        manifest: OwnershipManifest,
        capability: BaselineCapability = BaselineCapability.TIMED,
        today: Optional[str] = None,
    ) -> None:
        self.manifest = manifest
        self.capability = capability
        self.today = today

    # ------------------------------------------------------------------
    # Visibility
    # ------------------------------------------------------------------
    def can_see(
        self,
        team: str,
        filename: str,
        observed_on: Optional[str] = None,
    ) -> Tuple[bool, VisibleInterval]:
        """
        Team visibility rule:

        * A team always sees entries for paths it currently owns.
        * A team sees historical entries it took over, restricted to the
          transfer window when the baseline records an observation date.
        * Entries owned by other teams, outside every transfer into ``team``,
          are invisible regardless of the entry's review state.
        """
        current_owner = self.manifest.owner_of(filename)
        if current_owner == team:
            return True, VisibleInterval(
                start=None,
                end=None,
                exact=True,
                basis='current_owner',
            )

        intervals = self._transfer_intervals(team, filename)
        if not intervals:
            return False, VisibleInterval(
                start=None,
                end=None,
                exact=True,
                basis='no_claim',
            )

        if self.capability == BaselineCapability.LEGACY or observed_on is None:
            # Legacy baselines cannot locate an entry inside the window: the
            # minimum confirmable fact is that the path was transferred into
            # the team at some point.
            return True, VisibleInterval(
                start=intervals[0].start,
                end=intervals[-1].end,
                exact=False,
                basis='transferred_path_legacy',
            )

        for interval in intervals:
            if interval.covers(observed_on):
                return True, VisibleInterval(
                    start=interval.start,
                    end=interval.end,
                    exact=True,
                    basis='transfer_window',
                )

        return False, VisibleInterval(
            start=intervals[0].start,
            end=intervals[-1].end,
            exact=True,
            basis='outside_transfer_window',
        )

    def _transfer_intervals(
        self,
        team: str,
        filename: str,
    ) -> List[VisibleInterval]:
        matching = [
            transfer
            for transfer in self.manifest.ownership_chain(filename)
            if transfer.to_team == team
        ]
        if not matching:
            return []

        return [
            VisibleInterval(
                start=transfer.effective_from,
                end=transfer.effective_to,
                exact=True,
                basis='transfer_window',
            )
            for transfer in matching
        ]

    # ------------------------------------------------------------------
    # Baseline projection
    # ------------------------------------------------------------------
    def project_baseline(
        self,
        baseline_data: Dict[str, Any],
        team: str,
    ) -> Dict[str, Any]:
        projected_results: Dict[str, List[Dict[str, Any]]] = {}
        visible_evidence: List[ProjectedEvidence] = []

        for filename, entries in baseline_data.get('results', {}).items():
            for entry in entries:
                observed_on = entry.get('observed_on')
                visible, interval = self.can_see(team, filename, observed_on)
                if not visible:
                    continue

                evidence_id = build_evidence_id(filename, entry)
                safe_entry = _sanitize_entry(entry)
                safe_entry['observed_on'] = observed_on
                evidence = ProjectedEvidence(
                    evidence_id=evidence_id,
                    entry=safe_entry,
                    interval=interval,
                    correction_history=_project_corrections(
                        entry.get('corrections', []),
                        today=self.today,
                    ),
                )
                projected_results.setdefault(filename, []).append(evidence.json())
                visible_evidence.append(evidence)

        output = {
            key: baseline_data[key]
            for key in PUBLIC_BASELINE_KEYS
            if key in baseline_data and key != 'results'
        }
        output['results'] = projected_results
        output['projection'] = {
            'team': team,
            'capability': self.capability.value,
            'evidence_count': len(visible_evidence),
            'public_fields': list(PUBLIC_ENTRY_FIELDS),
            'minimum_confirmable_scope': self._minimum_confirmable_scope(),
        }
        return output

    def project_audit_export(
        self,
        audit_rows: List[Dict[str, Any]],
        team: str,
    ) -> Dict[str, Any]:
        """
        Projects an audit/report export (see ``audit.report.generate_report``).

        Audit rows can carry plaintext secrets and source lines. The export is
        reduced to evidence ids, review status and transfer visibility; raw
        secret values, source lines and hashes are never published.
        """
        rows = []
        for row in audit_rows:
            filename = str(row['filename'])
            observed_on = row.get('observed_on')
            visible, interval = self.can_see(team, filename, observed_on)
            if not visible:
                continue

            secret_types = row.get('types', [])
            synthetic_entry = {
                'type': ','.join(secret_types),
                'filename': filename,
                # Audit reports intentionally carry plaintext rather than the
                # baseline hash; key the evidence id off stable non-secret
                # coordinates so the value never has to be re-derived.
                'hashed_secret': row.get('hashed_secret', _stable_audit_key(row)),
                'is_verified': row.get('is_verified', False),
                'is_secret': _audit_row_to_is_secret(row),
                'observed_on': observed_on,
            }
            rows.append(
                {
                    'evidence_id': build_evidence_id(filename, synthetic_entry),
                    'status': ReviewStatus.from_entry(synthetic_entry).value,
                    'filename': filename,
                    'type': synthetic_entry['type'],
                    'visibility': interval.json(),
                    'corrections': _project_corrections(
                        row.get('corrections', []),
                        today=self.today,
                    ),
                },
            )

        return {
            'team': team,
            'capability': self.capability.value,
            'results': rows,
            'minimum_confirmable_scope': self._minimum_confirmable_scope(),
        }

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _minimum_confirmable_scope(self) -> str:
        if self.capability == BaselineCapability.LEGACY:
            return (
                'legacy baseline has no per-entry timestamps: visibility is '
                'confirmed only by current path ownership or a recorded '
                'transfer of the matching path; transfer-window boundaries '
                'cannot be verified entry by entry'
            )
        return 'per-entry observed_on dates allow exact transfer-window checks'


def build_evidence_id(filename: str, entry: Dict[str, Any]) -> str:
    """
    Stable, non-reversible identifier shared with reviewers.

    The raw SHA1 of the secret would let anyone with a candidate value confirm
    guesses offline. The evidence id is keyed through the hash instead, so it
    is stable across scans but does not disclose the original hash.
    """
    digest = hashlib.sha256()
    digest.update(filename.encode('utf-8'))
    digest.update(b'\x00')
    digest.update(str(entry.get('hashed_secret', '')).encode('utf-8'))
    digest.update(b'\x00')
    digest.update(str(entry.get('type', '')).encode('utf-8'))
    return 'ev-' + digest.hexdigest()[:16]


def _sanitize_entry(entry: Dict[str, Any]) -> Dict[str, Any]:
    return {
        key: value
        for key, value in entry.items()
        if key in PUBLIC_ENTRY_FIELDS and key != 'corrections'
    }


def _project_corrections(
    corrections: List[Dict[str, Any]],
    today: Optional[str],
) -> List[Dict[str, Any]]:
    projected = []
    for correction in corrections:
        item = {
            key: correction[key]
            for key in PUBLIC_CORRECTION_FIELDS
            if key in correction
        }
        # A correction is "late" when it was recorded after the historical
        # event it corrects had already taken effect. `today` only bounds how
        # late a correction may still be attached to an exported document.
        recorded_on = item.get('recorded_on')
        applied_at = item.get('applied_at')
        if recorded_on is not None and applied_at is not None:
            item['is_late'] = recorded_on > applied_at
        if today is not None and recorded_on is not None and recorded_on > today:
            continue
        projected.append(item)
    return projected


def _audit_row_to_is_secret(row: Dict[str, Any]) -> Optional[bool]:
    category = row.get('category')
    if category == 'VERIFIED_TRUE':
        return True
    if category == 'VERIFIED_FALSE':
        return False
    return row.get('is_secret')


def _stable_audit_key(row: Dict[str, Any]) -> str:
    digest = hashlib.sha256()
    digest.update(str(row.get('filename', '')).encode('utf-8'))
    digest.update(b'\x00')
    digest.update(','.join(row.get('types', [])).encode('utf-8'))
    digest.update(b'\x00')
    digest.update(
        ','.join(str(line) for line in sorted(row.get('lines', {}).keys())).encode('utf-8'),
    )
    return digest.hexdigest()
