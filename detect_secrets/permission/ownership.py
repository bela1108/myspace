"""
Repository-maintained ownership manifest.

The manifest is the single source of truth for permission projection: it maps
repository paths to the team responsible for them, and records inter-team
transfers so that historical entries taken over by a team stay visible to that
team without exposing any context owned by other teams.
"""
import os
from dataclasses import dataclass
from dataclasses import field
from typing import Any
from typing import Dict
from typing import List
from typing import Optional

import yaml

from ..exceptions import InvalidFile


@dataclass(frozen=True)
class OwnershipRecord:
    """One path prefix owned by a team."""

    prefix: str
    team: str

    def covers(self, filename: str) -> bool:
        normalized = _normalize_prefix(filename)
        prefix = _normalize_prefix(self.prefix)
        return normalized == prefix or normalized.startswith(prefix + '/')


@dataclass(frozen=True)
class TransferRecord:
    """
    A prefix moved from one team to another.

    ``effective_from`` is inclusive; ``effective_to`` is inclusive when present.
    An open-ended transfer (no ``effective_to``) stays in effect indefinitely.
    """

    prefix: str
    from_team: str
    to_team: str
    effective_from: str
    effective_to: Optional[str] = None

    def covers(self, filename: str) -> bool:
        normalized = _normalize_prefix(filename)
        prefix = _normalize_prefix(self.prefix)
        return normalized == prefix or normalized.startswith(prefix + '/')

    def active_on(self, date: str) -> bool:
        if date < self.effective_from:
            return False
        if self.effective_to is not None and date > self.effective_to:
            return False
        return True


@dataclass
class OwnershipManifest:
    paths: List[OwnershipRecord] = field(default_factory=list)
    transfers: List[TransferRecord] = field(default_factory=list)
    teams: List[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'OwnershipManifest':
        if not isinstance(data, dict):
            raise InvalidFile('Ownership manifest must be a YAML mapping.')

        paths = [
            OwnershipRecord(
                prefix=str(item['prefix']),
                team=str(item['team']),
            )
            for item in data.get('paths', [])
        ]

        transfers = []
        for item in data.get('transfers', []):
            transfers.append(
                TransferRecord(
                    prefix=str(item['prefix']),
                    from_team=str(item['from_team']),
                    to_team=str(item['to_team']),
                    effective_from=str(item['effective_from']),
                    effective_to=(
                        str(item['effective_to'])
                        if item.get('effective_to') is not None
                        else None
                    ),
                ),
            )

        teams = [str(team) for team in data.get('teams', [])]
        manifest = cls(paths=paths, transfers=transfers, teams=teams)
        manifest.validate()
        return manifest

    @classmethod
    def load_from_file(cls, filename: str) -> 'OwnershipManifest':
        try:
            with open(filename) as f:
                data = yaml.safe_load(f.read())
        except (FileNotFoundError, IOError, yaml.YAMLError) as e:
            raise InvalidFile(f'Unable to read ownership manifest: {filename}') from e

        return cls.from_dict(data or {})

    def validate(self) -> None:
        if not self.paths:
            raise InvalidFile('Ownership manifest must define at least one path.')

        known_teams = set(self.teams)
        for record in self.paths:
            known_teams.add(record.team)
        for transfer in self.transfers:
            known_teams.add(transfer.from_team)
            known_teams.add(transfer.to_team)
        self.teams = sorted(known_teams)

        for transfer in self.transfers:
            if transfer.effective_to is not None and (
                transfer.effective_to < transfer.effective_from
            ):
                raise InvalidFile(
                    f'Transfer for {transfer.prefix} ends before it begins.',
                )

    def owner_of(self, filename: str, date: Optional[str] = None) -> Optional[str]:
        """
        Resolves the owning team for a file, optionally at a point in time.

        Transfers take precedence over static path ownership when they are
        active on the supplied date. Longer prefixes win for both kinds of
        records, so nested ownership overrides a broad directory entry.
        """
        if date is not None:
            transfer = self._most_specific(
                [
                    transfer
                    for transfer in self.transfers
                    if transfer.covers(filename) and transfer.active_on(date)
                ],
                key=lambda transfer: transfer.prefix,
            )
            if transfer is not None:
                return transfer.to_team

        path = self._most_specific(
            [record for record in self.paths if record.covers(filename)],
            key=lambda record: record.prefix,
        )
        if path is not None:
            return path.team

        return None

    def ownership_chain(self, filename: str) -> List['TransferRecord']:
        """Returns every transfer affecting a file, oldest first."""
        return sorted(
            [transfer for transfer in self.transfers if transfer.covers(filename)],
            key=lambda transfer: transfer.effective_from,
        )

    @staticmethod
    def _most_specific(records: List[Any], key: Any) -> Optional[Any]:
        if not records:
            return None
        return max(records, key=lambda record: len(_normalize_prefix(key(record))))


def _normalize_prefix(path: str) -> str:
    normalized = path.replace('\\', '/').strip('/')
    return os.path.normpath(normalized) if normalized else ''
