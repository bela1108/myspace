"""
Ownership mapping for direct dependency paths.

The caller supplies ownership independently of the lockfile: each direct
dependency (graph root) is mapped to the team responsible for accepting
remediation of vulnerabilities reachable through that entry point. A single
vulnerable package shared by several direct dependencies therefore produces
one independent acceptance item per owning team.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import tomli
from packaging.utils import canonicalize_name


class OwnershipError(Exception):
    """Raised when an ownership mapping is missing or invalid."""


@dataclass(frozen=True)
class OwnershipMap:
    """Maps canonical direct-dependency names to their owning teams."""

    owners: dict[str, str]
    default_owner: str | None = None

    @classmethod
    def from_file(cls, filename: Path, default_owner: str | None = None) -> OwnershipMap:
        """
        Load an ownership mapping from JSON or TOML.

        The mapping is a flat object of direct dependency name to team name,
        for example ``{"requests": "team-platform", "flask": "team-web"}``.
        TOML files use the equivalent ``[owners]`` table.
        """
        try:
            if filename.suffix == ".toml":
                with filename.open(mode="rb") as io:
                    raw = tomli.load(io)
                mapping = raw.get("owners", raw)
            else:
                with filename.open(encoding="utf-8") as io:
                    raw = json.load(io)
                mapping = raw.get("owners", raw) if isinstance(raw, dict) else None
        except (tomli.TOMLDecodeError, json.JSONDecodeError) as e:
            raise OwnershipError(f"{filename}: invalid ownership file") from e
        except OSError as e:
            raise OwnershipError(f"{filename}: cannot read ownership file") from e

        if not isinstance(mapping, dict):
            raise OwnershipError(f"{filename}: expected a mapping of dependency to owner")

        owners: dict[str, str] = {}
        for dependency, owner in mapping.items():
            if not isinstance(owner, str) or not owner:
                raise OwnershipError(
                    f"{filename}: owner for {dependency} must be a non-empty string"
                )
            owners[canonicalize_name(str(dependency))] = owner

        return cls(owners=owners, default_owner=default_owner)

    def owner_for(self, canonical_root: str) -> str:
        """
        Return the owner of a direct dependency.

        Falls back to the configured default owner, otherwise raises so an
        unowned entry point cannot silently disappear from the responsibility
        sheet.
        """
        owner = self.owners.get(canonical_root)
        if owner is not None:
            return owner
        if self.default_owner is not None:
            return self.default_owner
        raise OwnershipError(f"no ownership assignment for direct dependency {canonical_root}")

    def all_owners(self) -> frozenset[str]:
        """Return the set of distinct known team names."""
        return frozenset(self.owners.values())
