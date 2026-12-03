"""
Build responsibility items from audit results, a dependency graph and ownership.

Each item binds one vulnerable package occurrence (a risk) to one direct
dependency path and one owning team. The same risk reached through two entry
points produces two independently accepted items that still share a risk
fingerprint, which captures the common blast radius.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import cast

import pip_audit._service as service

from .fingerprints import item_fingerprint, path_fingerprint, risk_fingerprint
from .graph import DependencyGraph, DependencyPath
from .ownership import OwnershipMap


@dataclass(frozen=True)
class ResponsibilityItem:
    """A single per-team acceptance item for one vulnerable dependency path."""

    item_fingerprint: str
    risk_fingerprint: str
    path_fingerprint: str
    owner: str
    root: str
    path: tuple[str, ...]
    package: str
    version: str
    vulnerability_id: str
    fix_versions: tuple[str, ...]

    def to_dict(self) -> dict:
        """Serialize the item to a JSON-serializable dictionary."""
        return {
            "item_fingerprint": self.item_fingerprint,
            "risk_fingerprint": self.risk_fingerprint,
            "path_fingerprint": self.path_fingerprint,
            "owner": self.owner,
            "root": self.root,
            "path": list(self.path),
            "package": self.package,
            "version": self.version,
            "vulnerability_id": self.vulnerability_id,
            "fix_versions": list(self.fix_versions),
        }


def build_responsibility_items(
    result: dict[service.Dependency, list[service.VulnerabilityResult]],
    graph: DependencyGraph,
    ownership: OwnershipMap,
) -> list[ResponsibilityItem]:
    """
    Expand audit results into one responsibility item per path per owner.

    Results are ordered by package, vulnerability and path so the emitted
    sheet is deterministic and diff-friendly.
    """
    items: list[ResponsibilityItem] = []

    for dep, vulnerabilities in result.items():
        if dep.is_skipped() or not vulnerabilities:
            continue
        resolved = cast(service.ResolvedDependency, dep)
        package = resolved.canonical_name
        if not graph.has_package(package):
            continue
        version = str(resolved.version)

        for vulnerability in sorted(vulnerabilities, key=lambda vuln: vuln.id):
            risk = risk_fingerprint(package, version, vulnerability.id)
            paths: list[DependencyPath] = graph.paths_to(package)
            for path in paths:
                owner = ownership.owner_for(path.root)
                path_fp = path_fingerprint(path)
                items.append(
                    ResponsibilityItem(
                        item_fingerprint=item_fingerprint(risk, path_fp, owner),
                        risk_fingerprint=risk,
                        path_fingerprint=path_fp,
                        owner=owner,
                        root=path.root,
                        path=path.nodes,
                        package=package,
                        version=version,
                        vulnerability_id=vulnerability.id,
                        fix_versions=tuple(str(version) for version in vulnerability.fix_versions),
                    )
                )

    return sorted(
        items,
        key=lambda item: (item.package, item.vulnerability_id, item.item_fingerprint),
    )


def group_by_risk(items: list[ResponsibilityItem]) -> dict[str, list[ResponsibilityItem]]:
    """Group items by shared risk fingerprint to expose a common blast radius."""
    groups: dict[str, list[ResponsibilityItem]] = {}
    for item in items:
        groups.setdefault(item.risk_fingerprint, []).append(item)
    return dict(sorted(groups.items()))
