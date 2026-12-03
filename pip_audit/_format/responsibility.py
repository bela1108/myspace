"""
Responsibility sheet output format.

Emits a JSON manifest that attributes every vulnerable package to the direct
dependency paths that pull it in and to the teams owning those paths. Items
sharing a risk fingerprint describe a common blast radius; each item still
carries its own path fingerprint for independent acceptance.
"""

from __future__ import annotations

import json
from typing import Any

import pip_audit._fix as fix
import pip_audit._format as format
import pip_audit._service as service
from pip_audit._ownership import (
    DependencyGraph,
    OwnershipMap,
    SignOffLedger,
    build_responsibility_items,
    group_by_risk,
)


class ResponsibilityFormat(format.VulnerabilityFormat):
    """Render vulnerability results as a path-attributed responsibility sheet."""

    def __init__(
        self,
        graph: DependencyGraph,
        ownership: OwnershipMap,
        ledger: SignOffLedger | None = None,
    ):
        """
        Create a new ``ResponsibilityFormat``.

        ``graph`` maps resolved packages back to their direct-dependency paths
        and ``ownership`` maps each direct dependency to a responsible team.
        """
        self._graph = graph
        self._ownership = ownership
        self._ledger = ledger

    @property
    def is_manifest(self) -> bool:
        """The responsibility sheet is always emitted as a complete manifest."""
        return True

    def format(
        self,
        result: dict[service.Dependency, list[service.VulnerabilityResult]],
        fixes: list[fix.FixVersion],
    ) -> str:
        """Return a JSON responsibility sheet for the audit results."""
        items = build_responsibility_items(result, self._graph, self._ownership)
        risks = group_by_risk(items)

        risk_summaries: list[dict[str, Any]] = []
        for risk_fingerprint, risk_items in risks.items():
            risk_summaries.append(
                {
                    "risk_fingerprint": risk_fingerprint,
                    "package": risk_items[0].package,
                    "version": risk_items[0].version,
                    "vulnerability_id": risk_items[0].vulnerability_id,
                    "fix_versions": risk_items[0].fix_versions,
                    "affected_roots": sorted({item.root for item in risk_items}),
                    "affected_owners": sorted({item.owner for item in risk_items}),
                    "item_fingerprints": [item.item_fingerprint for item in risk_items],
                }
            )

        manifest = {
            "schema": "pip-audit-responsibility/v1",
            "risks": risk_summaries,
            "items": [item.to_dict() for item in items],
        }
        if self._ledger is not None:
            pending = {record.item_fingerprint for record in self._ledger.pending_items()}
            manifest["acceptance"] = {
                "pending_item_fingerprints": [
                    item.item_fingerprint for item in items if item.item_fingerprint in pending
                ],
                "signed_item_fingerprints": [
                    item.item_fingerprint
                    for item in items
                    if item.item_fingerprint not in pending
                ],
            }
        return json.dumps(manifest, indent=2, sort_keys=True)
