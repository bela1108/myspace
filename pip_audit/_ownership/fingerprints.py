"""
Stable fingerprints for risks, dependency paths and responsibility items.

Fingerprints are content-addressed SHA-256 digests over canonicalized,
deterministic inputs. They remain stable across independent runs and across
merges of separate ledgers, so a historical acceptance record always points
back at the exact package version, vulnerability and direct-dependency path
it was issued for -- even after the current lockfile no longer contains it.
"""

from __future__ import annotations

import hashlib
import json

from .graph import DependencyPath


def _digest(payload: object) -> str:
    """Return a stable SHA-256 digest for a JSON-serializable payload."""
    canonical = json.dumps(payload, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(canonical.encode('utf-8')).hexdigest()


def risk_fingerprint(package: str, version: str, vulnerability_id: str) -> str:
    """
    Fingerprint a concrete vulnerable package occurrence.

    The same package name and version carrying the same vulnerability always
    produces the same risk fingerprint, regardless of which entry points pull
    it in.
    """
    return _digest(
        {
            "kind": "pip-audit-risk",
            "package": package,
            "version": version,
            "vulnerability_id": vulnerability_id,
        }
    )


def path_fingerprint(path: DependencyPath) -> str:
    """
    Fingerprint an ordered direct-dependency-to-target chain.

    Two teams sharing the same vulnerable package get different path
    fingerprints whenever their entry points or transitive chains differ.
    """
    return _digest({"kind": "pip-audit-path", "nodes": list(path.nodes)})


def item_fingerprint(risk: str, path: str, owner: str) -> str:
    """
    Fingerprint one team's independent acceptance item.

    The item binds a risk fingerprint, a path fingerprint and the owning
    team. Each item is signed off independently, while items sharing the
    same risk still describe a common blast radius.
    """
    return _digest(
        {
            "kind": "pip-audit-responsibility-item",
            "risk_fingerprint": risk,
            "path_fingerprint": path,
            "owner": owner,
        }
    )
