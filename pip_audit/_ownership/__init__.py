"""
Responsibility tracking by direct dependency path for `pip-audit`.

This subpackage turns flat vulnerability results into per-path responsibility
items: a lockfile supplies the dependency graph, the caller supplies team
ownership, and a fingerprint-keyed ledger records independent acceptances
while preserving history for paths that no longer exist.
"""

from .fingerprints import item_fingerprint, path_fingerprint, risk_fingerprint
from .graph import DependencyGraph, DependencyGraphError, DependencyPath, GraphPackage
from .ledger import LedgerError, SignOffLedger, SignOffRecord
from .ownership import OwnershipError, OwnershipMap
from .tickets import ResponsibilityItem, build_responsibility_items, group_by_risk

__all__ = [
    "DependencyGraph",
    "DependencyGraphError",
    "DependencyPath",
    "GraphPackage",
    "LedgerError",
    "OwnershipError",
    "OwnershipMap",
    "ResponsibilityItem",
    "SignOffLedger",
    "SignOffRecord",
    "build_responsibility_items",
    "group_by_risk",
    "item_fingerprint",
    "path_fingerprint",
    "risk_fingerprint",
]
