"""Offline mirror reconciliation for bbolt exports, built on ``dissect.database.bbolt``.

The package provides:

- :mod:`mirror_review.bbolt_writer`: a small, deterministic bbolt page writer used
  only to fabricate the two evaluation exports.
- :mod:`mirror_review.scenario`: the concrete "whole bucket moved + same-name
  bucket added elsewhere" scenario.
- :mod:`mirror_review.inventory`: bucket-path / record-identity inventory with
  page-level evidence, read through ``dissect.database.bbolt``.
- :mod:`mirror_review.reconcile`: offline correspondence and unresolved relations.
- :mod:`mirror_review.cli`: command line entry point.
"""

from __future__ import annotations

from mirror_review.inventory import build_inventory
from mirror_review.reconcile import reconcile
from mirror_review.scenario import generate_fixtures

__version__ = "1.0.0"

__all__ = [
    "build_inventory",
    "generate_fixtures",
    "reconcile",
    "review_mirrors",
]


def review_mirrors(previous_path: str, current_path: str) -> dict:
    """Build inventories for two bbolt exports and return the reconciliation report."""
    previous = build_inventory(previous_path, role="previous")
    current = build_inventory(current_path, role="current")
    return reconcile(previous, current)
