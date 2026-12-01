from __future__ import annotations

from dissect.database.bbolt.bbolt import Bbolt
from dissect.database.bbolt.sampling import (
    CrossCheckResult,
    PageCoverage,
    PhysicalLocation,
    SampleRecord,
    SamplingParameters,
    SamplingReport,
    StableSamplingError,
    collect_logical_view,
    cross_check_layouts,
    sample_bbolt,
    sample_database,
    stable_sample,
)

BoltDB = Bbolt
"""Alias Bbolt to BoltDB."""

__all__ = [
    "Bbolt",
    "BoltDB",
    "CrossCheckResult",
    "PageCoverage",
    "PhysicalLocation",
    "SampleRecord",
    "SamplingParameters",
    "SamplingReport",
    "StableSamplingError",
    "collect_logical_view",
    "cross_check_layouts",
    "sample_bbolt",
    "sample_database",
    "stable_sample",
]
