"""Huey local timeline review toolkit.

Offline, evidence-first reconstruction of Huey task timelines from signal
records, scheduling lists, partial result stores, revocation controls and
worker logs.  See docs/timeline_review.rst for the input schema and the
evidentiary rules.
"""

from __future__ import annotations

from huey.forensics.case_data import (
    CASE_ID,
    build_batch_specs,
    materialize,
)
from huey.forensics.evidence import (
    Observation,
    load_bundle,
    load_paths_into_bundle,
    normalize,
)
from huey.forensics.model import (
    EvidenceBundle,
    Fragment,
    WorkerIdentity,
    ATTR_PROVEN,
    ATTR_SAME_NAME_UNRELATED,
    ATTR_DEQUEUED_ONLY,
    ST_COMPLETED,
    ST_EXECUTION_PENDING,
    ST_REVOKED,
    ST_FAILED,
)
from huey.forensics.render import render_delta, render_markdown
from huey.forensics.review import (
    Finding,
    ReviewDelta,
    ReviewReport,
    ReviewSession,
    build_review,
    run_review,
)
from huey.forensics.timeline import Analysis, Link, analyze

__version__ = "1.0.0"

__all__ = [
    "Analysis",
    "CASE_ID",
    "Finding",
    "Fragment",
    "Link",
    "Observation",
    "ReviewDelta",
    "ReviewReport",
    "ReviewSession",
    "WorkerIdentity",
    "EvidenceBundle",
    "ATTR_PROVEN",
    "ATTR_SAME_NAME_UNRELATED",
    "ATTR_DEQUEUED_ONLY",
    "ST_COMPLETED",
    "ST_EXECUTION_PENDING",
    "ST_REVOKED",
    "ST_FAILED",
    "build_batch_specs",
    "build_review",
    "load_bundle",
    "load_paths_into_bundle",
    "materialize",
    "normalize",
    "render_delta",
    "render_markdown",
    "run_review",
    "analyze",
]
