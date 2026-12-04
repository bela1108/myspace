"""Compatibility module for the diagnostic projection feature.

The canonical implementation lives in urllib3.diagnostics; this module
re-exports its public API under the descriptive diagnostic_projection name.
"""

from __future__ import annotations

from .diagnostics import (
    AddressScope,
    AttemptProjection,
    CredentialView,
    DiagnosticProjector,
    DiagnosticProjection,
    Disposition,
    Endpoint,
    HealthReport,
    HostClassification,
    HostRole,
    ProjectionNode,
    RedactionPolicy,
    SecurityPolicy,
    attach_projection,
    classify_address_scope,
    classify_host,
    get_projection,
    project_exception,
    scrub_text,
    summarize_projections,
)

__all__ = [
    "AddressScope",
    "AttemptProjection",
    "CredentialView",
    "DiagnosticProjector",
    "DiagnosticProjection",
    "Disposition",
    "Endpoint",
    "HealthReport",
    "HostClassification",
    "HostRole",
    "ProjectionNode",
    "RedactionPolicy",
    "SecurityPolicy",
    "attach_projection",
    "classify_address_scope",
    "classify_host",
    "get_projection",
    "project_exception",
    "scrub_text",
    "summarize_projections",
]
