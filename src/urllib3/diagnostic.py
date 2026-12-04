"""Singular alias module for urllib3.diagnostics."""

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
