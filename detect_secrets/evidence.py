"""Convenience top-level entry point for file-evidence binding.

The canonical implementation lives in detect_secrets.core.evidence; this
module re-exports its public API so callers can import it as
detect_secrets.evidence.
"""

from .core.evidence import ApprovalManifest
from .core.evidence import ApprovedFile
from .core.evidence import BindingMode
from .core.evidence import BindingReport
from .core.evidence import BindingStatus
from .core.evidence import EvidenceObservation
from .core.evidence import EvidenceReport
from .core.evidence import EvidenceWorkflow
from .core.evidence import ObservationBundle
from .core.evidence import bind_manifest
from .core.evidence import build_evidence_report
from .core.evidence import inventory_directory
from .core.evidence import reconcile_observations
from .core.evidence import render_markdown
from .core.evidence import run_evidence_workflow
from .core.evidence import scan_manifest_observations
from .core.evidence import scan_path_observations


__all__ = [
    'ApprovalManifest',
    'ApprovedFile',
    'BindingMode',
    'BindingReport',
    'BindingStatus',
    'EvidenceObservation',
    'EvidenceReport',
    'EvidenceWorkflow',
    'ObservationBundle',
    'bind_manifest',
    'build_evidence_report',
    'inventory_directory',
    'reconcile_observations',
    'run_evidence_workflow',
    'scan_manifest_observations',
    'scan_path_observations',
]
