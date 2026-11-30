"""
Offline remediation planning across dependency parsers and environments.

This package reconciles a candidate dependency graph, local advisory records,
and one or more already-resolved lock branches. It never installs packages,
contacts an advisory service, or asks a resolver to choose versions.
"""

from pip_audit._remediation_matrix.engine import (
    EnvironmentResult,
    MatrixChecker,
    MatrixReport,
    Resolution,
    ResolvedPackage,
    Scenario,
)
from pip_audit._remediation_matrix.model import (
    Advisory,
    CandidateGraph,
    CandidatePackage,
    Declaration,
    DependencySpec,
    Environment,
    FixTarget,
    LockBranch,
    RemediationPlan,
)
from pip_audit._remediation_matrix.sources import (
    load_advisories,
    load_candidate_graph,
    load_environments,
    load_lock_branch,
    load_pyproject_declaration,
    load_requirements_branch,
    load_requirements_declaration,
)

__all__ = [
    "Advisory",
    "CandidateGraph",
    "CandidatePackage",
    "Declaration",
    "DependencySpec",
    "Environment",
    "EnvironmentResult",
    "FixTarget",
    "LockBranch",
    "MatrixChecker",
    "MatrixReport",
    "RemediationPlan",
    "Resolution",
    "ResolvedPackage",
    "Scenario",
    "load_advisories",
    "load_candidate_graph",
    "load_environments",
    "load_lock_branch",
    "load_pyproject_declaration",
    "load_requirements_branch",
    "load_requirements_declaration",
]
