# This file is part of CycloneDX Python Library
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) OWASP Foundation. All Rights Reserved.

"""Data structures and deterministic reports for compliance audits."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Iterable, Optional, Sequence, Tuple, Union

from ..model.bom import Bom


AUDIT_SCHEMA = 'urn:cyclonedx-python-lib:compliance-audit:1'

OUTCOME_APPROVED = 'approved'
OUTCOME_DENIED = 'denied'
OUTCOME_UNVERIFIED = 'unverified'
OUTCOME_UNASSESSED = 'unassessed'

SEVERITY_ERROR = 'error'
SEVERITY_WARNING = 'warning'
SEVERITY_INFO = 'info'


class DeploymentStatus(str, Enum):
    """Lifecycle state of a deployed artifact."""

    ACTIVE = 'active'
    DECOMMISSIONED = 'decommissioned'
    DISABLED = 'disabled'
    RETIRED = 'retired'


class Decision(str, Enum):
    """Outcome of a compliance approval record."""

    APPROVED = 'approved'
    DENIED = 'denied'


@dataclass(frozen=True)
class Deployment:
    """Describes where an artifact runs and the role it performs there."""

    artifact_ref: str
    deployment_role: str
    runtime_scope: str
    status: Union[DeploymentStatus, str] = DeploymentStatus.ACTIVE

    @property
    def status_value(self) -> str:
        return self.status.value if isinstance(self.status, DeploymentStatus) else self.status


@dataclass(frozen=True, order=True)
class Usage:
    """A recorded call: ``caller_ref`` uses ``component_ref`` for ``purpose``."""

    caller_ref: str
    component_ref: str
    purpose: str


@dataclass(frozen=True)
class Approval:
    """A context-bound approval or rejection for one component usage."""

    component_ref: str
    caller_ref: str
    purpose: str
    runtime_scope: str
    deployment_role: str
    decision: Union[Decision, str] = Decision.APPROVED
    reference: str = ''
    artifact_ref: str = ''

    @property
    def decision_value(self) -> str:
        return self.decision.value if isinstance(self.decision, Decision) else self.decision

    @property
    def label(self) -> str:
        if self.reference:
            return self.reference
        return (f'{self.component_ref} <- {self.caller_ref} for {self.purpose} '
                f'[{self.runtime_scope}/{self.deployment_role}]')


@dataclass(frozen=True)
class AuditArtifact:
    """A BOM, its deployment context, and the usages observed for that artifact."""

    bom: Bom
    deployment: Deployment
    usages: Sequence[Usage] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, 'usages', tuple(self.usages))


@dataclass(frozen=True, order=True)
class Finding:
    """A machine-readable audit observation with an explanation."""

    code: str
    severity: str
    artifact_ref: str
    subject_ref: str
    message: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            'code': self.code,
            'severity': self.severity,
            'artifact': self.artifact_ref,
            'subject': self.subject_ref,
            'message': self.message,
        }


@dataclass(frozen=True)
class UseAssessment:
    """The authorization conclusion for one recorded usage."""

    artifact_ref: str
    component_ref: str
    component_name: str
    component_kind: str
    caller_ref: str
    purpose: str
    runtime_scope: str
    deployment_role: str
    deployment_status: str
    outcome: str
    approvals: Tuple[str, ...]
    explanation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            'artifact': self.artifact_ref,
            'component': self.component_ref,
            'componentName': self.component_name,
            'componentKind': self.component_kind,
            'caller': self.caller_ref,
            'purpose': self.purpose,
            'runtimeScope': self.runtime_scope,
            'deploymentRole': self.deployment_role,
            'deploymentStatus': self.deployment_status,
            'outcome': self.outcome,
            'approvals': list(self.approvals),
            'explanation': self.explanation,
        }


@dataclass(frozen=True)
class ComponentRecord:
    """One appearance of an audited subject in one artifact."""

    artifact_ref: str
    component_ref: str
    component_kind: str
    outcome: str
    uses: Tuple[UseAssessment, ...]
    explanation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            'artifact': self.artifact_ref,
            'component': self.component_ref,
            'kind': self.component_kind,
            'outcome': self.outcome,
            'uses': [u.to_dict() for u in self.uses],
            'explanation': self.explanation,
        }


@dataclass(frozen=True)
class ComponentSummary:
    """A subject aggregated across every artifact that contains it."""

    identity: str
    name: str
    version: Optional[str]
    component_kind: str
    outcome: str
    records: Tuple[ComponentRecord, ...]
    explanation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            'identity': self.identity,
            'name': self.name,
            'version': self.version,
            'kind': self.component_kind,
            'outcome': self.outcome,
            'records': [r.to_dict() for r in self.records],
            'explanation': self.explanation,
        }


@dataclass(frozen=True)
class ArtifactSummary:
    """The artifact-level roll-up for one BOM and deployment context."""

    artifact_ref: str
    name: str
    version: Optional[str]
    deployment_role: str
    runtime_scope: str
    deployment_status: str
    component_count: int
    service_count: int
    usage_count: int
    approved_count: int
    denied_count: int
    unverified_count: int
    unassessed_count: int
    finding_count: int
    compliant: bool
    subjects: Tuple[str, ...]
    explanation: str

    @property
    def outcome(self) -> str:
        if not self.compliant:
            return OUTCOME_DENIED
        if self.usage_count == 0:
            return OUTCOME_UNASSESSED
        return OUTCOME_APPROVED

    def to_dict(self) -> Dict[str, Any]:
        return {
            'artifact': self.artifact_ref,
            'name': self.name,
            'version': self.version,
            'deploymentRole': self.deployment_role,
            'runtimeScope': self.runtime_scope,
            'deploymentStatus': self.deployment_status,
            'outcome': self.outcome,
            'counts': {
                'components': self.component_count,
                'services': self.service_count,
                'usages': self.usage_count,
                'approved': self.approved_count,
                'denied': self.denied_count,
                'unverified': self.unverified_count,
                'unassessed': self.unassessed_count,
                'findings': self.finding_count,
            },
            'compliant': self.compliant,
            'subjects': list(self.subjects),
            'explanation': self.explanation,
        }


@dataclass(frozen=True)
class AuditReport:
    """Deterministic, self-describing result of a compliance audit."""

    artifacts: Tuple[ArtifactSummary, ...] = field(default_factory=tuple)
    components: Tuple[ComponentSummary, ...] = field(default_factory=tuple)
    services: Tuple[ComponentSummary, ...] = field(default_factory=tuple)
    findings: Tuple[Finding, ...] = field(default_factory=tuple)

    @property
    def compliant(self) -> bool:
        return all(a.compliant for a in self.artifacts) and not any(
            f.severity == SEVERITY_ERROR for f in self.findings)

    def to_dict(self) -> Dict[str, Any]:
        return {
            'schema': AUDIT_SCHEMA,
            'conclusion': OUTCOME_APPROVED if self.compliant else OUTCOME_DENIED,
            'artifacts': [a.to_dict() for a in self.artifacts],
            'components': [c.to_dict() for c in self.components],
            'services': [s.to_dict() for s in self.services],
            'findings': [f.to_dict() for f in self.findings],
        }

    def to_text(self) -> str:
        lines = [f'Compliance audit: {"COMPLIANT" if self.compliant else "NON-COMPLIANT"}',
                 f'Artifacts ({len(self.artifacts)})']
        for artifact in self.artifacts:
            lines.append(f'- {artifact.artifact_ref}: {artifact.outcome.upper()} — {artifact.explanation}')
        lines.append(f'Components ({len(self.components)})')
        for component in self.components:
            lines.append(f'- {component.identity} [{component.component_kind}]: {component.outcome.upper()}')
            for record in component.records:
                lines.append(f'  - {record.explanation}')
        lines.append(f'Services ({len(self.services)})')
        for service in self.services:
            lines.append(f'- {service.identity} [{service.component_kind}]: {service.outcome.upper()}')
            for record in service.records:
                lines.append(f'  - {record.explanation}')
        lines.append(f'Findings ({len(self.findings)})')
        for finding in self.findings:
            lines.append(f'- [{finding.severity}] {finding.code} [{finding.subject_ref}]: {finding.message}')
        return '\n'.join(lines)


def combine_outcomes(outcomes: Iterable[str]) -> str:
    """Roll up individual outcomes without depending on input order."""

    values = set(outcomes)
    if OUTCOME_DENIED in values:
        return OUTCOME_DENIED
    if OUTCOME_UNVERIFIED in values:
        return OUTCOME_UNVERIFIED
    if OUTCOME_APPROVED in values:
        return OUTCOME_APPROVED
    return OUTCOME_UNASSESSED
