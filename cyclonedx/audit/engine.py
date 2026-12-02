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

"""Compliance audit engine for component, dependency, and service models."""

from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from ..model.bom import Bom
from ._inspect import BomInspection, inspect_bom
from .model import (
    OUTCOME_APPROVED,
    OUTCOME_DENIED,
    OUTCOME_UNVERIFIED,
    SEVERITY_ERROR,
    SEVERITY_INFO,
    SEVERITY_WARNING,
    Approval,
    ArtifactSummary,
    AuditArtifact,
    AuditReport,
    ComponentRecord,
    ComponentSummary,
    Decision,
    Deployment,
    DeploymentStatus,
    Finding,
    Usage,
    UseAssessment,
    combine_outcomes,
)


@dataclass
class _ArtifactWork:
    artifact: AuditArtifact
    inspection: BomInspection
    assessments: List[UseAssessment]
    findings: List[Finding]
    summary: ArtifactSummary


def _finding(artifact_ref: str, code: str, severity: str, subject_ref: str, message: str) -> Finding:
    return Finding(code=code, severity=severity, artifact_ref=artifact_ref,
                   subject_ref=subject_ref, message=message)


def _approval_key(approval: Approval) -> Tuple[str, str, str, str, str, str, str, str]:
    return (approval.component_ref, approval.caller_ref, approval.purpose, approval.runtime_scope,
            approval.deployment_role, approval.artifact_ref, approval.decision_value, approval.label)


def _usage_key(usage: Usage) -> Tuple[str, str, str]:
    return (usage.caller_ref, usage.component_ref, usage.purpose)


def _context_string(deployment: Deployment, usage: Usage) -> str:
    return (f"caller {usage.caller_ref or '<missing>'} used component {usage.component_ref or '<missing>'} "
            f"for purpose '{usage.purpose or '<missing>'}' in runtime scope "
            f"'{deployment.runtime_scope or '<missing>'}' under deployment role "
            f"'{deployment.deployment_role or '<missing>'}' (status {deployment.status_value})")


def _matching_approvals(usage: Usage, deployment: Deployment,
                        approvals: Sequence[Approval]) -> List[Approval]:
    return [a for a in approvals
            if a.component_ref == usage.component_ref
            and a.caller_ref == usage.caller_ref
            and a.purpose == usage.purpose
            and a.runtime_scope == deployment.runtime_scope
            and a.deployment_role == deployment.deployment_role
            and (not a.artifact_ref or a.artifact_ref == deployment.artifact_ref)]


def _other_component_approvals(usage: Usage, deployment: Deployment,
                               approvals: Sequence[Approval]) -> str:
    others = sorted({a.label for a in approvals
                     if a.component_ref == usage.component_ref
                     and a.artifact_ref in ('', deployment.artifact_ref)
                     and a not in _matching_approvals(usage, deployment, approvals)})
    if not others:
        return ''
    shown = ', '.join(others[:3])
    suffix = f' (and {len(others) - 3} more)' if len(others) > 3 else ''
    return f' Other approvals for this component do not match this caller/purpose/scope/role: {shown}{suffix}.'


def _relation_findings(usage: Usage, artifact_ref: str,
                       inspection: BomInspection) -> Tuple[List[Finding], bool]:
    findings: List[Finding] = []
    valid = True
    if not usage.purpose:
        findings.append(_finding(artifact_ref, 'missing-usage-purpose', SEVERITY_ERROR, usage.component_ref,
                                 'a usage record without a purpose cannot be authorized'))
        valid = False
    if not usage.component_ref or usage.component_ref not in inspection.by_ref:
        findings.append(_finding(artifact_ref, 'unknown-usage-target', SEVERITY_ERROR, usage.component_ref,
                                 f'usage target {usage.component_ref or "<missing>"} is not present in the BOM'))
        valid = False
    if not usage.caller_ref or usage.caller_ref not in inspection.by_ref:
        findings.append(_finding(artifact_ref, 'unknown-usage-caller', SEVERITY_ERROR, usage.caller_ref,
                                 f'usage caller {usage.caller_ref or "<missing>"} is not present in the BOM'))
        valid = False
    if valid and usage.component_ref not in inspection.edges.get(usage.caller_ref, set()):
        findings.append(_finding(artifact_ref, 'missing-dependency-edge', SEVERITY_ERROR, usage.component_ref,
                                 f'no dependency relationship records {usage.caller_ref} -> '
                                 f'{usage.component_ref}'))
        valid = False
    return findings, valid


def _assess_usage(usage: Usage, artifact: AuditArtifact, inspection: BomInspection,
                  approvals: Sequence[Approval]) -> Tuple[UseAssessment, List[Finding]]:
    artifact_ref = artifact.deployment.artifact_ref
    deployment = artifact.deployment
    findings, relation_valid = _relation_findings(usage, artifact_ref, inspection)
    target = inspection.by_ref.get(usage.component_ref)
    candidates = _matching_approvals(usage, deployment, approvals)
    labels = tuple(sorted({a.label for a in candidates}))
    context = _context_string(deployment, usage)
    if not relation_valid:
        outcome = OUTCOME_UNVERIFIED
        explanation = f'not verifiable: {context}; the recorded relationship is incomplete.'
    elif candidates:
        denied = [a for a in candidates if a.decision_value != Decision.APPROVED.value]
        invalid = [a for a in denied if a.decision_value != Decision.DENIED.value]
        if invalid:
            outcome = OUTCOME_UNVERIFIED
            findings.append(_finding(artifact_ref, 'invalid-approval-decision', SEVERITY_ERROR,
                                     usage.component_ref,
                                     f'approval {invalid[0].label} has unsupported decision '
                                     f'{invalid[0].decision_value!r}'))
            explanation = f'not verifiable: {context}; approval {invalid[0].label} has an invalid decision.'
        elif denied:
            outcome = OUTCOME_DENIED
            findings.append(_finding(artifact_ref, 'approval-denied', SEVERITY_ERROR, usage.component_ref,
                                     f'denied approval {denied[0].label} matches {context}'))
            explanation = f'not authorized: {context}; matched denied approval {denied[0].label}.'
            if any(a.decision_value == Decision.APPROVED.value for a in candidates):
                findings.append(_finding(artifact_ref, 'conflicting-approvals', SEVERITY_ERROR,
                                         usage.component_ref,
                                         f'both approved and denied records match {context}; denial wins'))
                explanation += ' Conflicting approved records also match; the denial is applied.'
        else:
            outcome = OUTCOME_APPROVED
            explanation = (f'authorized: {context}; matched approval(s) '
                           f'{", ".join(labels)}.')
    else:
        outcome = OUTCOME_DENIED
        findings.append(_finding(artifact_ref, 'missing-approval', SEVERITY_ERROR, usage.component_ref,
                                 f'no approval matches {context}'))
        explanation = f'not authorized: {context}; no approval matches this exact context.'
        explanation += _other_component_approvals(usage, deployment, approvals)
    assessment = UseAssessment(
        artifact_ref=artifact_ref,
        component_ref=usage.component_ref,
        component_name=target.name if target else usage.component_ref,
        component_kind=target.kind if target else 'unknown',
        caller_ref=usage.caller_ref,
        purpose=usage.purpose,
        runtime_scope=deployment.runtime_scope,
        deployment_role=deployment.deployment_role,
        deployment_status=deployment.status_value,
        outcome=outcome,
        approvals=labels,
        explanation=explanation,
    )
    return assessment, findings


def _deployment_findings(artifact: AuditArtifact, inspection: BomInspection) -> List[Finding]:
    deployment = artifact.deployment
    artifact_ref = deployment.artifact_ref
    findings: List[Finding] = []
    if not deployment.deployment_role:
        findings.append(_finding(artifact_ref, 'incomplete-deployment', SEVERITY_ERROR, artifact_ref,
                                 'deployment role is required to scope approvals'))
    if not deployment.runtime_scope:
        findings.append(_finding(artifact_ref, 'incomplete-deployment', SEVERITY_ERROR, artifact_ref,
                                 'runtime scope is required to scope approvals'))
    known_status = {s.value for s in DeploymentStatus}
    if deployment.status_value not in known_status:
        findings.append(_finding(artifact_ref, 'unknown-deployment-status', SEVERITY_WARNING, artifact_ref,
                                 f'deployment status {deployment.status_value!r} is not recognized'))
    if deployment.status_value in {'decommissioned', 'disabled', 'retired'}:
        findings.append(_finding(artifact_ref, 'inactive-deployment', SEVERITY_INFO, artifact_ref,
                                 f'artifact is recorded as {deployment.status_value}; recorded usages are still '
                                 'checked against their own approvals'))
    if inspection.root is None or not inspection.root.ref:
        return findings
    if artifact_ref != inspection.root.ref:
        findings.append(_finding(artifact_ref, 'deployment-artifact-mismatch', SEVERITY_ERROR, artifact_ref,
                                 f'deployment names artifact {artifact_ref!r} but BOM metadata.component is '
                                 f'{inspection.root.ref!r}'))
    return findings


def _record_explanation(record: ComponentRecord) -> str:
    if not record.uses:
        return f'{record.artifact_ref}: no recorded caller/purpose, so no authorization was evaluated'
    outcomes = ', '.join(f'{u.caller_ref}->{u.component_ref} for {u.purpose}: {u.outcome}'
                         for u in record.uses)
    return f'{record.artifact_ref}: {outcomes}'


def _subject_records(work: _ArtifactWork) -> Dict[str, ComponentRecord]:
    records: Dict[str, ComponentRecord] = {}
    by_ref: Dict[str, List[UseAssessment]] = {}
    for assessment in work.assessments:
        by_ref.setdefault(assessment.component_ref, []).append(assessment)
    for position, subject in enumerate(work.inspection.subjects):
        uses = tuple(sorted(by_ref.get(subject.ref, ()), key=lambda u: (u.caller_ref, u.purpose)))
        record = ComponentRecord(
            artifact_ref=work.artifact.deployment.artifact_ref,
            component_ref=subject.ref or subject.identity,
            component_kind=subject.kind,
            outcome=combine_outcomes(u.outcome for u in uses),
            uses=uses,
            explanation='',
        )
        records[f'{subject.identity}|{subject.ref}|{subject.kind}|{position}'] = record
    known_refs = set(work.inspection.by_ref)
    for ref, uses in sorted(by_ref.items()):
        if ref in known_refs:
            continue
        record = ComponentRecord(
            artifact_ref=work.artifact.deployment.artifact_ref,
            component_ref=ref,
            component_kind='unknown',
            outcome=combine_outcomes(u.outcome for u in uses),
            uses=tuple(sorted(uses, key=lambda u: (u.caller_ref, u.purpose))),
            explanation='',
        )
        records[f'unknown:{ref}|{ref}'] = record
    return {key: ComponentRecord(record.artifact_ref, record.component_ref, record.component_kind,
                                 record.outcome, record.uses, _record_explanation(record))
            for key, record in records.items()}


def _artifact_summary(artifact: AuditArtifact, inspection: BomInspection,
                      assessments: Sequence[UseAssessment], findings: Sequence[Finding]) -> ArtifactSummary:
    deployment = artifact.deployment
    counts = {outcome: 0 for outcome in (OUTCOME_APPROVED, OUTCOME_DENIED, OUTCOME_UNVERIFIED)}
    for assessment in assessments:
        counts[assessment.outcome] = counts.get(assessment.outcome, 0) + 1
    assessed_refs = {a.component_ref for a in assessments}
    unassessed = sum(1 for s in inspection.subjects if s.ref and s.ref not in assessed_refs)
    components = sum(1 for s in inspection.subjects if s.kind == 'component')
    services = sum(1 for s in inspection.subjects if s.kind == 'service')
    errors = sum(1 for f in findings if f.severity == SEVERITY_ERROR)
    compliant = errors == 0 and counts[OUTCOME_DENIED] == 0 and counts[OUTCOME_UNVERIFIED] == 0
    total = len(assessments)
    usage_text = (f'{counts[OUTCOME_APPROVED]}/{total} recorded usages approved; '
                  f'{counts[OUTCOME_DENIED]} denied and {counts[OUTCOME_UNVERIFIED]} unverified')
    if total == 0:
        usage_text = 'no recorded usages to authorize'
    explanation = (f'{usage_text}; deployment role={deployment.deployment_role or "<missing>"}, '
                   f'runtime scope={deployment.runtime_scope or "<missing>"}, '
                   f'status={deployment.status_value}; {components} components, {services} services, '
                   f'{len(findings)} findings')
    return ArtifactSummary(
        artifact_ref=deployment.artifact_ref,
        name=inspection.root.name if inspection.root else deployment.artifact_ref,
        version=inspection.root.version if inspection.root else None,
        deployment_role=deployment.deployment_role,
        runtime_scope=deployment.runtime_scope,
        deployment_status=deployment.status_value,
        component_count=components,
        service_count=services,
        usage_count=total,
        approved_count=counts[OUTCOME_APPROVED],
        denied_count=counts[OUTCOME_DENIED],
        unverified_count=counts[OUTCOME_UNVERIFIED],
        unassessed_count=unassessed,
        finding_count=len(findings),
        compliant=compliant,
        subjects=tuple(s.identity for s in inspection.subjects),
        explanation=explanation,
    )


def _audit_one(artifact: AuditArtifact, approvals: Sequence[Approval]) -> _ArtifactWork:
    artifact_ref = artifact.deployment.artifact_ref
    inspection = inspect_bom(artifact.bom, artifact_ref)
    findings = list(inspection.findings)
    findings.extend(_deployment_findings(artifact, inspection))
    unique_usages = sorted({_usage_key(u): u for u in artifact.usages}.values())
    assessments: List[UseAssessment] = []
    for usage in unique_usages:
        assessment, usage_findings = _assess_usage(usage, artifact, inspection, approvals)
        assessments.append(assessment)
        findings.extend(usage_findings)
    findings = sorted(set(findings))
    summary = _artifact_summary(artifact, inspection, assessments, findings)
    return _ArtifactWork(artifact, inspection, assessments, findings, summary)


def _component_summaries(works: Sequence[_ArtifactWork]) -> Tuple[ComponentSummary, ...]:
    grouped: Dict[str, List[ComponentRecord]] = {}
    metadata: Dict[str, Tuple[str, Optional[str], str]] = {}
    for work in works:
        for record in _subject_records(work).values():
            identity = record.component_ref if record.component_kind == 'unknown' else (
                next((s.identity for s in work.inspection.subjects
                      if s.ref == record.component_ref or (not s.ref and s.identity == record.component_ref)),
                     record.component_ref))
            subject = next((s for s in work.inspection.subjects
                            if s.ref == record.component_ref or (not s.ref and s.identity == record.component_ref)),
                           None)
            grouped.setdefault(identity, []).append(record)
            metadata.setdefault(identity, (subject.name if subject else record.component_ref,
                                           subject.version if subject else None,
                                           record.component_kind))
    summaries: List[ComponentSummary] = []
    for identity in sorted(grouped):
        records = tuple(sorted(grouped[identity],
                               key=lambda r: (r.artifact_ref, r.component_ref, r.component_kind)))
        outcome = combine_outcomes(r.outcome for r in records)
        name, version, kind = metadata[identity]
        places = '; '.join(f'{r.artifact_ref}={r.outcome}' for r in records)
        explanation = (f'{outcome.upper()} over {len(records)} artifact record(s) ({places}); '
                       'approvals are evaluated per caller, purpose, runtime scope, and deployment role, '
                       'never by component identity alone')
        summaries.append(ComponentSummary(identity, name, version, kind, outcome, records, explanation))
    return tuple(summaries)


def _approval_findings(works: Sequence[_ArtifactWork], approvals: Sequence[Approval]) -> List[Finding]:
    findings: List[Finding] = []
    artifact_refs = {w.summary.artifact_ref for w in works}
    all_refs: Set[str] = set()
    for work in works:
        all_refs.update(work.inspection.by_ref)
    usages = [(u, w) for w in works for u in w.assessments]
    for approval in approvals:
        if not approval.component_ref or not approval.caller_ref or not approval.purpose \
                or not approval.runtime_scope or not approval.deployment_role:
            findings.append(_finding(approval.artifact_ref or '', 'incomplete-approval', SEVERITY_ERROR,
                                     approval.component_ref,
                                     f'approval {approval.label} is missing a context field'))
        if approval.artifact_ref and approval.artifact_ref not in artifact_refs:
            findings.append(_finding(approval.artifact_ref, 'unknown-approval-artifact', SEVERITY_ERROR,
                                     approval.component_ref,
                                     f'approval {approval.label} names an artifact that was not audited'))
        relevant_refs = all_refs if not approval.artifact_ref else {
            ref for work in works if work.summary.artifact_ref == approval.artifact_ref
            for ref in work.inspection.by_ref}
        if approval.component_ref not in relevant_refs:
            findings.append(_finding(approval.artifact_ref or '', 'unknown-approval-target', SEVERITY_ERROR,
                                     approval.component_ref,
                                     f'approval {approval.label} names a component absent from the audited BOM'))
        if approval.caller_ref not in relevant_refs:
            findings.append(_finding(approval.artifact_ref or '', 'unknown-approval-caller', SEVERITY_ERROR,
                                     approval.caller_ref,
                                     f'approval {approval.label} names a caller absent from the audited BOM'))
        matched = [usage for usage, work in usages
                   if usage.component_ref == approval.component_ref
                   and usage.caller_ref == approval.caller_ref
                   and usage.purpose == approval.purpose
                   and usage.runtime_scope == approval.runtime_scope
                   and usage.deployment_role == approval.deployment_role
                   and (not approval.artifact_ref or approval.artifact_ref == usage.artifact_ref)]
        if not matched:
            findings.append(_finding(approval.artifact_ref or '', 'unused-approval', SEVERITY_WARNING,
                                     approval.component_ref,
                                     f'approval {approval.label} does not authorize any recorded usage'))
    return findings


def _duplicate_artifact_findings(artifacts: Sequence[AuditArtifact]) -> List[Finding]:
    refs = [a.deployment.artifact_ref for a in artifacts]
    findings: List[Finding] = []
    for ref in sorted({ref for ref in refs if refs.count(ref) > 1}):
        findings.append(_finding(ref, 'duplicate-artifact', SEVERITY_ERROR, ref,
                                 f'artifact {ref} is declared more than once; conclusions would be ambiguous'))
    return findings


def audit_artifacts(artifacts: Iterable[AuditArtifact], approvals: Iterable[Approval]) -> AuditReport:
    """Audit BOM artifacts against context-bound approvals.

    The returned report is stable for a given set of inputs: artifacts, usages,
    approvals, findings, and summaries are all sorted by content before rendering.
    """

    artifact_list = sorted(artifacts, key=lambda a: (a.deployment.artifact_ref,
                                                      str(a.bom.serial_number), a.bom.version))
    approval_list = tuple(sorted(approvals, key=_approval_key))
    global_findings: List[Finding] = _duplicate_artifact_findings(artifact_list)
    works = [_audit_one(artifact, approval_list) for artifact in artifact_list]
    global_findings.extend(_approval_findings(works, approval_list))
    findings = tuple(sorted(set(f for work in works for f in work.findings) | set(global_findings)))
    summaries = _component_summaries(works)
    return AuditReport(
        artifacts=tuple(sorted((w.summary for w in works), key=lambda a: a.artifact_ref)),
        components=tuple(s for s in summaries if s.component_kind != 'service'),
        services=tuple(s for s in summaries if s.component_kind == 'service'),
        findings=findings,
    )


def audit_bom(bom: Bom, *, deployment: Deployment, approvals: Iterable[Approval],
              usages: Iterable[Usage] = ()) -> AuditReport:
    """Convenience entry point for auditing one BOM artifact."""

    return audit_artifacts((AuditArtifact(bom=bom, deployment=deployment, usages=tuple(usages)),),
                           approvals)
