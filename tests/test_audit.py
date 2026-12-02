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

from io import StringIO
from json import dumps as json_dumps
from pathlib import Path
from typing import List, Optional, Tuple
from unittest import TestCase

from packageurl import PackageURL

from cyclonedx.audit import (
    Approval,
    AuditArtifact,
    Decision,
    Deployment,
    DeploymentStatus,
    Usage,
    audit_artifacts,
    audit_from_manifest,
)
from cyclonedx.audit.cli import main as audit_main
from cyclonedx.audit.model import OUTCOME_APPROVED, OUTCOME_DENIED, OUTCOME_UNVERIFIED
from cyclonedx.model.bom import Bom, BomMetaData
from cyclonedx.model.bom_ref import BomRef
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model.dependency import Dependency
from cyclonedx.model.service import Service


LIB_REF = 'lib:cyclonedx-python-lib'
LIB_PURL = 'pkg:pypi/cyclonedx-python-lib@11.12.0'
EXAMPLE_MANIFEST = Path(__file__).resolve().parent.parent / 'examples' / 'compliance' / 'audit-manifest.json'


def _component(ref: str, name: str, version: str = '1.0.0', *,
               purl: Optional[str] = None) -> Component:
    return Component(
        type=ComponentType.LIBRARY,
        bom_ref=ref,
        name=name,
        version=version,
        purl=PackageURL.from_string(purl) if purl else None,
    )


def _dependency(ref: str, children: Tuple[str, ...] = ()) -> Dependency:
    return Dependency(ref=BomRef(ref), dependencies=[Dependency(ref=BomRef(child)) for child in children])


def _bom(root_ref: str, components: List[Component],
         edges: List[Tuple[str, Tuple[str, ...]]], services: Optional[List[Service]] = None) -> Bom:
    return Bom(
        metadata=BomMetaData(component=Component(
            type=ComponentType.APPLICATION, bom_ref=root_ref, name=f'{root_ref}-app', version='1.0.0')),
        components=components,
        services=services or [],
        dependencies=[_dependency(parent, children) for parent, children in edges],
    )


def _deployment(ref: str, role: str = 'business-process', scope: str = 'production',
                status: DeploymentStatus = DeploymentStatus.ACTIVE) -> Deployment:
    return Deployment(artifact_ref=ref, deployment_role=role, runtime_scope=scope, status=status)


def _approval(component: str, caller: str, purpose: str, *, scope: str = 'production',
              role: str = 'business-process', decision: Decision = Decision.APPROVED,
              reference: str = '', artifact: str = '') -> Approval:
    return Approval(component_ref=component, caller_ref=caller, purpose=purpose,
                    runtime_scope=scope, deployment_role=role, decision=decision,
                    reference=reference, artifact_ref=artifact)


class TestComplianceAudit(TestCase):

    def test_cli_emits_deterministic_json_for_local_bom(self) -> None:
        output = StringIO()
        exit_code = audit_main(['--input', str(EXAMPLE_MANIFEST), '--format', 'json'], stdout=output)
        self.assertEqual(0, exit_code)
        report = audit_from_manifest(EXAMPLE_MANIFEST)
        self.assertEqual(json_dumps(report.to_dict(), indent=2, sort_keys=True), output.getvalue().rstrip())

    def test_local_manifest_authorizes_each_deployment_separately(self) -> None:
        report = audit_from_manifest(EXAMPLE_MANIFEST)
        self.assertTrue(report.compliant)
        artifact_refs = {artifact.artifact_ref for artifact in report.artifacts}
        self.assertEqual({'app:main-process', 'tool:ops-retired'}, artifact_refs)
        library = next(c for c in report.components if 'cyclonedx-python-lib' in c.identity)
        self.assertEqual(OUTCOME_APPROVED, library.outcome)
        self.assertEqual(2, len(library.records))
        approvals = {use.approvals[0] for record in library.records for use in record.uses}
        self.assertEqual({'AP-MAIN-001', 'AP-RETIRED-001'}, approvals)
        retired = next(a for a in report.artifacts if a.artifact_ref == 'tool:ops-retired')
        self.assertEqual(DeploymentStatus.DECOMMISSIONED.value, retired.deployment_status)
        self.assertEqual(2, retired.approved_count)
        service = next(c for c in report.services if c.outcome != 'unassessed')
        self.assertEqual(OUTCOME_APPROVED, service.outcome)

    def test_main_process_approval_does_not_cover_retired_tool(self) -> None:
        main_bom = _bom('app:main', [
            _component(LIB_REF, 'cyclonedx-python-lib', purl=LIB_PURL)
        ], [('app:main', (LIB_REF,))])
        tool_bom = _bom('tool:retired', [
            _component(LIB_REF, 'cyclonedx-python-lib', purl=LIB_PURL)
        ], [('tool:retired', (LIB_REF,))])
        artifacts = (
            AuditArtifact(main_bom, _deployment('app:main'), (Usage('app:main', LIB_REF, 'runtime'),)),
            AuditArtifact(tool_bom, _deployment('tool:retired', 'operations-tool', 'decommissioned',
                                                DeploymentStatus.DECOMMISSIONED),
                          (Usage('tool:retired', LIB_REF, 'decommission'),)),
        )
        approvals = (_approval(LIB_REF, 'app:main', 'runtime', reference='AP-MAIN', artifact='app:main'),)
        report = audit_artifacts(artifacts, approvals)
        self.assertFalse(report.compliant)
        main = next(a for a in report.artifacts if a.artifact_ref == 'app:main')
        tool = next(a for a in report.artifacts if a.artifact_ref == 'tool:retired')
        self.assertTrue(main.compliant)
        self.assertEqual(1, main.approved_count)
        self.assertFalse(tool.compliant)
        self.assertEqual(1, tool.denied_count)
        codes = {finding.code for finding in report.findings}
        self.assertIn('missing-approval', codes)
        library = next(c for c in report.components if 'cyclonedx-python-lib' in c.identity)
        self.assertEqual(OUTCOME_DENIED, library.outcome)

    def test_missing_dependency_relation_is_reported(self) -> None:
        bom = _bom('app:main', [_component(LIB_REF, 'lib')], [('app:main', ('missing:ghost',))])
        artifact = AuditArtifact(bom, _deployment('app:main'), (Usage('app:main', LIB_REF, 'runtime'),))
        report = audit_artifacts((artifact,), (_approval(LIB_REF, 'app:main', 'runtime'),))
        codes = {finding.code for finding in report.findings}
        self.assertIn('missing-dependency-edge', codes)
        self.assertIn('dangling-dependency', codes)
        self.assertFalse(report.compliant)
        library = next(c for c in report.components if c.identity.startswith('component:/lib'))
        self.assertEqual(OUTCOME_UNVERIFIED, library.outcome)

    def test_dependency_cycle_is_reported_without_recursion(self) -> None:
        components = [_component('cycle:a', 'a'), _component('cycle:b', 'b')]
        bom = _bom('app:main', components, [
            ('app:main', ('cycle:a',)),
            ('cycle:a', ('cycle:b',)),
            ('cycle:b', ('cycle:a',)),
        ])
        report = audit_artifacts((AuditArtifact(bom, _deployment('app:main')),), ())
        cycle_findings = [f for f in report.findings if f.code == 'dependency-cycle']
        self.assertEqual(1, len(cycle_findings))
        self.assertEqual('dependency cycle detected: cycle:a -> cycle:b -> cycle:a',
                         cycle_findings[0].message)
        self.assertFalse(report.compliant)

    def test_denied_approval_wins_over_conflicting_approval(self) -> None:
        bom = _bom('app:main', [_component(LIB_REF, 'lib')], [('app:main', (LIB_REF,))])
        artifact = AuditArtifact(bom, _deployment('app:main'), (Usage('app:main', LIB_REF, 'runtime'),))
        approvals = (
            _approval(LIB_REF, 'app:main', 'runtime', reference='AP-OK'),
            _approval(LIB_REF, 'app:main', 'runtime', decision=Decision.DENIED, reference='AP-DENY'),
        )
        report = audit_artifacts((artifact,), approvals)
        codes = {finding.code for finding in report.findings}
        self.assertIn('approval-denied', codes)
        self.assertIn('conflicting-approvals', codes)
        library = next(c for c in report.components if c.identity.startswith('component:/lib'))
        self.assertEqual(OUTCOME_DENIED, library.outcome)

    def test_input_order_does_not_change_conclusions(self) -> None:
        components = [
            _component(LIB_REF, 'cyclonedx-python-lib', purl=LIB_PURL),
            _component('lib:other', 'other'),
        ]
        services = [Service(name='report-service', bom_ref='svc:report')]
        bom = _bom('app:main', components, [
            ('app:main', (LIB_REF, 'svc:report')),
            ('lib:other', ()),
        ], services)
        usage_a = Usage('app:main', LIB_REF, 'runtime')
        usage_b = Usage('app:main', 'svc:report', 'reporting')
        approval_a = _approval(LIB_REF, 'app:main', 'runtime', reference='AP-A', artifact='app:main')
        approval_b = _approval('svc:report', 'app:main', 'reporting', reference='AP-B', artifact='app:main')
        first = audit_artifacts(
            (AuditArtifact(bom, _deployment('app:main'), (usage_a, usage_b)),),
            (approval_a, approval_b),
        )
        second = audit_artifacts(
            (AuditArtifact(bom, _deployment('app:main'), (usage_b, usage_a)),),
            (approval_b, approval_a),
        )
        self.assertEqual(json_dumps(first.to_dict(), sort_keys=True),
                         json_dumps(second.to_dict(), sort_keys=True))
        self.assertTrue(first.compliant)

    def test_incomplete_usage_is_unverified(self) -> None:
        bom = _bom('app:main', [_component(LIB_REF, 'lib')], [('app:main', (LIB_REF,))])
        artifact = AuditArtifact(bom, _deployment('app:main'), (Usage('app:main', LIB_REF, ''),))
        report = audit_artifacts((artifact,), (_approval(LIB_REF, 'app:main', 'runtime'),))
        self.assertIn('missing-usage-purpose', {finding.code for finding in report.findings})
        library = next(c for c in report.components if c.identity.startswith('component:/lib'))
        self.assertEqual(OUTCOME_UNVERIFIED, library.outcome)
