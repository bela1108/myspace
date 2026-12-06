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

import io
import json
import unittest
import xml.etree.ElementTree as XmlElementTree
from typing import List, Optional, Tuple

from cyclonedx.model import Property
from cyclonedx.model.bom import Bom, BomMetaData
from cyclonedx.model.component import Component, ComponentScope, ComponentType
from cyclonedx.model.installation import (
    Approval,
    ApprovalKind,
    ApprovalStatus,
    InstallationPolicy,
    InstallChannel,
    POLICY_PROPERTY_NAME,
    ReviewOutcome,
    analyze_installation,
    annotate_bom,
    InstallationAnalysis,
)
from cyclonedx.output.json import JsonV1Dot7
from cyclonedx.output.xml import XmlV1Dot7

ROOT = 'release-root'
RUNTIME = 'runtime-agent'
TEST_HARNESS = 'test-harness'
GATEWAY = 'shared-gateway'
ACCELERATOR = 'optional-accelerator'
TEST_REPORTER = 'test-only-reporter'
DEV_LINTER = 'dev-linter'
DEV_HELPER = 'dev-helper'


def make_component(
    ref: str,
    name: str,
    scope: Optional[ComponentScope] = None,
    properties: Optional[List[Property]] = None,
) -> Component:
    return Component(
        type=ComponentType.LIBRARY,
        name=name,
        bom_ref=ref,
        scope=scope,
        properties=properties,
    )


def build_diamond() -> Tuple[Bom, InstallationPolicy, InstallationAnalysis]:
    """Build the scenario diamond graph.

    release-root
      |-- runtime-agent (release/install branch, upgraded manifest)
      |      |-- shared-gateway  (release path; required on this branch)
      |      -- optional-accelerator (optional release package, approved)
      -- test-harness (development/test-only branch)
             |-- shared-gateway  (test path; optional scope on this branch)
             |-- test-only-reporter (dev-only leaf)
             -- dev-linter <-> dev-helper (development-only cycle)

    shared-gateway carries only a development approval, so it must trigger
    the independent production review. Every development-only node must stay
    out of the production queue.
    """
    root_component = make_component(ROOT, 'Release Product', ComponentScope.REQUIRED)
    runtime_component = make_component(RUNTIME, 'Runtime Agent', ComponentScope.REQUIRED)
    test_component = make_component(TEST_HARNESS, 'Test Harness', ComponentScope.OPTIONAL)
    gateway_component = make_component(GATEWAY, 'Shared Security Gateway', ComponentScope.REQUIRED)
    accelerator_component = make_component(
        ACCELERATOR, 'Optional Accelerator', ComponentScope.OPTIONAL)
    reporter_component = make_component(TEST_REPORTER, 'Test Only Reporter')
    linter_component = make_component(DEV_LINTER, 'Dev Linter')
    helper_component = make_component(DEV_HELPER, 'Dev Helper')

    bom = Bom(
        metadata=BomMetaData(component=root_component),
        components=[
            runtime_component,
            test_component,
            gateway_component,
            accelerator_component,
            reporter_component,
            linter_component,
            helper_component,
        ],
    )
    bom.register_dependency(root_component, [runtime_component, test_component])
    bom.register_dependency(runtime_component, [gateway_component, accelerator_component])
    bom.register_dependency(
        test_component, [gateway_component, reporter_component, linter_component])
    bom.register_dependency(linter_component, [helper_component])
    bom.register_dependency(helper_component, [linter_component])

    policy = InstallationPolicy()
    policy.classify_edge(ROOT, RUNTIME, channel=InstallChannel.RELEASE)
    policy.classify_edge(
        RUNTIME, GATEWAY, channel=InstallChannel.RELEASE, scope=ComponentScope.REQUIRED)
    policy.classify_edge(
        RUNTIME, ACCELERATOR,
        channel=InstallChannel.RELEASE, optional=True, scope=ComponentScope.OPTIONAL)
    policy.classify_edge(ROOT, TEST_HARNESS, channel=InstallChannel.DEVELOPMENT)
    policy.classify_edge(
        TEST_HARNESS, GATEWAY,
        channel=InstallChannel.DEVELOPMENT, scope=ComponentScope.OPTIONAL)
    policy.classify_edge(TEST_HARNESS, TEST_REPORTER, channel=InstallChannel.DEVELOPMENT)
    policy.classify_edge(TEST_HARNESS, DEV_LINTER, channel=InstallChannel.DEVELOPMENT)
    policy.classify_edge(DEV_LINTER, DEV_HELPER, channel=InstallChannel.DEVELOPMENT)
    policy.classify_edge(DEV_HELPER, DEV_LINTER, channel=InstallChannel.DEVELOPMENT)

    policy.add_approval(Approval(
        ref=GATEWAY, kind=ApprovalKind.DEVELOPMENT, identifier='SEC-DEV-TOOLS-042'))
    policy.add_approval(Approval(
        ref=RUNTIME, kind=ApprovalKind.RELEASE, identifier='REL-RUNTIME-010'))
    policy.add_approval(Approval(
        ref=ACCELERATOR, kind=ApprovalKind.RELEASE, identifier='REL-ACCEL-011'))
    policy.add_approval(Approval(
        ref=TEST_HARNESS, kind=ApprovalKind.DEVELOPMENT, identifier='SEC-DEV-TOOLS-007'))
    policy.add_approval(Approval(
        ref=DEV_LINTER, kind=ApprovalKind.DEVELOPMENT, identifier='SEC-DEV-TOOLS-008'))

    analysis = analyze_installation(bom, policy)
    return bom, policy, analysis


class TestDiamondInstallation(unittest.TestCase):
    def setUp(self) -> None:
        self.bom, self.policy, self.analysis = build_diamond()

    def test_root_resolved_from_release_metadata(self) -> None:
        self.assertEqual(self.analysis.root_ref, ROOT)
        self.assertEqual(self.analysis.root_name, 'Release Product')
        root_reason = self.analysis.reason_for(ROOT)
        self.assertIsNotNone(root_reason)
        self.assertTrue(root_reason.is_root)
        self.assertEqual(root_reason.outcome, ReviewOutcome.RELEASE_ROOT)

    def test_diamond_has_one_test_path_and_one_install_path_to_gateway(self) -> None:
        gateway = self.analysis.reason_for(GATEWAY)
        self.assertIsNotNone(gateway)
        self.assertEqual(len(gateway.paths), 2)
        by_channel = {path.channel: path for path in gateway.paths}
        self.assertEqual(set(by_channel), {InstallChannel.RELEASE, InstallChannel.DEVELOPMENT})
        self.assertEqual(
            by_channel[InstallChannel.RELEASE].refs, [ROOT, RUNTIME, GATEWAY])
        self.assertEqual(
            by_channel[InstallChannel.DEVELOPMENT].refs, [ROOT, TEST_HARNESS, GATEWAY])
        self.assertEqual(
            by_channel[InstallChannel.RELEASE].edge_channels,
            [InstallChannel.RELEASE, InstallChannel.RELEASE])
        self.assertEqual(
            by_channel[InstallChannel.DEVELOPMENT].edge_channels,
            [InstallChannel.DEVELOPMENT, InstallChannel.DEVELOPMENT])

    def test_gateway_triggers_independent_production_review_in_slot_one(self) -> None:
        self.assertEqual(self.analysis.queue_refs(), [GATEWAY])
        queue_item = self.analysis.review_queue[0]
        self.assertEqual(queue_item.slot, 1)
        self.assertEqual(queue_item.ref, GATEWAY)
        self.assertEqual(queue_item.outcome, ReviewOutcome.INDEPENDENT_REVIEW_REQUIRED)
        self.assertEqual(len(queue_item.release_paths), 1)
        self.assertEqual(len(queue_item.development_paths), 1)
        approval_kinds = {(approval.kind, approval.status) for approval in queue_item.approvals}
        self.assertIn((ApprovalKind.DEVELOPMENT, ApprovalStatus.GRANTED), approval_kinds)

        gateway = self.analysis.reason_for(GATEWAY)
        self.assertTrue(gateway.requires_independent_review)
        self.assertEqual(gateway.production_queue_slot, 1)
        self.assertTrue(gateway.release_reachable)
        self.assertTrue(gateway.development_reachable)
        self.assertFalse(gateway.development_only)
        self.assertTrue(gateway.development_approved)
        self.assertFalse(gateway.release_approved)
        self.assertIn('release_approval_missing', gateway.review_codes)
        self.assertIn(
            'development_approval_does_not_count_as_release', gateway.review_codes)

    def test_dev_only_components_do_not_take_production_slots(self) -> None:
        dev_only = set(self.analysis.development_only_refs())
        self.assertEqual(dev_only, {TEST_HARNESS, TEST_REPORTER, DEV_LINTER, DEV_HELPER})
        for ref in dev_only:
            reason = self.analysis.reason_for(ref)
            self.assertIsNotNone(reason)
            self.assertTrue(reason.development_only)
            self.assertFalse(reason.requires_independent_review)
            self.assertIsNone(reason.production_queue_slot)
            self.assertEqual(reason.outcome, ReviewOutcome.DEVELOPMENT_ONLY)

        harness = self.analysis.reason_for(TEST_HARNESS)
        self.assertIn(
            'development_approval_does_not_count_as_release', harness.review_codes)
        reporter = self.analysis.reason_for(TEST_REPORTER)
        self.assertFalse(reporter.development_approved)
        self.assertFalse(reporter.release_approved)

    def test_scope_changes_across_branches_are_recorded(self) -> None:
        gateway = self.analysis.reason_for(GATEWAY)
        self.assertTrue(gateway.scope_changed_across_branches)
        scopes = {observation.scope for observation in gateway.scope_observations}
        self.assertEqual(scopes, {'required', 'optional'})
        release_observation = next(
            observation for observation in gateway.scope_observations
            if observation.channel == InstallChannel.RELEASE)
        development_observation = next(
            observation for observation in gateway.scope_observations
            if observation.channel == InstallChannel.DEVELOPMENT)
        self.assertEqual(release_observation.scope, 'required')
        self.assertEqual(development_observation.scope, 'optional')
        # The release perspective resolves the conservative required scope.
        self.assertEqual(gateway.effective_scope, 'required')
        self.assertTrue(
            any(diagnostic.code == 'scope_varies_across_branches'
                and GATEWAY in diagnostic.refs
                for diagnostic in self.analysis.diagnostics))

    def test_optional_package_is_marked_and_already_approved(self) -> None:
        accelerator = self.analysis.reason_for(ACCELERATOR)
        self.assertTrue(accelerator.optional)
        self.assertTrue(accelerator.release_approved)
        self.assertFalse(accelerator.requires_independent_review)
        self.assertIsNone(accelerator.production_queue_slot)
        self.assertEqual(accelerator.outcome, ReviewOutcome.RELEASE_APPROVED)
        self.assertIn('optional_package', accelerator.review_codes)
        path = accelerator.paths[0]
        self.assertEqual(path.refs, [ROOT, RUNTIME, ACCELERATOR])
        self.assertEqual(path.optional_edges, [1])

    def test_cycle_is_reported_and_does_not_break_traversal(self) -> None:
        cycle_diagnostics = [
            diagnostic for diagnostic in self.analysis.diagnostics
            if diagnostic.code == 'dependency_cycle'
        ]
        self.assertEqual(len(cycle_diagnostics), 1)
        self.assertEqual(set(cycle_diagnostics[0].refs), {DEV_LINTER, DEV_HELPER})
        self.assertEqual(self.analysis.summary.cycle_count, 1)
        for ref in (DEV_LINTER, DEV_HELPER):
            reason = self.analysis.reason_for(ref)
            self.assertTrue(reason.cycle_involved)

    def test_summary_counts(self) -> None:
        summary = self.analysis.summary
        self.assertEqual(summary.component_count, 8)
        self.assertEqual(summary.review_queue_size, 1)
        self.assertEqual(summary.development_only_count, 4)
        self.assertEqual(summary.cycle_count, 1)
        self.assertEqual(summary.scope_variation_count, 1)
        self.assertGreater(summary.release_path_count, 0)
        self.assertGreater(summary.development_path_count, 0)

    def test_bom_convenience_method_matches_module_function(self) -> None:
        fresh = self.bom.installation_analysis(self.policy)
        self.assertEqual(fresh.queue_refs(), [GATEWAY])
        self.assertEqual(
            fresh.reason_for(GATEWAY).production_queue_slot, 1)


class TestApprovalPolicy(unittest.TestCase):
    def test_unapproved_release_leaf_is_queued_without_approval_records(self) -> None:
        root = make_component('root', 'Root')
        leaf = make_component('leaf', 'Leaf')
        bom = Bom(metadata=BomMetaData(component=root), components=[leaf])
        bom.register_dependency(root, [leaf])
        analysis = analyze_installation(bom)
        self.assertEqual(analysis.queue_refs(), ['leaf'])
        item = analysis.review_queue[0]
        self.assertEqual(item.slot, 1)
        self.assertEqual(item.outcome, ReviewOutcome.INDEPENDENT_REVIEW_REQUIRED)
        reason = analysis.reason_for('leaf')
        self.assertTrue(reason.requires_independent_review)
        self.assertFalse(reason.development_approved)
        self.assertFalse(reason.release_approved)

    def test_granted_release_approval_removes_component_from_queue(self) -> None:
        root = make_component('root', 'Root')
        leaf = make_component('leaf', 'Leaf')
        bom = Bom(metadata=BomMetaData(component=root), components=[leaf])
        bom.register_dependency(root, [leaf])
        policy = InstallationPolicy().add_approval(Approval(
            ref='leaf', kind=ApprovalKind.RELEASE, status=ApprovalStatus.GRANTED,
            identifier='REL-1'))
        analysis = analyze_installation(bom, policy)
        self.assertEqual(analysis.queue_refs(), [])
        reason = analysis.reason_for('leaf')
        self.assertTrue(reason.release_approved)
        self.assertFalse(reason.requires_independent_review)
        self.assertEqual(reason.outcome, ReviewOutcome.RELEASE_APPROVED)

    def test_denied_and_pending_release_approvals_still_queue(self) -> None:
        root = make_component('root', 'Root')
        pending = make_component('pending', 'Pending')
        denied = make_component('denied', 'Denied')
        bom = Bom(
            metadata=BomMetaData(component=root), components=[pending, denied])
        bom.register_dependency(root, [pending, denied])
        policy = InstallationPolicy()
        policy.add_approval(Approval(
            ref='pending', kind=ApprovalKind.RELEASE, status=ApprovalStatus.PENDING))
        policy.add_approval(Approval(
            ref='denied', kind=ApprovalKind.RELEASE, status=ApprovalStatus.DENIED))
        analysis = analyze_installation(bom, policy)
        self.assertEqual(analysis.queue_refs(), ['denied', 'pending'])
        self.assertEqual([item.slot for item in analysis.review_queue], [1, 2])

    def test_policy_dict_round_trip_preserves_decisions(self) -> None:
        _, policy, analysis = build_diamond()
        restored = InstallationPolicy.from_dict(policy.to_dict())
        restored_analysis = analyze_installation(_diamond_bom(), restored)
        self.assertEqual(restored_analysis.queue_refs(), analysis.queue_refs())
        gateway = restored_analysis.reason_for(GATEWAY)
        self.assertTrue(gateway.scope_changed_across_branches)
        self.assertEqual(gateway.effective_scope, 'required')


def _diamond_bom() -> Bom:
    bom, _, _ = build_diamond()
    return bom


class TestPolicyHarvest(unittest.TestCase):
    def test_policy_harvests_scopes_and_approval_properties_from_bom(self) -> None:
        root = make_component('harvest-root', 'Harvest Root')
        leaf = make_component(
            'harvest-leaf', 'Harvest Leaf', scope=ComponentScope.OPTIONAL,
            properties=[Property(
                name='cyclonedx:approval:release', value='granted:REL-H-1')])
        bom = Bom(metadata=BomMetaData(component=root), components=[leaf])
        bom.register_dependency(root, [leaf])

        policy = InstallationPolicy.from_bom(bom)
        approvals = policy.approvals_for('harvest-leaf')
        self.assertEqual(len(approvals), 1)
        self.assertEqual(approvals[0].kind, ApprovalKind.RELEASE)
        self.assertEqual(approvals[0].status, ApprovalStatus.GRANTED)
        self.assertEqual(approvals[0].identifier, 'REL-H-1')
        self.assertEqual(policy.default_scope('harvest-leaf'), 'optional')

        analysis = analyze_installation(bom)
        leaf_reason = analysis.reason_for('harvest-leaf')
        self.assertTrue(leaf_reason.release_approved)
        self.assertFalse(leaf_reason.requires_independent_review)
        self.assertEqual(analysis.queue_refs(), [])


class TestDualFormatOutput(unittest.TestCase):
    def setUp(self) -> None:
        self.bom, self.policy, self.analysis = build_diamond()

    def test_report_serializes_to_json_with_nested_paths(self) -> None:
        report = json.loads(self.analysis.as_json())
        self.assertEqual(report['rootRef'], ROOT)
        self.assertEqual(report['reviewQueue'][0]['ref'], GATEWAY)
        reasons = {reason['ref']: reason for reason in report['reasons']}
        gateway = reasons[GATEWAY]
        self.assertTrue(gateway['requiresIndependentReview'])
        self.assertEqual(gateway['productionQueueSlot'], 1)
        channels = {path['channel']: path['refs'] for path in gateway['paths']}
        self.assertEqual(channels['release'], [ROOT, RUNTIME, GATEWAY])
        self.assertEqual(channels['development'], [ROOT, TEST_HARNESS, GATEWAY])
        self.assertNotIn('Path object', self.analysis.as_json())

    def test_report_serializes_to_well_formed_xml(self) -> None:
        report_xml = self.analysis.as_xml(as_string=True, element_name='installationAnalysis')
        root_element = XmlElementTree.fromstring(report_xml)
        self.assertEqual(root_element.tag, 'installationAnalysis')
        self.assertIn(GATEWAY, report_xml)
        self.assertIn('independent_review_required', report_xml)
        self.assertIn('dependency_cycle', report_xml)
        self.assertIn('scope_varies_across_branches', report_xml)
        queue_items = root_element.findall('.//reviewItem')
        self.assertEqual(len(queue_items), 1)
        self.assertEqual(queue_items[0].attrib['ref'], GATEWAY)
        self.assertEqual(queue_items[0].attrib['slot'], '1')
        path_refs = [node.text for node in root_element.findall('.//path/ref')]
        self.assertIn(RUNTIME, path_refs)
        self.assertIn(TEST_HARNESS, path_refs)
        self.assertNotIn('Path object', report_xml)

    def test_annotated_bom_renders_rationale_in_json_and_xml_outputs(self) -> None:
        annotate_bom(self.bom, self.analysis)
        self.assertTrue(self.bom.validate())

        json_text = JsonV1Dot7(self.bom).output_as_string(indent=2)
        json_document = json.loads(json_text)
        self.assertEqual(json_document['bomFormat'], 'CycloneDX')
        self.assertIn('cyclonedx:installation:review-queue', json_text)
        self.assertIn(GATEWAY, json_text)
        self.assertIn('SEC-DEV-TOOLS-042', json_text)
        self.assertIn('cyclonedx:installation:why-paths', json_text)

        xml_text = XmlV1Dot7(self.bom).output_as_string(indent=2)
        xml_document = XmlElementTree.fromstring(xml_text)
        self.assertTrue(xml_document.tag.endswith('bom'))
        self.assertIn('cyclonedx:installation:review-queue', xml_text)
        self.assertIn(GATEWAY, xml_text)
        self.assertIn('SEC-DEV-TOOLS-042', xml_text)
        self.assertIn('cyclonedx:installation:why-paths', xml_text)
        # The queue property value names the single production waiting component.
        queue_property = next(
            prop for prop in xml_document.iter('{http://cyclonedx.org/schema/bom/1.7}property')
            if prop.attrib.get('name') == 'cyclonedx:installation:review-queue')
        self.assertEqual(queue_property.text, GATEWAY)

    def test_policy_round_trips_through_json_and_xml_bom_outputs(self) -> None:
        bom, policy, _ = build_diamond()
        bom.properties.add(Property(
            name=POLICY_PROPERTY_NAME,
            value=json.dumps(policy.to_dict(), ensure_ascii=False),
        ))

        json_document = json.loads(JsonV1Dot7(bom).output_as_string())
        for core_key in ('$schema', 'bomFormat', 'specVersion'):
            json_document.pop(core_key, None)
        json_bom = Bom.from_json(json_document)
        self.assertIsNotNone(json_bom)
        json_analysis = analyze_installation(json_bom)
        self.assertEqual(json_analysis.queue_refs(), [GATEWAY])
        self.assertEqual(json_analysis.reason_for(GATEWAY).production_queue_slot, 1)
        self.assertTrue(json_analysis.reason_for(GATEWAY).scope_changed_across_branches)
        self.assertEqual(
            set(json_analysis.development_only_refs()),
            {TEST_HARNESS, TEST_REPORTER, DEV_LINTER, DEV_HELPER},
        )

        xml_text = XmlV1Dot7(bom).output_as_string(indent=2)
        xml_bom = Bom.from_xml(io.StringIO(xml_text))
        self.assertIsNotNone(xml_bom)
        xml_analysis = analyze_installation(xml_bom)
        self.assertEqual(xml_analysis.queue_refs(), [GATEWAY])
        self.assertEqual(xml_analysis.reason_for(GATEWAY).production_queue_slot, 1)
        self.assertTrue(xml_analysis.reason_for(GATEWAY).scope_changed_across_branches)
        self.assertEqual(
            set(xml_analysis.development_only_refs()),
            {TEST_HARNESS, TEST_REPORTER, DEV_LINTER, DEV_HELPER},
        )


class TestCycleOnlyGraph(unittest.TestCase):
    def test_cycle_graph_terminates_and_queues_unapproved_release_nodes(self) -> None:
        root = make_component('cyc-root', 'Cycle Root')
        alpha = make_component('cyc-a', 'Cycle A')
        beta = make_component('cyc-b', 'Cycle B')
        bom = Bom(metadata=BomMetaData(component=root), components=[alpha, beta])
        bom.register_dependency(root, [alpha])
        bom.register_dependency(alpha, [beta])
        bom.register_dependency(beta, [alpha])

        analysis = analyze_installation(bom)
        self.assertEqual(analysis.queue_refs(), ['cyc-a', 'cyc-b'])
        self.assertEqual(analysis.summary.cycle_count, 1)
        self.assertTrue(analysis.reason_for('cyc-a').cycle_involved)
        self.assertTrue(analysis.reason_for('cyc-b').cycle_involved)
        self.assertTrue(
            any(diagnostic.code == 'dependency_cycle' for diagnostic in analysis.diagnostics))


if __name__ == '__main__':  # pragma: no cover
    unittest.main()
