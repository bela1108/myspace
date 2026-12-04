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

from json import loads
from unittest import TestCase
from xml.etree import ElementTree

from cyclonedx.bom_diff import (
    ComponentChangeType,
    DependencyEdgeChangeType,
    DeploymentStatus,
    diff_bom_versions,
)
from cyclonedx.model.bom import Bom, BomMetaData
from cyclonedx.model.component import Component, ComponentScope, ComponentType
from cyclonedx.output.json import JsonV1Dot5
from cyclonedx.output.xml import XmlV1Dot5


class TestBomDiff(TestCase):

    def test_distinguishes_direct_to_indirect_from_target_deployment_exit(self) -> None:
        old_bom = self._make_release_bom(ComponentScope.REQUIRED, include_discontinued=True, bom_version='old')
        old_bom.register_dependency(old_bom.metadata.component, [
            self._component(old_bom, 'direct-lib'),
            self._component(old_bom, 'indirect-lib'),
            self._component(old_bom, 'discontinued-lib'),
            self._component(old_bom, 'shared-lib'),
        ])
        old_bom.register_dependency(
            self._component(old_bom, 'direct-lib'),
            [self._component(old_bom, 'indirect-lib')],
        )

        new_bom = self._make_release_bom(ComponentScope.EXCLUDED, include_discontinued=True, bom_version='new')
        new_bom.register_dependency(new_bom.metadata.component, [
            self._component(new_bom, 'direct-lib'),
            self._component(new_bom, 'shared-lib'),
            self._component(new_bom, 'added-lib'),
        ])
        new_bom.register_dependency(
            self._component(new_bom, 'direct-lib'),
            [self._component(new_bom, 'indirect-lib')],
        )

        target_bom = self._make_target_bom()
        diff = diff_bom_versions(old_bom, new_bom, target_bom)
        differences = {difference.key: difference for difference in diff.component_differences}

        indirect = differences['component:/indirect-lib']
        self.assertIs(ComponentChangeType.RETAINED, indirect.change_type)
        self.assertTrue(indirect.old.is_direct)
        self.assertFalse(indirect.new.is_direct)
        self.assertEqual(('component:/direct-lib',), tuple(
            edge.source_key for edge in indirect.new.upstream
        ))
        self.assertEqual(('component:/indirect-lib',), tuple(
            edge.target_key for edge in indirect.new.upstream
        ))
        self.assertIs(DeploymentStatus.PRESENT, indirect.target_deployment_status)
        self.assertFalse(indirect.eligible_for_closure_review)

        discontinued = differences['component:/discontinued-lib']
        self.assertIs(ComponentScope.REQUIRED, discontinued.old.scope.scope)
        self.assertIs(ComponentScope.EXCLUDED, discontinued.new.scope.scope)
        self.assertTrue(discontinued.old.is_direct)
        self.assertIs(DeploymentStatus.ABSENT, discontinued.target_deployment_status)
        self.assertTrue(discontinued.eligible_for_closure_review)

        shared = differences['component:/shared-lib']
        self.assertEqual('1.0.0', shared.old_version)
        self.assertEqual('1.1.0', shared.new_version)

        edge_changes = {
            (change.change_type, change.edge.source_key, change.edge.target_key)
            for change in diff.dependency_edge_differences
        }
        self.assertIn((
            DependencyEdgeChangeType.REMOVED,
            'component:/app',
            'component:/indirect-lib',
        ), edge_changes)
        self.assertIn((
            DependencyEdgeChangeType.ADDED,
            'component:/app',
            'component:/added-lib',
        ), edge_changes)

        self.assertEqual(
            ['component:/discontinued-lib'],
            [candidate.key for candidate in diff.closure_review_candidates],
        )
        self.assertIs(
            DeploymentStatus.NOT_APPLICABLE,
            differences['component:/released-only-lib'].target_deployment_status,
        )

    def test_does_not_change_normal_bom_json_parsing(self) -> None:
        bom = self._make_release_bom(ComponentScope.REQUIRED, include_discontinued=False, bom_version='new')
        serialized = loads(JsonV1Dot5(bom).output_as_string())
        parsed = Bom.from_json(serialized)

        self.assertEqual(4, len(parsed.components))
        self.assertEqual('app', parsed.metadata.component.name)
        self.assertEqual(
            {'direct-lib', 'indirect-lib', 'shared-lib', 'added-lib'},
            {component.name for component in parsed.components},
        )

    def test_does_not_change_normal_bom_xml_parsing(self) -> None:
        bom = self._make_release_bom(ComponentScope.REQUIRED, include_discontinued=False, bom_version='new')
        parsed = Bom.from_xml(ElementTree.fromstring(XmlV1Dot5(bom).output_as_string()))

        self.assertEqual(4, len(parsed.components))
        self.assertEqual('app', parsed.metadata.component.name)
        self.assertEqual(
            {'direct-lib', 'indirect-lib', 'shared-lib', 'added-lib'},
            {component.name for component in parsed.components},
        )

    @staticmethod
    def _make_release_bom(
        discontinued_scope: ComponentScope,
        include_discontinued: bool,
        bom_version: str,
    ) -> Bom:
        root = Component(bom_ref='app', name='app', type=ComponentType.APPLICATION)
        components = [
            Component(bom_ref='direct', name='direct-lib', type=ComponentType.LIBRARY,
                      scope=ComponentScope.REQUIRED),
            Component(bom_ref='indirect', name='indirect-lib', type=ComponentType.LIBRARY,
                      scope=ComponentScope.REQUIRED),
            Component(bom_ref='shared', name='shared-lib', type=ComponentType.LIBRARY,
                      scope=ComponentScope.REQUIRED,
                      version='1.1.0' if bom_version == 'new' else '1.0.0'),
            Component(bom_ref='added', name='added-lib', type=ComponentType.LIBRARY,
                      scope=ComponentScope.REQUIRED),
            Component(bom_ref='released-only', name='released-only-lib', type=ComponentType.LIBRARY),
        ]
        if bom_version == 'new':
            components = [component for component in components if component.name != 'released-only-lib']
        if include_discontinued:
            components.append(Component(
                bom_ref='discontinued',
                name='discontinued-lib',
                type=ComponentType.LIBRARY,
                scope=discontinued_scope,
            ))
        bom = Bom(components=components, metadata=BomMetaData(component=root))
        bom.register_dependency(root)
        return bom

    @staticmethod
    def _make_target_bom() -> Bom:
        root = Component(bom_ref='target-app', name='app', type=ComponentType.APPLICATION)
        components = [
            Component(bom_ref='target-direct', name='direct-lib', type=ComponentType.LIBRARY),
            Component(bom_ref='target-indirect', name='indirect-lib', type=ComponentType.LIBRARY),
            Component(bom_ref='target-shared', name='shared-lib', type=ComponentType.LIBRARY),
            Component(bom_ref='target-added', name='added-lib', type=ComponentType.LIBRARY),
        ]
        return Bom(components=components, metadata=BomMetaData(component=root))

    @staticmethod
    def _component(bom: Bom, name: str) -> Component:
        candidates = [component for component in bom.metadata.component.iter_all_nested_components(include_self=True)
                      if component.name == name]
        candidates.extend(component for component in bom.components if component.name == name)
        return candidates[0]
