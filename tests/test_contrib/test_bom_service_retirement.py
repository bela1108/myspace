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

from unittest import TestCase

from cyclonedx.contrib.bom.service_retirement import (
    DependencyEdge,
    RetirementReferenceState,
    ServiceRetirementAuditor,
)
from cyclonedx.model.bom import Bom
from cyclonedx.model.bom_ref import BomRef
from cyclonedx.model.component import Component
from cyclonedx.model.service import Service


class TestServiceRetirementAuditor(TestCase):

    def test_classifies_historical_active_undetermined_and_unreferenced_components(self) -> None:
        retiring_service = Service(name='retiring-service', bom_ref='retiring-service')
        active_service = Service(name='active-service', bom_ref='active-service')
        historical = Component(name='historical', bom_ref='historical')
        legacy_intermediate = Component(name='legacy-intermediate', bom_ref='legacy-intermediate')
        longer_legacy = Component(name='longer-legacy', bom_ref='longer-legacy')
        active_component = Component(name='active-risk', bom_ref='active-risk')
        active_intermediate = Component(name='active-intermediate', bom_ref='active-intermediate')
        cyclic_one = Component(name='cyclic-one', bom_ref='cyclic-one')
        cyclic_two = Component(name='cyclic-two', bom_ref='cyclic-two')
        isolated_cycle_one = Component(name='isolated-cycle-one', bom_ref='isolated-cycle-one')
        isolated_cycle_two = Component(name='isolated-cycle-two', bom_ref='isolated-cycle-two')
        unreferenced = Component(name='unreferenced', bom_ref='unreferenced')

        bom = Bom(
            components=[
                historical,
                legacy_intermediate,
                longer_legacy,
                active_component,
                active_intermediate,
                cyclic_one,
                cyclic_two,
                isolated_cycle_one,
                isolated_cycle_two,
                unreferenced,
            ],
            services=[retiring_service, active_service],
        )
        bom.register_dependency(retiring_service, [legacy_intermediate, longer_legacy])
        bom.register_dependency(legacy_intermediate, [historical])
        bom.register_dependency(longer_legacy, [legacy_intermediate])
        bom.register_dependency(active_service, [active_intermediate, cyclic_one])
        bom.register_dependency(active_intermediate, [active_component])
        bom.register_dependency(cyclic_one, [cyclic_two])
        bom.register_dependency(cyclic_two, [cyclic_one])
        bom.register_dependency(isolated_cycle_one, [isolated_cycle_two])
        bom.register_dependency(isolated_cycle_two, [isolated_cycle_one])

        auditor = ServiceRetirementAuditor(
            bom,
            retiring_services=[retiring_service],
            high_risk_components=[
                historical,
                active_component,
                cyclic_one,
                cyclic_two,
                isolated_cycle_one,
                isolated_cycle_two,
                unreferenced,
            ],
        )
        audit = auditor.analyze()
        self.assertIs(audit, auditor.audit)

        self.assertEqual((retiring_service,), audit.retiring_services)
        self.assertEqual((active_service,), audit.active_services)
        self.assertEqual((historical,), audit.historical_components)
        self.assertEqual((active_component,), audit.active_components)
        self.assertEqual(
            (cyclic_one, cyclic_two, isolated_cycle_one, isolated_cycle_two),
            audit.undetermined_components,
        )
        self.assertEqual((unreferenced,), audit.unreferenced_components)
        self.assertEqual(
            (active_component, cyclic_one, cyclic_two, isolated_cycle_one, isolated_cycle_two),
            audit.retained_components,
        )
        self.assertEqual(
            (
                BomRef('active-service'),
                BomRef('active-intermediate'),
                BomRef('active-risk'),
            ),
            audit.shortest_in_use_references[active_component],
        )
        self.assertEqual(
            (BomRef('active-service'), BomRef('cyclic-one')),
            audit.shortest_in_use_references[cyclic_one],
        )
        self.assertEqual(
            (BomRef('active-service'), BomRef('cyclic-one'), BomRef('cyclic-two')),
            audit.shortest_in_use_references[cyclic_two],
        )
        self.assertEqual((), audit.shortest_in_use_references[isolated_cycle_one])
        self.assertEqual((), audit.shortest_in_use_references[isolated_cycle_two])
        self.assertEqual(
            RetirementReferenceState.HISTORICAL,
            audit.component_audits[historical].state,
        )
        self.assertEqual(
            (
                BomRef('retiring-service'),
                BomRef('legacy-intermediate'),
                BomRef('historical'),
            ),
            audit.component_audits[historical].shortest_reference,
        )

    def test_edge_removal_reports_exact_legacy_set_changes(self) -> None:
        retiring_service = Service(name='retiring-service', bom_ref='retiring-service')
        active_service = Service(name='active-service', bom_ref='active-service')
        historical = Component(name='historical', bom_ref='historical')
        cyclic_one = Component(name='cyclic-one', bom_ref='cyclic-one')
        cyclic_two = Component(name='cyclic-two', bom_ref='cyclic-two')

        bom = Bom(components=[historical, cyclic_one, cyclic_two], services=[retiring_service, active_service])
        bom.register_dependency(retiring_service, [historical])
        bom.register_dependency(active_service, [cyclic_one])
        bom.register_dependency(cyclic_one, [cyclic_two])
        bom.register_dependency(cyclic_two, [cyclic_one])

        auditor = ServiceRetirementAuditor(
            bom,
            retiring_services=[retiring_service],
            high_risk_components=[historical, cyclic_one, cyclic_two],
        )

        historical_edge = DependencyEdge(BomRef('retiring-service'), BomRef('historical'))
        historical_impact = auditor.remove_edge(historical_edge)
        self.assertEqual(DependencyEdge(BomRef('retiring-service'), BomRef('historical')), historical_impact.edge)
        self.assertEqual((historical,), historical_impact.removed_from_historical)
        self.assertEqual((historical,), historical_impact.added_to_unreferenced)
        self.assertEqual(
            {
                historical: (
                    RetirementReferenceState.HISTORICAL,
                    RetirementReferenceState.UNREFERENCED,
                )
            },
            historical_impact.state_changes,
        )
        self.assertEqual(
            RetirementReferenceState.UNREFERENCED,
            historical_impact.after.component_audits[historical].state,
        )

        cyclic_impact = auditor.remove_edge(cyclic_one, cyclic_two)
        self.assertEqual((cyclic_one, cyclic_two), cyclic_impact.removed_from_undetermined)
        self.assertEqual((cyclic_one,), cyclic_impact.added_to_active)
        self.assertEqual((cyclic_two,), cyclic_impact.added_to_unreferenced)
        self.assertEqual(
            {
                cyclic_one: (
                    RetirementReferenceState.UNDETERMINED,
                    RetirementReferenceState.ACTIVE,
                ),
                cyclic_two: (
                    RetirementReferenceState.UNDETERMINED,
                    RetirementReferenceState.UNREFERENCED,
                ),
            },
            cyclic_impact.state_changes,
        )
        self.assertEqual(
            RetirementReferenceState.ACTIVE,
            cyclic_impact.after.component_audits[cyclic_one].state,
        )
        self.assertEqual(
            RetirementReferenceState.UNREFERENCED,
            cyclic_impact.after.component_audits[cyclic_two].state,
        )

    def test_active_takeover_takes_precedence_over_historical_reference(self) -> None:
        retiring_service = Service(name='retiring-service', bom_ref='retiring-service')
        active_service = Service(name='active-service', bom_ref='active-service')
        shared_component = Component(name='shared-risk', bom_ref='shared-risk')
        legacy_intermediate = Component(name='legacy-intermediate', bom_ref='legacy-intermediate')
        active_intermediate = Component(name='active-intermediate', bom_ref='active-intermediate')

        bom = Bom(
            components=[shared_component, legacy_intermediate, active_intermediate],
            services=[retiring_service, active_service],
        )
        bom.register_dependency(retiring_service, [legacy_intermediate])
        bom.register_dependency(legacy_intermediate, [shared_component])
        bom.register_dependency(active_service, [active_intermediate])
        bom.register_dependency(active_intermediate, [shared_component])

        audit = ServiceRetirementAuditor(
            bom,
            retiring_services=[retiring_service],
            high_risk_components=[shared_component],
        ).analyze()

        self.assertEqual((shared_component,), audit.active_components)
        self.assertEqual((), audit.historical_components)
        self.assertEqual(
            (
                BomRef('active-service'),
                BomRef('active-intermediate'),
                BomRef('shared-risk'),
            ),
            audit.shortest_in_use_references[shared_component],
        )

    def test_rejects_unknown_service_and_unknown_edge(self) -> None:
        active_service = Service(name='active-service', bom_ref='active-service')
        component = Component(name='risk', bom_ref='risk')
        bom = Bom(components=[component], services=[active_service])
        auditor = ServiceRetirementAuditor(
            bom,
            retiring_services=[],
            high_risk_components=[component],
        )

        with self.assertRaises(ValueError):
            ServiceRetirementAuditor(
                bom,
                retiring_services=[Service(name='unknown', bom_ref='unknown')],
                high_risk_components=[component],
            )
        with self.assertRaises(ValueError):
            auditor.remove_edge(active_service, component)
