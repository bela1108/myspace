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

from json import loads as json_loads
from os.path import join
from typing import Any
from unittest import TestCase

from cyclonedx.impact import (
    ConditionalDependency,
    DeploymentOptions,
    ImpactAnalysisResult,
    OptionGroup,
    OptionRule,
    OptionSelection,
    analyze_impact,
)
from cyclonedx.model.bom import Bom
from tests import OWN_DATA_DIRECTORY


class TestDeploymentImpact(TestCase):

    def _payload(self) -> dict[str, Any]:
        with open(join(OWN_DATA_DIRECTORY, 'json', '1.6', 'impact-deployment.json')) as source:
            return json_loads(source.read())

    def _bom(self) -> Bom:
        return Bom.from_json(self._payload())

    def _options(self) -> DeploymentOptions:
        return DeploymentOptions(
            groups=(
                OptionGroup('region', ('west', 'central')),
                OptionGroup('protocol', ('legacy', 'modern')),
            ),
            rules=(
                OptionRule(
                    OptionSelection('region', 'west'),
                    requires=(OptionSelection('protocol', 'legacy'),),
                ),
                OptionRule(
                    OptionSelection('region', 'central'),
                    requires=(OptionSelection('protocol', 'modern'),),
                ),
                OptionRule(
                    OptionSelection('region', 'west'),
                    excludes=(OptionSelection('protocol', 'modern'),),
                ),
            ),
            conditional_edges=(
                ConditionalDependency(
                    'old-protocol', 'vuln-west',
                    requires=(OptionSelection('region', 'west'), OptionSelection('protocol', 'legacy')),
                ),
                ConditionalDependency(
                    'central-dup-a', 'vuln-central',
                    requires=(OptionSelection('protocol', 'modern'),),
                ),
                ConditionalDependency(
                    'central-dup-b', 'vuln-central',
                    requires=(OptionSelection('protocol', 'modern'),),
                ),
                ConditionalDependency(
                    'batch-core', 'vuln-central',
                    requires=(OptionSelection('region', 'central'),),
                ),
            ),
        )

    def _analyze(self) -> ImpactAnalysisResult:
        return analyze_impact(
            self._bom(),
            ('vuln-west', 'vuln-central', 'orphan-cycle-b'),
            {'west': 'west-entry', 'central': 'central-entry', 'batch': 'batch-entry'},
            self._options(),
        )

    def test_union_intersection_and_bounds(self) -> None:
        result = self._analyze()

        self.assertEqual(2, len(result.deployments))
        self.assertEqual(frozenset({'west', 'central', 'batch'}), result.affected_services_union)
        self.assertEqual(frozenset(), result.affected_services_intersection)
        self.assertEqual(1, result.min_affected_services)
        self.assertEqual(2, result.max_affected_services)
        self.assertTrue(all(deployment.affected_service_count <= 2 for deployment in result.deployments))
        self.assertEqual((), result.dangling_references)
        self.assertEqual((), result.option_table_problems)
        self.assertTrue(result.option_table_satisfiable)

        west = result.deployment_for({'region': 'west', 'protocol': 'legacy'})
        central = result.deployment_for({'region': 'central', 'protocol': 'modern'})
        self.assertIsNotNone(west)
        self.assertIsNotNone(central)
        assert west is not None
        assert central is not None
        self.assertEqual(frozenset({'west'}), west.affected_services)
        self.assertEqual(frozenset({'central', 'batch'}), central.affected_services)

    def test_unreachable_cycle_is_not_reported(self) -> None:
        result = self._analyze()

        self.assertEqual(frozenset({'orphan-cycle-b'}), result.unreachable_target_refs)
        for deployment in result.deployments:
            for impact in deployment.services.values():
                self.assertFalse(any(ref.startswith('orphan-cycle-') for ref in impact.affected_components))
                self.assertFalse(any(ref.startswith('orphan-cycle-') for path in impact.paths.values()
                                     for ref in path.refs))

    def test_max_deployment_and_paths_are_reconcilable(self) -> None:
        result = self._analyze()
        maximum = result.max_deployment

        self.assertIsNotNone(maximum)
        assert maximum is not None
        self.assertEqual({'region': 'central', 'protocol': 'modern'}, maximum.choices)
        self.assertEqual(frozenset({'central', 'batch'}), maximum.affected_services)
        self.assertEqual(1, len(result.max_deployments))

        central = maximum.services['central']
        self.assertEqual(frozenset({'vuln-central'}), central.affected_components)
        central_path = central.paths['vuln-central']
        self.assertEqual(
            ('central-entry', 'central-core', 'central-dup-a', 'vuln-central'), central_path.refs)
        self.assertEqual((False, False, True), tuple(step.conditional for step in central_path.steps))
        self.assertEqual((OptionSelection('protocol', 'modern'),), central_path.steps[-1].requires)
        self.assertTrue(set(central_path.steps[-1].requires) <= set(maximum.selection))
        self.assertFalse(any(ref.startswith('cycle-') for ref in central_path.refs))

        batch = maximum.services['batch']
        self.assertEqual(frozenset({'vuln-central'}), batch.affected_components)
        batch_path = batch.paths['vuln-central']
        self.assertEqual(('batch-entry', 'batch-core', 'vuln-central'), batch_path.refs)
        self.assertEqual((OptionSelection('region', 'central'),), batch_path.steps[-1].requires)
        self.assertTrue(set(batch_path.steps[-1].requires) <= set(maximum.selection))

        self.assertEqual(frozenset(), maximum.services['west'].affected_components)
        self.assertEqual({}, dict(maximum.services['west'].paths))

    def test_dangling_refs_are_reported_separately(self) -> None:
        payload = self._payload()
        payload['dependencies'].append({'ref': 'west-entry', 'dependsOn': ['ghost-component']})
        payload['dependencies'].append({'ref': 'ghost-component', 'dependsOn': ['west-core']})
        bom = Bom.from_json(payload)
        options = DeploymentOptions(
            groups={'region': ('west',), 'protocol': ('legacy',)},
            conditional_edges=(
                ConditionalDependency(
                    'old-protocol', 'vuln-west',
                    requires={'region': 'west', 'protocol': 'legacy'},
                ),
            ),
        )

        result = analyze_impact(
            bom,
            ('vuln-west', 'missing-query'),
            {'west': 'west-entry', 'broken': 'missing-entry'},
            options,
        )

        ghost_origins = {item.origin for item in result.dangling_references if item.ref == 'ghost-component'}
        self.assertEqual({
            'bom.dependency[west-entry].dependsOn',
            'bom.dependency[ghost-component].ref',
        }, ghost_origins)
        self.assertIn(('missing-query', 'query'), {(item.ref, item.origin) for item in result.dangling_references})
        self.assertIn(('missing-entry', 'service_entry[broken]'),
                      {(item.ref, item.origin) for item in result.dangling_references})
        self.assertEqual(frozenset({'west'}), result.affected_services_union)
        self.assertEqual(1, len(result.deployments))

    def test_unsatisfiable_option_table_is_reported_separately(self) -> None:
        options = DeploymentOptions(groups=(
            OptionGroup('old', ('on',), conflicts_with=('new',)),
            OptionGroup('new', ('on',)),
        ))

        result = analyze_impact(self._bom(), ('vuln-central',), {'central': 'central-entry'}, options)

        self.assertEqual((), result.deployments)
        self.assertIsNone(result.min_affected_services)
        self.assertIsNone(result.max_affected_services)
        self.assertIsNone(result.max_deployment)
        self.assertFalse(result.option_table_satisfiable)
        self.assertIn('no_legal_deployment', {problem.code for problem in result.option_table_problems})
        self.assertEqual(frozenset(), result.affected_services_union)
        self.assertEqual(frozenset(), result.affected_services_intersection)

    def test_unknown_option_in_rules_makes_table_unsatisfiable(self) -> None:
        options = DeploymentOptions(
            groups={'region': ('east',), 'protocol': ('modern',)},
            rules=(
                OptionRule(
                    OptionSelection('region', 'east'),
                    requires=(OptionSelection('protocol', 'legacy'),),
                ),
            ),
        )

        result = analyze_impact(self._bom(), ('vuln-central',), {'central': 'central-entry'}, options)

        self.assertEqual((), result.deployments)
        self.assertIn('unknown_option', {problem.code for problem in result.option_table_problems})
        self.assertIn('no_legal_deployment', {problem.code for problem in result.option_table_problems})

    def test_group_prerequisite_filters_deployments(self) -> None:
        options = DeploymentOptions(groups=(
            OptionGroup('runtime', ('on',), optional=True),
            OptionGroup('modern', ('on',), optional=True, requires=('runtime',)),
        ))

        result = analyze_impact(self._bom(), (), {'west': 'west-entry'}, options)

        self.assertEqual(3, len(result.deployments))
        self.assertIsNotNone(result.deployment_for({}))
        self.assertIsNotNone(result.deployment_for({'runtime': 'on'}))
        self.assertIsNotNone(result.deployment_for({'runtime': 'on', 'modern': 'on'}))
        self.assertIsNone(result.deployment_for({'modern': 'on'}))
