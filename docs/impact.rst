.. # Licensed under the Apache License, Version 2.0 (the "License");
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

Offline Deployment Impact Analysis
==================================

:py:mod:`cyclonedx.impact` answers whether queried components are reachable from service entry components in a
shared BOM.  Reachability uses the BOM's unconditional dependency edges plus conditional edges that are enabled by
each legal deployment.

The deployment option table defines groups.  Every mandatory group contributes exactly one option; optional groups
may be absent.  Rules can require or exclude individual selections, groups can require or conflict with other groups,
and conditional dependency edges can declare the selections needed to activate them.

.. code-block:: python

    from cyclonedx.impact import (
        ConditionalDependency, DeploymentOptions, OptionGroup, OptionRule, OptionSelection, analyze_impact,
    )

    options = DeploymentOptions(
        groups=(
            OptionGroup('region', ('west', 'central')),
            OptionGroup('protocol', ('legacy', 'modern')),
        ),
        rules=(
            OptionRule(OptionSelection('region', 'west'), requires=(
                OptionSelection('protocol', 'legacy'),
            )),
            OptionRule(OptionSelection('region', 'central'), requires=(
                OptionSelection('protocol', 'modern'),
            )),
        ),
        conditional_edges=(
            ConditionalDependency('old-protocol', 'vulnerable-adapter', requires={
                'region': 'west', 'protocol': 'legacy',
            }),
        ),
    )

    result = analyze_impact(
        bom,
        target_refs=('vulnerable-adapter',),
        service_entries={'west-api': 'west-entry', 'central-api': 'central-entry'},
        options=options,
    )

``result.affected_services_union`` and ``result.affected_services_intersection`` contain exact service sets across
all legal deployments.  ``result.min_affected_services`` and ``result.max_affected_services`` are counts within one
deployment, never sums of per-service worst cases.  ``result.max_deployment`` exposes the selected options and
per-service ``paths`` for reconciliation.  ``result.dangling_references`` and ``result.option_table_problems``
report unresolved references and unusable option tables separately.
