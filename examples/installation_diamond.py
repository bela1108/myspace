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

"""
Demonstrates root-centric installation rationale on a dependency diamond.

Scenario (the security review story):

* The security department approved a set of tools for development machines.
* After the install manifest was upgraded, one of those components
  (shared-gateway) became reachable through the release/install path.
* The graph is a diamond converging on shared-gateway:

      release-root
        |-- runtime-agent  (release/install branch, from the upgraded manifest)
        |      |-- shared-gateway       -> required scope on this branch
        |      \\-- optional-accelerator -> optional package, release approved
        \\-- test-harness   (development/test-only branch)
               |-- shared-gateway       -> optional scope on this branch
               |-- test-only-reporter   (dev-only leaf)
               \\-- dev-linter <-> dev-helper (development-only cycle)

Rules demonstrated:

* the two root-to-shared-gateway paths are classified separately as
  release (install) and development (test-only);
* the same component shows different scopes on the two branches;
* optional edges and dependency cycles are handled safely;
* the existing development approval for shared-gateway is NOT counted as
  a release approval, so it gets production review slot 1 (independent review);
* components reachable only from the development path do not enter the
  production queue.

Run with the project virtualenv:

    .venv/bin/python examples/installation_diamond.py
"""

import json
import os
import sys
from typing import Optional, Tuple

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from cyclonedx.model.bom import Bom, BomMetaData  # noqa: E402
from cyclonedx.model.component import (  # noqa: E402
    Component,
    ComponentScope,
    ComponentType,
)
from cyclonedx.model.installation import (  # noqa: E402
    Approval,
    ApprovalKind,
    InstallationPolicy,
    InstallChannel,
    analyze_installation,
    annotate_bom,
)
from cyclonedx.output.json import JsonV1Dot7  # noqa: E402
from cyclonedx.output.xml import XmlV1Dot7  # noqa: E402

ROOT = 'release-root'
RUNTIME = 'runtime-agent'
TEST_HARNESS = 'test-harness'
GATEWAY = 'shared-gateway'
ACCELERATOR = 'optional-accelerator'
TEST_REPORTER = 'test-only-reporter'
DEV_LINTER = 'dev-linter'
DEV_HELPER = 'dev-helper'


def component(ref: str, name: str, scope: Optional[ComponentScope] = None) -> Component:
    return Component(
        type=ComponentType.LIBRARY,
        name=name,
        bom_ref=ref,
        scope=scope,
    )


def build_diamond_bom() -> Tuple[Bom, InstallationPolicy]:
    root = component(ROOT, 'Release Product', ComponentScope.REQUIRED)
    runtime = component(RUNTIME, 'Runtime Agent', ComponentScope.REQUIRED)
    test_harness = component(TEST_HARNESS, 'Test Harness', ComponentScope.OPTIONAL)
    gateway = component(GATEWAY, 'Shared Security Gateway', ComponentScope.REQUIRED)
    accelerator = component(ACCELERATOR, 'Optional Accelerator', ComponentScope.OPTIONAL)
    reporter = component(TEST_REPORTER, 'Test Only Reporter')
    linter = component(DEV_LINTER, 'Dev Linter')
    helper = component(DEV_HELPER, 'Dev Helper')

    bom = Bom(
        metadata=BomMetaData(component=root),
        components=[runtime, test_harness, gateway, accelerator, reporter, linter, helper],
    )
    bom.register_dependency(root, [runtime, test_harness])
    bom.register_dependency(runtime, [gateway, accelerator])
    bom.register_dependency(test_harness, [gateway, reporter, linter])
    bom.register_dependency(linter, [helper])
    bom.register_dependency(helper, [linter])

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

    # Security approved these tools on developer machines ...
    policy.add_approval(Approval(
        ref=GATEWAY, kind=ApprovalKind.DEVELOPMENT, identifier='SEC-DEV-TOOLS-042'))
    policy.add_approval(Approval(
        ref=TEST_HARNESS, kind=ApprovalKind.DEVELOPMENT, identifier='SEC-DEV-TOOLS-007'))
    policy.add_approval(Approval(
        ref=DEV_LINTER, kind=ApprovalKind.DEVELOPMENT, identifier='SEC-DEV-TOOLS-008'))
    # ... while established release-side components already have release approvals.
    policy.add_approval(Approval(
        ref=RUNTIME, kind=ApprovalKind.RELEASE, identifier='REL-RUNTIME-010'))
    policy.add_approval(Approval(
        ref=ACCELERATOR, kind=ApprovalKind.RELEASE, identifier='REL-ACCEL-011'))
    return bom, policy


def print_queue(analysis: object) -> None:
    print('== Production acceptance review queue (waiting slots) ==')
    queue = getattr(analysis, 'review_queue')
    if not queue:
        print('  (empty)')
    for item in queue:
        print(f'  slot {item.slot}: {item.ref} ({item.name}) -> {item.outcome.value}')
        for code in item.reason_codes:
            print(f'      - {code}')


def print_why_paths(analysis: object) -> None:
    print()
    print('== Why each component is installed (paths from the release root) ==')
    for reason in getattr(analysis, 'reasons'):
        side = 'DEV-ONLY' if reason.development_only else (
            'RELEASE' if reason.release_reachable else 'REVIEW')
        slot = f' queue-slot={reason.production_queue_slot}' if reason.production_queue_slot else ''
        print(f'  [{side:15}] {reason.ref}{slot} scope={reason.effective_scope or "?"}')
        for path in reason.paths:
            cycle_marker = '  (cycle)' if path.contains_cycle else ''
            print(f'      {path.channel.value:11} {" -> ".join(path.refs)}{cycle_marker}')


def main() -> int:
    bom, policy = build_diamond_bom()
    analysis = analyze_installation(bom, policy)

    print_queue(analysis)
    print_why_paths(analysis)

    print()
    print('== Analysis report (JSON) ==')
    print(json.dumps(json.loads(analysis.as_json()), indent=2, ensure_ascii=False))

    print()
    print('== Analysis report (XML) ==')
    print('<?xml version="1.0" encoding="UTF-8"?>')
    print(analysis.as_xml(as_string=True, element_name='installationAnalysis'))

    # Project the verdict back onto the standard CycloneDX BOM as native
    # properties and render both official output formats.
    annotate_bom(bom, analysis)
    bom_json = JsonV1Dot7(bom).output_as_string(indent=2)
    bom_xml = XmlV1Dot7(bom).output_as_string(indent=2)
    print()
    print('== Annotated CycloneDX BOM outputs ==')
    queue_property = 'cyclonedx:installation:review-queue'
    print(f'  JSON output carries review queue property: {queue_property in bom_json}')
    print(f'  XML  output carries review queue property: {queue_property in bom_xml}')
    print(f'  JSON output length: {len(bom_json)} chars; XML output length: {len(bom_xml)} chars')

    # Hard invariants for the demo smoke check.
    gateway = analysis.reason_for(GATEWAY)
    assert analysis.queue_refs() == [GATEWAY], analysis.queue_refs()
    assert gateway.requires_independent_review
    assert gateway.production_queue_slot == 1
    assert gateway.development_approved and not gateway.release_approved
    assert set(analysis.development_only_refs()) == {
        TEST_HARNESS, TEST_REPORTER, DEV_LINTER, DEV_HELPER}
    assert analysis.summary.cycle_count == 1
    assert 'SEC-DEV-TOOLS-042' in bom_json and 'SEC-DEV-TOOLS-042' in bom_xml
    print()
    print('All diamond invariants verified.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
