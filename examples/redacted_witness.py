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

"""Prove that equal license summaries with different wiring are distinguishable."""

from datetime import datetime, timezone
from json import dumps as json_dumps

from cyclonedx.contrib.redacted_bom import (
    RedactionPolicy,
    build_public_witness,
    redact_bom,
    verify_public_witness,
    verify_redacted_bom,
)
from cyclonedx.model.bom import Bom
from cyclonedx.model.bom_ref import BomRef
from cyclonedx.model.component import Component
from cyclonedx.model.dependency import Dependency
from cyclonedx.model.license import DisjunctiveLicense, LicenseExpression

_SALT = b'example-salt-not-for-production'
_ISSUED_AT = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)


def _components() -> list[Component]:
    return [
        Component(name='confidential-a', bom_ref='confidential-a', licenses=[LicenseExpression('GPL-3.0-only')]),
        Component(name='confidential-b', bom_ref='confidential-b', licenses=[DisjunctiveLicense(id='MIT')]),
    ]


def _bom(edges: list[tuple[str, str]]) -> Bom:
    by_source: dict[str, list[Dependency]] = {}
    for source, target in edges:
        by_source.setdefault(source, []).append(Dependency(ref=BomRef(target)))
    return Bom(
        components=_components(),
        dependencies=[Dependency(ref=BomRef(source), dependencies=targets)
                      for source, targets in sorted(by_source.items())],
    )


def main() -> None:
    policy = RedactionPolicy.from_members(
        {'approved-team-a': ('confidential-a', 'confidential-b')}, salt=_SALT,
    )
    independent = build_public_witness(_bom([]), policy, issued_at=_ISSUED_AT)
    connected = build_public_witness(
        _bom([('confidential-a', 'confidential-b')]), policy, issued_at=_ISSUED_AT,
    )

    assert independent.license_summary == connected.license_summary
    assert independent.license_summary_digest == connected.license_summary_digest
    assert independent.topology_digest != connected.topology_digest
    assert independent.conclusion_digest != connected.conclusion_digest
    assert not independent.assertions
    assert any(finding.severity == 'high' for finding in connected.assertions)
    verify_public_witness(independent).raise_for_errors()
    verify_public_witness(connected).raise_for_errors()
    connected_bundle = redact_bom(
        _bom([('confidential-a', 'confidential-b')]), policy, issued_at=_ISSUED_AT,
    )
    verify_redacted_bom(connected_bundle.bom, connected_bundle.witness).raise_for_errors()

    print(json_dumps({
        'sameLicenseSummary': independent.license_summary == connected.license_summary,
        'sameLicenseSummaryDigest': independent.license_summary_digest == connected.license_summary_digest,
        'independentTopologyDigest': independent.topology_digest,
        'connectedTopologyDigest': connected.topology_digest,
        'independentFindings': [a.rule for a in independent.assertions],
        'connectedFindings': [a.rule for a in connected.assertions],
        'redactedBomBoundToWitness': True,
    }, indent=2))


if __name__ == '__main__':
    main()
