#!/usr/bin/env python3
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
Demo: role- and product-scoped export of vendor vulnerability opinions.

Builds one BOM whose single CVE affects two components (multi-target) and carries
conflicting opinions from different suppliers. The BOM is then exported twice:

* a PUBLIC BOM for product 'product-a' (only publicly shareable opinions),
* an INTERNAL BOM for product 'product-a' (all opinions visible to the internal role).

Both documents are serialized and validated with the library's own local
serializers/validators only. A per-opinion recipient report is written next to them.
"""

import json
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from packageurl import PackageURL  # noqa: E402

from cyclonedx.contrib.vulnerability.opinion import (  # noqa: E402
    OpinionExportError,
    OpinionRecipientRole,
    UnknownScopePolicy,
    VendorOpinion,
    VulnerabilityOpinionBook,
    export_for_recipient,
    opinion_usage_report,
)
from cyclonedx.model.bom import Bom  # noqa: E402
from cyclonedx.model.component import Component, ComponentType  # noqa: E402
from cyclonedx.model.impact_analysis import (  # noqa: E402
    ImpactAnalysisAffectedStatus,
    ImpactAnalysisJustification,
    ImpactAnalysisResponse,
    ImpactAnalysisState,
)
from cyclonedx.model.vulnerability import (  # noqa: E402
    BomTarget,
    BomTargetVersionRange,
    Vulnerability,
    VulnerabilityAnalysis,
    VulnerabilitySource,
)
from cyclonedx.output import OutputFormat, make_outputter  # noqa: E402
from cyclonedx.schema import SchemaVersion  # noqa: E402
from cyclonedx.validation import make_schemabased_validator  # noqa: E402

OUT_DIR = os.path.join(os.path.dirname(__file__), '..', 'out')
SCHEMA_VERSION = SchemaVersion.V1_6
PRODUCT = 'product-a'

ALL_ROLES = (
    OpinionRecipientRole.PUBLIC,
    OpinionRecipientRole.CUSTOMER,
    OpinionRecipientRole.PARTNER,
    OpinionRecipientRole.INTERNAL,
)


def build_bom() -> Bom:
    bom = Bom()
    lib_a = Component(
        name='libalpha', version='1.2.3', type=ComponentType.LIBRARY,
        bom_ref='pkg:pypi/libalpha@1.2.3',
        purl=PackageURL.from_string('pkg:pypi/libalpha@1.2.3'),
    )
    lib_b = Component(
        name='libbeta', version='4.5.6', type=ComponentType.LIBRARY,
        bom_ref='pkg:npm/libbeta@4.5.6',
        purl=PackageURL.from_string('pkg:npm/libbeta@4.5.6'),
    )
    bom.components.update((lib_a, lib_b))

    vulnerability = Vulnerability(
        id='CVE-2026-0001',
        bom_ref='vuln-CVE-2026-0001',
        source=VulnerabilitySource(name='NVD', url='https://nvd.nist.gov/vuln/detail/CVE-2026-0001'),
        description='Demo vulnerability affecting two components.',
        cwes=[79],
        affects=[
            BomTarget(ref=lib_a.bom_ref.value, versions=[BomTargetVersionRange(
                version='1.2.3', status=ImpactAnalysisAffectedStatus.AFFECTED)]),
            BomTarget(ref=lib_b.bom_ref.value, versions=[BomTargetVersionRange(
                version='4.5.6', status=ImpactAnalysisAffectedStatus.AFFECTED)]),
        ],
    )
    bom.vulnerabilities.add(vulnerability)
    return bom


def build_opinion_book() -> VulnerabilityOpinionBook:
    book = VulnerabilityOpinionBook()
    key = 'vuln-CVE-2026-0001'
    book.add(key, VendorOpinion(
        issuer='VendorX',
        analysis=VulnerabilityAnalysis(
            state=ImpactAnalysisState.NOT_AFFECTED,
            justification=ImpactAnalysisJustification.CODE_NOT_PRESENT,
            responses=[ImpactAnalysisResponse.WILL_NOT_FIX],
            detail='libalpha does not ship the vulnerable parser.',
            first_issued=datetime(2026, 11, 2, 9, 0, tzinfo=timezone.utc),
            last_updated=datetime(2026, 11, 3, 9, 0, tzinfo=timezone.utc),
        ),
        roles=frozenset(ALL_ROLES),
        products=frozenset({'product-a'}),
        targets=frozenset({'pkg:pypi/libalpha@1.2.3'}),
    ))
    book.add(key, VendorOpinion(
        issuer='VendorY',
        analysis=VulnerabilityAnalysis(
            state=ImpactAnalysisState.EXPLOITABLE,
            responses=[ImpactAnalysisResponse.UPDATE],
            detail='libbeta renders attacker-controlled markup; patch planned.',
            first_issued=datetime(2026, 11, 2, 12, 0, tzinfo=timezone.utc),
            last_updated=datetime(2026, 11, 4, 8, 30, tzinfo=timezone.utc),
        ),
        roles=frozenset({OpinionRecipientRole.PARTNER, OpinionRecipientRole.INTERNAL}),
        products=frozenset({'product-a'}),
        targets=frozenset({'pkg:npm/libbeta@4.5.6'}),
    ))
    book.add(key, VendorOpinion(
        issuer='VendorZ',
        analysis=VulnerabilityAnalysis(
            state=ImpactAnalysisState.IN_TRIAGE,
            detail='Assessment still running; product scope not yet confirmed.',
        ),
        roles=frozenset({OpinionRecipientRole.INTERNAL}),
        products=None,  # scope unknown
    ))
    book.add(key, VendorOpinion(
        issuer='InternalSecurity',
        analysis=VulnerabilityAnalysis(
            state=ImpactAnalysisState.NOT_AFFECTED,
            justification=ImpactAnalysisJustification.PROTECTED_BY_MITIGATING_CONTROL,
            detail='product-b is fronted by a WAF rule blocking the payload.',
        ),
        roles=frozenset({OpinionRecipientRole.INTERNAL}),
        products=frozenset({'product-b'}),
    ))
    return book


def serialize_and_validate(bom: Bom, path: str) -> None:
    outputter = make_outputter(bom, OutputFormat.JSON, SCHEMA_VERSION)
    data = outputter.output_as_string(indent=2)
    validator = make_schemabased_validator(OutputFormat.JSON, SCHEMA_VERSION)
    error = validator.validate_str(data)
    if error is not None:
        raise RuntimeError(f'validation failed for {path}: {error.data!r}')
    with open(path, 'w', encoding='utf-8') as fh:
        fh.write(data)
    print(f'validated OK ({SCHEMA_VERSION.to_version()}): {path}')


def write_usage_report(book: VulnerabilityOpinionBook, path: str) -> None:
    lines = [
        '# Opinion usage report',
        '',
        'Which recipients may use each registered opinion',
        '(unknown-scope policy: ' + UnknownScopePolicy.INTERNAL_ONLY.value + ').',
        '',
        '| Vulnerability | Issuer | Visible to roles | Product scope | Targets | Evidence SHA-256 |',
        '| --- | --- | --- | --- | --- | --- |',
    ]
    for entry in opinion_usage_report(book):
        lines.append('| {vulnerability} | {issuer} | {roles} | {products} | {targets} | {digest} |'.format(
            vulnerability=entry['vulnerability'],
            issuer=entry['issuer'],
            roles=', '.join(entry['roles']) or '(none)',
            products=', '.join(entry['products']) if entry['products'] else 'unknown',
            targets=', '.join(entry['targets']) if entry['targets'] else 'all',
            digest=entry['digest'][:16] + '...',
        ))
    with open(path, 'w', encoding='utf-8') as fh:
        fh.write('\n'.join(lines) + '\n')
    print(f'wrote: {path}')


def main() -> None:
    os.makedirs(OUT_DIR, exist_ok=True)
    bom = build_bom()
    book = build_opinion_book()

    public_bom = export_for_recipient(
        bom,
        role=OpinionRecipientRole.PUBLIC,
        product=PRODUCT,
        opinions=book,
        schema_version=SCHEMA_VERSION,
    )
    internal_bom = export_for_recipient(
        bom,
        role=OpinionRecipientRole.INTERNAL,
        product=PRODUCT,
        opinions=book,
        schema_version=SCHEMA_VERSION,
    )

    serialize_and_validate(public_bom, os.path.join(OUT_DIR, 'bom-public.json'))
    serialize_and_validate(internal_bom, os.path.join(OUT_DIR, 'bom-internal.json'))

    # Old-schema handling: 1.4 can express vulnerabilities but drops analysis timestamps;
    # anything older cannot express vulnerabilities at all.
    legacy_bom = export_for_recipient(
        bom,
        role=OpinionRecipientRole.INTERNAL,
        product=PRODUCT,
        opinions=book,
        schema_version=SchemaVersion.V1_4,
    )
    legacy_outputter = make_outputter(legacy_bom, OutputFormat.JSON, SchemaVersion.V1_4)
    legacy_data = legacy_outputter.output_as_string(indent=2)
    legacy_validator = make_schemabased_validator(OutputFormat.JSON, SchemaVersion.V1_4)
    assert legacy_validator.validate_str(legacy_data) is None
    legacy_analysis = json.loads(legacy_data)['vulnerabilities'][0]['analysis']
    assert 'firstIssued' not in legacy_analysis and 'lastUpdated' not in legacy_analysis
    print('validated OK (1.4, analysis timestamps dropped by serialization view)')

    try:
        export_for_recipient(
            bom,
            role=OpinionRecipientRole.INTERNAL,
            product=PRODUCT,
            opinions=book,
            schema_version=SchemaVersion.V1_3,
        )
    except OpinionExportError as error:
        print(f'schema 1.3 export refused as expected: {error}')
    else:  # pragma: no cover
        raise RuntimeError('schema 1.3 export should have been refused')

    write_usage_report(book, os.path.join(OUT_DIR, 'opinion-usage.md'))


if __name__ == '__main__':
    main()

