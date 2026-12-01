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

import json
import tempfile
from decimal import Decimal
from pathlib import Path
from typing import Any, Dict, List, Tuple
from unittest import TestCase

from cyclonedx.contrib.compliance import (
    CoverageStatus,
    PartyRole,
    WriteOffEntry,
    write_off_cyclonedx_manifests,
)
from cyclonedx.contrib.compliance.resale_writeoff import WriteOffEntry as ResaleWriteOffEntry
from cyclonedx.contrib.compliance.writeoff import (
    write_off_cyclonedx_manifests as writeoff_spelling,
)
from cyclonedx.model import (
    ExternalReference,
    ExternalReferenceType,
    Property,
    XsUri,
)
from cyclonedx.model.bom import Bom, BomMetaData
from cyclonedx.model.component import Component
from cyclonedx.model.contact import OrganizationalEntity
from cyclonedx.model.license import DisjunctiveLicense


def party_record(party_id: str, name: str, role: str) -> dict:
    return {'id': party_id, 'name': name, 'role': role}


def build_resale_scenario() -> Tuple[Bom, Bom, List[Dict[str, Any]], List[Dict[str, Any]]]:
    original_party = OrganizationalEntity(
        bom_ref='party-original', name='Northwind Original Supply Co'
    )
    reseller_party = OrganizationalEntity(
        bom_ref='party-reseller', name='Harbor Resale Ltd'
    )
    distributor = party_record('party-distributor', 'Central Distribution', 'distributor')

    original_bom = Bom(
        metadata=BomMetaData(supplier=original_party),
        components=[
            Component(
                bom_ref='widget-original-ref',
                group='acme',
                name='Industrial Widget',
                version='2.4.0',
                supplier=original_party,
                licenses=[DisjunctiveLicense(name='Northwind Original Batch License')],
                properties=[
                    Property(name='compliance:material-id', value='widget-100'),
                    Property(name='compliance:batch', value='LOT-ORIG-001'),
                    Property(name='compliance:quantity', value='10'),
                ],
            )
        ],
    )
    reseller_bom = Bom(
        metadata=BomMetaData(supplier=reseller_party),
        components=[
            Component(
                bom_ref='widget-resale-ref',
                group='acme',
                name='Industrial Widget',
                version='2.4.0',
                supplier=reseller_party,
                licenses=[DisjunctiveLicense(name='Harbor Redistribution Statement')],
                properties=[
                    Property(name='compliance:material-id', value='widget-100'),
                    Property(name='compliance:batch', value='LOT-RESALE-009'),
                    Property(name='compliance:quantity', value='7'),
                ],
            )
        ],
    )
    chains = [
        {
            'chain_id': 'chain-original',
            'reference_id': 'widget-original-ref',
            'hops': [
                {
                    'sequence': 1,
                    'target_party': party_record(
                        'party-original', 'Northwind Original Supply Co', 'original-supplier'
                    ),
                    'statement': 'Original supplier direct declaration',
                }
            ],
        },
        {
            'chain_id': 'chain-resale',
            'reference_id': 'widget-resale-ref',
            'hops': [
                {
                    'sequence': 1,
                    'source_party': party_record(
                        'party-original', 'Northwind Original Supply Co', 'original-supplier'
                    ),
                    'target_party': distributor,
                    'batch': 'LOT-ORIG-001',
                    'quantity': '10',
                    'proof': {
                        'proof_id': 'proof-invoice-1',
                        'kind': 'invoice',
                        'verified': True,
                        'document_ref': 'invoice-1.pdf',
                    },
                },
                {
                    'sequence': 2,
                    'source_party': distributor,
                    'target_party': party_record(
                        'party-reseller', 'Harbor Resale Ltd', 'reseller'
                    ),
                    'batch': 'LOT-RESALE-009',
                    'quantity': '7',
                    'proof': {
                        'proof_id': 'proof-resale-009',
                        'kind': 'resale',
                        'verified': True,
                        'document_ref': 'resale-cert-009.pdf',
                        'note': 'Resale certificate for LOT-RESALE-009',
                    },
                },
            ],
        },
    ]
    evidence = [
        {
            'evidence_id': 'license-evidence-original-batch',
            'material_ids': ['widget-100'],
            'batches': ['LOT-ORIG-001'],
            'license': 'Northwind Commercial License',
            'covered_quantity': '10',
            'status': 'verified',
        }
    ]
    return original_bom, reseller_bom, chains, evidence


class TestComplianceResaleWriteOff(TestCase):
    def test_duplicate_references_are_attributed_to_different_parties(self) -> None:
        original_bom, reseller_bom, chains, evidence = build_resale_scenario()
        report = write_off_cyclonedx_manifests(
            [original_bom, reseller_bom], evidence=evidence, chains=chains
        )

        self.assertEqual(2, len(report.lines))
        lines = {line.reference_id: line for line in report.lines}
        original_line = lines['widget-original-ref']
        resale_line = lines['widget-resale-ref']

        self.assertEqual(
            original_line.material.group_id, resale_line.material.group_id
        )
        self.assertEqual('party-original', original_line.responsible_party.id)
        self.assertEqual(PartyRole.ORIGINAL_SUPPLIER, original_line.responsible_party.role)
        self.assertEqual(Decimal('10'), original_line.quantity)
        self.assertEqual('party-reseller', resale_line.responsible_party.id)
        self.assertEqual(PartyRole.RESELLER, resale_line.responsible_party.role)
        self.assertEqual(Decimal('7'), resale_line.quantity)
        self.assertIn('proof-resale-009', resale_line.responsibility_basis)

        accounts = {
            account.responsible_party.id: account
            for account in report.accounts_for_material('widget-100')
        }
        self.assertEqual({'party-original', 'party-reseller'}, set(accounts))
        self.assertEqual(Decimal('10'), accounts['party-original'].quantity)
        self.assertEqual(('widget-original-ref',), accounts['party-original'].reference_ids)
        self.assertEqual(Decimal('7'), accounts['party-reseller'].quantity)
        self.assertEqual(('widget-resale-ref',), accounts['party-reseller'].reference_ids)

        self.assertEqual(CoverageStatus.COVERED, original_line.coverage.status)
        self.assertEqual(
            ('license-evidence-original-batch',), original_line.coverage.evidence_ids
        )
        self.assertEqual(CoverageStatus.BATCH_NOT_COVERED, resale_line.coverage.status)
        self.assertEqual(
            ('license-evidence-original-batch',), resale_line.coverage.evidence_ids
        )

        resale_proof_ids = {
            hop.proof.proof_id
            for hop in resale_line.chain
            if hop.proof is not None
        }
        self.assertIn('proof-invoice-1', resale_proof_ids)
        self.assertIn('proof-resale-009', resale_proof_ids)

        statements = [declaration.statement for declaration in report.declarations]
        self.assertTrue(any('Northwind Original Batch License' in item for item in statements))
        self.assertTrue(any('Harbor Redistribution Statement' in item for item in statements))
        party_ids = {
            declaration.party.id
            for declaration in report.declarations
            if declaration.party is not None
        }
        self.assertIn('party-original', party_ids)
        self.assertIn('party-reseller', party_ids)
        self.assertIn('proof-resale-009', {
            declaration.evidence_id for declaration in report.declarations
        })

        serialized = json.loads(report.to_json())
        self.assertEqual(2, len(serialized['accounts']))
        serialized_party_ids = {
            account['responsible_party']['id'] for account in serialized['accounts']
        }
        self.assertEqual({'party-original', 'party-reseller'}, serialized_party_ids)

        self.assertIs(ResaleWriteOffEntry, WriteOffEntry)
        self.assertIs(writeoff_spelling, write_off_cyclonedx_manifests)

    def test_json_text_uses_embedded_source_chain_and_batch_evidence(self) -> None:
        manifest = {
            'bomFormat': 'CycloneDX',
            'specVersion': '1.7',
            'version': 1,
            'metadata': {
                'properties': [{'name': 'compliance:manifest-id', 'value': 'json-manifest'}]
            },
            'components': [
                {
                    'bom-ref': 'json-original',
                    'type': 'library',
                    'group': 'acme',
                    'name': 'Widget',
                    'version': '2.4.0',
                    'supplier': {
                        'bom-ref': 'party-original',
                        'name': 'Northwind Original',
                    },
                    'licenses': [{'license': {'name': 'Original license'}}],
                    'properties': [
                        {'name': 'compliance:material-id', 'value': 'widget-json'},
                        {'name': 'compliance:batch', 'value': 'B1'},
                        {'name': 'compliance:quantity', 'value': '3'},
                    ],
                },
                {
                    'bom-ref': 'json-resale',
                    'type': 'library',
                    'group': 'acme',
                    'name': 'Widget',
                    'version': '2.4.0',
                    'supplier': {
                        'bom-ref': 'party-reseller',
                        'name': 'Harbor Resale',
                    },
                    'licenses': [{'license': {'name': 'Reseller license'}}],
                    'properties': [
                        {'name': 'compliance:material-id', 'value': 'widget-json'},
                        {'name': 'compliance:batch', 'value': 'B2'},
                        {'name': 'compliance:quantity', 'value': '4'},
                        {
                            'name': 'compliance:source-chain',
                            'value': json.dumps({
                                'chain_id': 'embedded-resale-chain',
                                'reference_id': 'json-resale',
                                'hops': [
                                    {
                                        'sequence': 1,
                                        'source_party': {
                                            'id': 'party-original',
                                            'name': 'Northwind Original',
                                            'role': 'original-supplier',
                                        },
                                        'target_party': {
                                            'id': 'party-reseller',
                                            'name': 'Harbor Resale',
                                            'role': 'reseller',
                                        },
                                        'proof': {
                                            'proof_id': 'embedded-resale-proof',
                                            'kind': 'resale',
                                            'verified': True,
                                            'document_ref': 'resale-cert.pdf',
                                        },
                                    }
                                ],
                            }),
                        },
                    ],
                },
            ],
        }
        evidence = [
            {
                'evidence_id': 'json-evidence',
                'material_ids': ['widget-json'],
                'batches': ['B1'],
                'covered_quantity': '3',
            }
        ]

        report = WriteOffEntry().process([json.dumps(manifest)], evidence=evidence)

        self.assertEqual('json-text', report.manifests[0].input_kind)
        self.assertEqual('json-manifest', report.manifests[0].manifest_id)
        lines = {line.reference_id: line for line in report.lines}
        self.assertEqual('party-original', lines['json-original'].responsible_party.id)
        self.assertEqual('party-reseller', lines['json-resale'].responsible_party.id)
        self.assertEqual(CoverageStatus.COVERED, lines['json-original'].coverage.status)
        self.assertEqual(CoverageStatus.BATCH_NOT_COVERED, lines['json-resale'].coverage.status)
        self.assertIn('embedded-resale-proof', {
            declaration.evidence_id for declaration in report.declarations
        })

    def test_external_reference_proof_without_chain_uses_reseller(self) -> None:
        bom = Bom(components=[
            Component(
                bom_ref='external-proof-ref',
                name='External Proof Widget',
                version='1.0',
                supplier=OrganizationalEntity(bom_ref='party-reseller', name='Harbor Resale'),
                properties=[
                    Property(name='compliance:material-id', value='widget-external'),
                    Property(name='compliance:batch', value='B-EXTERNAL'),
                    Property(name='compliance:quantity', value='2'),
                ],
                external_references=[
                    ExternalReference(
                        type=ExternalReferenceType.EVIDENCE,
                        url=XsUri('file:///tmp/resale-cert.pdf'),
                        comment='Verified resale certificate',
                    )
                ],
            )
        ])

        report = WriteOffEntry().process([bom])
        line = report.lines[0]
        self.assertEqual('party-reseller', line.responsible_party.id)
        self.assertEqual(PartyRole.RESELLER, line.responsible_party.role)
        self.assertIn('proof:', line.responsibility_basis)
        self.assertTrue(any(
            declaration.kind == 'external-reference:evidence'
            and declaration.url == 'file:///tmp/resale-cert.pdf'
            for declaration in report.declarations
        ))

    def test_manifest_path_accepts_confirmed_quantity_override(self) -> None:
        manifest = {
            'bomFormat': 'CycloneDX',
            'specVersion': '1.7',
            'version': 1,
            'components': [
                {'bom-ref': 'file-ref', 'type': 'library', 'name': 'File Widget', 'version': '1.0'}
            ],
        }
        with tempfile.TemporaryDirectory() as temporary_directory:
            manifest_path = Path(temporary_directory) / 'original.json'
            manifest_path.write_text(json.dumps(manifest), encoding='utf-8')
            report = WriteOffEntry().process(
                [manifest_path],
                confirmed_quantities={'original:file-ref': '9'},
            )

        self.assertEqual('json-file', report.manifests[0].input_kind)
        self.assertEqual(Decimal('9'), report.lines[0].quantity)
        self.assertEqual('posted', report.lines[0].accounting_status.value)
        self.assertEqual(Decimal('9'), report.accounts[0].quantity)

    def test_xml_manifest_text_is_supported(self) -> None:
        from cyclonedx.output.xml import XmlV1Dot7

        bom = Bom(components=[
            Component(
                bom_ref='xml-ref',
                name='Xml Widget',
                version='1.0',
                properties=[
                    Property(name='compliance:batch', value='XB1'),
                    Property(name='compliance:quantity', value='2'),
                ],
            )
        ])
        xml_text = XmlV1Dot7(bom).output_as_string()

        report = write_off_cyclonedx_manifests([xml_text])

        self.assertEqual('xml-text', report.manifests[0].input_kind)
        self.assertEqual(1, len(report.lines))
        self.assertEqual(Decimal('2'), report.lines[0].quantity)
        self.assertEqual('XB1', report.lines[0].batch)

    def test_missing_confirmed_quantity_remains_pending_in_account(self) -> None:
        manifest = {
            'bomFormat': 'CycloneDX',
            'specVersion': '1.7',
            'version': 1,
            'components': [
                {'bom-ref': 'missing-quantity-ref', 'type': 'library', 'name': 'Mystery Widget'}
            ],
        }

        report = WriteOffEntry().process([manifest])

        line = report.lines[0]
        self.assertIsNone(line.quantity)
        self.assertEqual('pending', line.accounting_status.value)
        self.assertEqual(Decimal(0), report.accounts[0].quantity)
        self.assertEqual(0, report.accounts[0].confirmed_quantity_line_count)
        self.assertTrue(any('Confirmed quantity is missing' in reason for reason in line.reasons))
