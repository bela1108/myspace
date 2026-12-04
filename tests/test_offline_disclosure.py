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
from datetime import datetime, timezone
from unittest import TestCase
from xml.etree import ElementTree

from cyclonedx.model.bom import Bom, BomMetaData
from cyclonedx.model.disclosure import (
    DisclosureDeliveryStatus,
    DisclosureField,
    OfflineDisclosure,
)
from cyclonedx.output._disclosure import (
    offline_delivery_checklist,
    offline_delivery_review_items,
    offline_delivery_review_items_for_schema,
)
from cyclonedx.output.json import JsonV1Dot2, JsonV1Dot6, JsonV1Dot7
from cyclonedx.output.xml import XmlV1Dot2, XmlV1Dot6, XmlV1Dot7
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator


class TestOfflineDisclosure(TestCase):

    def setUp(self) -> None:
        self.disclosure = OfflineDisclosure(
            description='offline approval disclosure',
            fields=(
                DisclosureField(
                    name='reviewer',
                    approved=True,
                    delivery_status=DisclosureDeliveryStatus.COMPLETE,
                ),
                DisclosureField(
                    name='approval_scope',
                    approved=True,
                    delivery_status=DisclosureDeliveryStatus.PARTIAL,
                    offline_reference='approval-packet#scope',
                ),
                DisclosureField(
                    name='signing_ceremony',
                    approved=True,
                    delivery_status=DisclosureDeliveryStatus.UNDELIVERABLE,
                ),
                DisclosureField(
                    name='internal_note',
                    approved=False,
                    delivery_status=DisclosureDeliveryStatus.PARTIAL,
                ),
            ),
        )
        self.bom = Bom(metadata=BomMetaData(
            timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
            offline_disclosure=self.disclosure,
        ))

    def test_model_equality_and_metadata_access(self) -> None:
        field = DisclosureField(
            name='approval_scope',
            approved=True,
            delivery_status=DisclosureDeliveryStatus.PARTIAL,
        )
        disclosure = OfflineDisclosure(description='notice', fields=[field])
        self.assertEqual(disclosure, OfflineDisclosure(description='notice', fields=[field]))
        self.assertNotEqual(disclosure, OfflineDisclosure(description='other notice', fields=[field]))
        metadata = BomMetaData(offline_disclosure=disclosure)
        self.assertIs(disclosure, metadata.get_offline_disclosure())
        replacement = OfflineDisclosure(description='replacement')
        metadata.set_offline_disclosure(replacement)
        self.assertIs(replacement, metadata.get_offline_disclosure())

    def test_checklist_separates_facts_and_review_items(self) -> None:
        self.assertDictEqual(offline_delivery_checklist(self.bom), {
            DisclosureDeliveryStatus.COMPLETE: ('reviewer',),
            DisclosureDeliveryStatus.PARTIAL: ('approval_scope', 'internal_note'),
            DisclosureDeliveryStatus.UNDELIVERABLE: ('signing_ceremony',),
        })
        self.assertEqual(
            offline_delivery_review_items(self.bom),
            ('approval_scope', 'signing_ceremony'),
        )

    def test_checklist_marks_all_approved_facts_for_schemas_without_properties(self) -> None:
        self.assertEqual(
            offline_delivery_review_items_for_schema(self.bom, SchemaVersion.V1_2),
            ('approval_scope', 'reviewer', 'signing_ceremony'),
        )

    def test_json_output_for_both_supported_schemas(self) -> None:
        for outputter_class, schema_version in (
            (JsonV1Dot7, SchemaVersion.V1_7),
            (JsonV1Dot6, SchemaVersion.V1_6),
        ):
            with self.subTest(schema_version=schema_version):
                output = outputter_class(self.bom).output_as_string()
                self.assertIsNone(JsonStrictValidator(schema_version).validate_str(output), output)
                document = json.loads(output)
                self.assertNotIn('offlineDisclosure', document['metadata'])
                properties = {
                    property_['name']: property_['value']
                    for property_ in document['metadata']['properties']
                }
                self.assertEqual(
                    properties['cyclonedx-python-lib:offline-disclosure:description'],
                    'offline approval disclosure',
                )
                self.assertEqual(
                    properties['cyclonedx-python-lib:offline-disclosure:approved-field:complete:reviewer'],
                    'approved=true',
                )
                self.assertEqual(
                    properties['cyclonedx-python-lib:offline-disclosure:approved-field:partial:approval_scope'],
                    'approved=true;offline-reference=approval-packet#scope',
                )
                self.assertIn(
                    'cyclonedx-python-lib:offline-disclosure:approved-field:undeliverable:signing_ceremony',
                    properties,
                )
                self.assertNotIn(
                    'cyclonedx-python-lib:offline-disclosure:approved-field:partial:internal_note',
                    properties,
                )

    def test_json_skips_projection_when_schema_has_no_metadata_properties(self) -> None:
        output = JsonV1Dot2(self.bom).output_as_string()
        self.assertIsNone(JsonStrictValidator(SchemaVersion.V1_2).validate_str(output), output)
        self.assertNotIn('properties', json.loads(output)['metadata'])

    def test_xml_output_for_both_supported_schemas(self) -> None:
        for outputter_class, schema_version, namespace in (
            (XmlV1Dot7, SchemaVersion.V1_7, 'http://cyclonedx.org/schema/bom/1.7'),
            (XmlV1Dot6, SchemaVersion.V1_6, 'http://cyclonedx.org/schema/bom/1.6'),
        ):
            with self.subTest(schema_version=schema_version):
                output = outputter_class(self.bom).output_as_string()
                root = ElementTree.fromstring(output)
                names = {
                    property_.attrib['name']
                    for property_ in root.findall('./bom:metadata/bom:properties/bom:property', {
                        'bom': namespace,
                    })
                }
                self.assertIn('cyclonedx-python-lib:offline-disclosure:description', names)
                self.assertIn(
                    'cyclonedx-python-lib:offline-disclosure:approved-field:complete:reviewer', names)
                self.assertIn(
                    'cyclonedx-python-lib:offline-disclosure:approved-field:partial:approval_scope', names)
                self.assertIn(
                    'cyclonedx-python-lib:offline-disclosure:approved-field:undeliverable:signing_ceremony',
                    names,
                )
                self.assertNotIn(
                    'cyclonedx-python-lib:offline-disclosure:approved-field:partial:internal_note',
                    names,
                )

    def test_xml_skips_projection_when_schema_has_no_metadata_properties(self) -> None:
        output = XmlV1Dot2(self.bom).output_as_string()
        root = ElementTree.fromstring(output)
        self.assertIsNone(root.find('./bom:metadata/bom:properties', {
            'bom': 'http://cyclonedx.org/schema/bom/1.2',
        }))
