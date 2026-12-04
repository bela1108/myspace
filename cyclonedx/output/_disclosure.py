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

from typing import TYPE_CHECKING, Any
from xml.etree.ElementTree import Element as XmlElement, SubElement

from ..model import Property
from ..model.disclosure import DisclosureDeliveryStatus, OfflineDisclosure
from ..schema import SchemaVersion

if TYPE_CHECKING:  # pragma: no cover
    from ..model.bom import Bom

_PREFIX = 'cyclonedx-python-lib:offline-disclosure'
_MIN_PROPERTY_SCHEMA_VERSION = SchemaVersion.V1_3


def _properties(disclosure: OfflineDisclosure) -> list[Property]:
    properties = []
    for field in disclosure.fields:
        if not field.approved:
            continue
        name = f'{_PREFIX}:approved-field:{field.delivery_status.value}:{field.name}'
        value_parts = [f'approved={str(field.approved).lower()}']
        if field.detail is not None:
            value_parts.append(f'detail={field.detail}')
        if field.offline_reference is not None:
            value_parts.append(f'offline-reference={field.offline_reference}')
        properties.append(Property(name=name, value=';'.join(value_parts)))
    if properties:
        properties.insert(0, Property(
            name=f'{_PREFIX}:description',
            value=disclosure.description,
        ))
    return properties


def apply_offline_disclosure_json(bom_json: dict[str, Any], bom: 'Bom', schema_version: SchemaVersion) -> None:
    disclosure = bom.metadata.get_offline_disclosure()
    if disclosure is None or schema_version < _MIN_PROPERTY_SCHEMA_VERSION:
        return

    properties = _properties(disclosure)
    if not properties:
        return

    metadata = bom_json.setdefault('metadata', {})
    existing = metadata.setdefault('properties', [])
    existing.extend({
        'name': property.name,
        'value': property.value,
    } for property in properties)


def apply_offline_disclosure_xml(element: XmlElement, bom: 'Bom', schema_version: SchemaVersion,
                                 xmlns: str) -> None:
    disclosure = bom.metadata.get_offline_disclosure()
    if disclosure is None or schema_version < _MIN_PROPERTY_SCHEMA_VERSION:
        return

    properties_data = _properties(disclosure)
    if not properties_data:
        return

    metadata = element.find(f'{{{xmlns}}}metadata')
    if metadata is None:
        metadata = SubElement(element, f'{{{xmlns}}}metadata')
    properties = metadata.find(f'{{{xmlns}}}properties')
    if properties is None:
        properties = SubElement(metadata, f'{{{xmlns}}}properties')
    for property_ in properties_data:
        property_element = SubElement(properties, f'{{{xmlns}}}property', {f'{{{xmlns}}}name': property_.name})
        property_element.text = property_.value


def offline_delivery_checklist(bom: 'Bom') -> dict[DisclosureDeliveryStatus, tuple[str, ...]]:
    disclosure = bom.metadata.get_offline_disclosure()
    if disclosure is None:
        return {status: () for status in DisclosureDeliveryStatus}
    return {
        status: tuple(field.name for field in fields)
        for status, fields in disclosure.delivery_checklist().items()
    }


def offline_delivery_review_items(bom: 'Bom') -> tuple[str, ...]:
    disclosure = bom.metadata.get_offline_disclosure()
    if disclosure is None:
        return ()
    return tuple(
        field.name
        for field in disclosure.fields
        if field.approved and field.delivery_status is not DisclosureDeliveryStatus.COMPLETE
    )


def offline_delivery_review_items_for_schema(
    bom: 'Bom', schema_version: SchemaVersion,
) -> tuple[str, ...]:
    disclosure = bom.metadata.get_offline_disclosure()
    if disclosure is None:
        return ()
    if schema_version < _MIN_PROPERTY_SCHEMA_VERSION:
        return tuple(field.name for field in disclosure.fields if field.approved)
    return offline_delivery_review_items(bom)
