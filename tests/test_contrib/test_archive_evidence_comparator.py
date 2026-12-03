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

from typing import Optional
from unittest import TestCase

from cyclonedx.contrib.bom import (
    ArchiveEvidenceComparator,
    ArchiveEvidenceDisposition,
    ArchiveEvidenceField,
)
from cyclonedx.model import (
    Copyright,
    ExternalReference,
    ExternalReferenceType,
    HashAlgorithm,
    HashType,
    XsUri,
)
from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component
from cyclonedx.model.component_evidence import (
    ComponentEvidence,
    Identity,
    IdentityField,
    Occurrence,
)
from cyclonedx.model.license import DisjunctiveLicense


class TestArchiveEvidenceComparator(TestCase):

    def test_same_hashes_with_conflicting_licenses_are_not_merged(self) -> None:
        left_bom = Bom(components=[self._component(licenses=[DisjunctiveLicense(id='MIT')])])
        right_bom = Bom(components=[self._component(licenses=[DisjunctiveLicense(id='Apache-2.0')])])

        result = ArchiveEvidenceComparator().compare(left_bom, right_bom)

        self.assertEqual(1, len(result))
        self.assertEqual(frozenset(left_bom.components.pop().hashes), result[0].hashes)
        self.assertEqual(ArchiveEvidenceDisposition.CONFIRMED_CONFLICT, result[0].disposition)
        self.assertEqual(ArchiveEvidenceField.LICENSE, result[0].differences[0].field)
        self.assertNotEqual(result[0].left_component, result[0].right_component)

    def test_additional_license_evidence_is_incomplete_source_material(self) -> None:
        left_bom = Bom(components=[self._component(licenses=[DisjunctiveLicense(id='MIT')])])
        right_bom = Bom(components=[self._component(licenses=[
            DisjunctiveLicense(id='MIT'),
            DisjunctiveLicense(id='Apache-2.0'),
        ])])

        result = ArchiveEvidenceComparator().compare(left_bom, right_bom)

        self.assertEqual(ArchiveEvidenceDisposition.INCOMPLETE_SOURCE_MATERIAL, result[0].disposition)
        self.assertEqual(ArchiveEvidenceField.LICENSE, result[0].differences[0].field)

    def test_overlapping_license_evidence_is_incomplete_source_material(self) -> None:
        left_bom = Bom(components=[self._component(licenses=[
            DisjunctiveLicense(id='MIT'),
            DisjunctiveLicense(id='BSD-3-Clause'),
        ])])
        right_bom = Bom(components=[self._component(licenses=[
            DisjunctiveLicense(id='MIT'),
            DisjunctiveLicense(id='Apache-2.0'),
        ])])

        result = ArchiveEvidenceComparator().compare(left_bom, right_bom)

        self.assertEqual(ArchiveEvidenceDisposition.INCOMPLETE_SOURCE_MATERIAL, result[0].disposition)
        self.assertEqual(ArchiveEvidenceField.LICENSE, result[0].differences[0].field)

    def test_missing_copyright_is_incomplete_source_material(self) -> None:
        left_bom = Bom(components=[self._component(copyright='Copyright A')])
        right_bom = Bom(components=[self._component()])

        result = ArchiveEvidenceComparator().compare(left_bom, right_bom)

        self.assertEqual(ArchiveEvidenceDisposition.INCOMPLETE_SOURCE_MATERIAL, result[0].disposition)
        self.assertEqual(ArchiveEvidenceField.COPYRIGHT, result[0].differences[0].field)

    def test_missing_evidence_is_incomplete_source_material(self) -> None:
        left_bom = Bom(components=[self._component(evidence=ComponentEvidence(
            copyright=[Copyright(text='Copyright A')]
        ))])
        right_bom = Bom(components=[self._component()])

        result = ArchiveEvidenceComparator().compare(left_bom, right_bom)

        self.assertEqual(ArchiveEvidenceDisposition.INCOMPLETE_SOURCE_MATERIAL, result[0].disposition)
        self.assertEqual(ArchiveEvidenceField.EVIDENCE, result[0].differences[0].field)
        self.assertFalse(result[0].externally_reportable)

    def test_report_excludes_incomplete_source_material(self) -> None:
        comparator = ArchiveEvidenceComparator()
        left_bom = Bom(components=[self._component(copyright='Copyright A')])
        right_bom = Bom(components=[self._component()])

        self.assertEqual((), comparator.report(left_bom, right_bom))
        self.assertEqual(1, len(comparator.compare(left_bom, right_bom)))

    def test_distinct_evidence_identity_is_incomplete_source_material(self) -> None:
        left_bom = Bom(components=[self._component(evidence=ComponentEvidence(identity=[
            Identity(field=IdentityField.HASH, concluded_value='a' * 64)
        ]))])
        right_bom = Bom(components=[self._component(evidence=ComponentEvidence(identity=[
            Identity(field=IdentityField.NAME, concluded_value='same-archive')
        ]))])

        result = ArchiveEvidenceComparator().compare(left_bom, right_bom)

        self.assertEqual(ArchiveEvidenceDisposition.INCOMPLETE_SOURCE_MATERIAL, result[0].disposition)
        self.assertEqual(ArchiveEvidenceField.EVIDENCE, result[0].differences[0].field)

    def test_additional_evidence_identity_is_not_conflict(self) -> None:
        hash_identity = Identity(field=IdentityField.HASH, concluded_value='a' * 64)
        name_identity = Identity(field=IdentityField.NAME, concluded_value='same-archive')
        left_bom = Bom(components=[self._component(evidence=ComponentEvidence(identity=[hash_identity]))])
        right_bom = Bom(components=[self._component(
            evidence=ComponentEvidence(identity=[hash_identity, name_identity])
        )])

        result = ArchiveEvidenceComparator().compare(left_bom, right_bom)

        self.assertEqual(ArchiveEvidenceDisposition.CONSISTENT, result[0].disposition)

    def test_conflicting_evidence_copyright_is_confirmed_conflict(self) -> None:
        left_bom = Bom(components=[self._component(evidence=ComponentEvidence(
            copyright=[Copyright(text='Copyright A')]
        ))])
        right_bom = Bom(components=[self._component(evidence=ComponentEvidence(
            copyright=[Copyright(text='Copyright B')]
        ))])

        result = ArchiveEvidenceComparator().compare(left_bom, right_bom)

        self.assertEqual(ArchiveEvidenceDisposition.CONFIRMED_CONFLICT, result[0].disposition)
        self.assertEqual(ArchiveEvidenceField.EVIDENCE_COPYRIGHT, result[0].differences[0].field)

    def test_missing_evidence_copyright_is_incomplete_source_material(self) -> None:
        left_bom = Bom(components=[self._component(evidence=ComponentEvidence(
            copyright=[Copyright(text='Copyright A')]
        ))])
        right_bom = Bom(components=[self._component(evidence=ComponentEvidence())])

        result = ArchiveEvidenceComparator().compare(left_bom, right_bom)

        self.assertEqual(ArchiveEvidenceDisposition.INCOMPLETE_SOURCE_MATERIAL, result[0].disposition)
        self.assertEqual(ArchiveEvidenceField.EVIDENCE_COPYRIGHT, result[0].differences[0].field)

    def test_additional_evidence_copyright_is_incomplete_source_material(self) -> None:
        left_bom = Bom(components=[self._component(evidence=ComponentEvidence(
            copyright=[Copyright(text='Copyright A')]
        ))])
        right_bom = Bom(components=[self._component(evidence=ComponentEvidence(
            copyright=[Copyright(text='Copyright A'), Copyright(text='Copyright B')]
        ))])

        result = ArchiveEvidenceComparator().compare(left_bom, right_bom)

        self.assertEqual(ArchiveEvidenceDisposition.INCOMPLETE_SOURCE_MATERIAL, result[0].disposition)
        self.assertEqual(ArchiveEvidenceField.EVIDENCE_COPYRIGHT, result[0].differences[0].field)

    def test_overlapping_evidence_copyright_is_incomplete_source_material(self) -> None:
        left_bom = Bom(components=[self._component(evidence=ComponentEvidence(copyright=[
            Copyright(text='Copyright A'),
            Copyright(text='Copyright B'),
        ]))])
        right_bom = Bom(components=[self._component(evidence=ComponentEvidence(copyright=[
            Copyright(text='Copyright A'),
            Copyright(text='Copyright C'),
        ]))])

        result = ArchiveEvidenceComparator().compare(left_bom, right_bom)

        self.assertEqual(ArchiveEvidenceDisposition.INCOMPLETE_SOURCE_MATERIAL, result[0].disposition)
        self.assertEqual(ArchiveEvidenceField.EVIDENCE_COPYRIGHT, result[0].differences[0].field)

    def test_distribution_reference_change_is_display_path_change(self) -> None:
        left_bom = Bom(components=[self._component(external_references=[
            ExternalReference(type=ExternalReferenceType.DISTRIBUTION, url=XsUri('https://example.test/a.tar.gz'))
        ])])
        right_bom = Bom(components=[self._component(external_references=[
            ExternalReference(
                type=ExternalReferenceType.DISTRIBUTION,
                url=XsUri('https://mirror.example.test/a.tar.gz')
            )
        ])])

        result = ArchiveEvidenceComparator().compare(left_bom, right_bom)

        self.assertEqual(ArchiveEvidenceDisposition.DISPLAY_PATH_CHANGE, result[0].disposition)
        self.assertEqual(ArchiveEvidenceField.EXTERNAL_REFERENCE, result[0].differences[0].field)

    def test_occurrence_change_is_display_path_change(self) -> None:
        left_bom = Bom(components=[self._component(evidence=ComponentEvidence(occurrences=[
            Occurrence(location='/build/a/a.tar.gz')
        ]))])
        right_bom = Bom(components=[self._component(evidence=ComponentEvidence(occurrences=[
            Occurrence(location='/build/b/a.tar.gz')
        ]))])

        result = ArchiveEvidenceComparator().compare(left_bom, right_bom)

        self.assertEqual(ArchiveEvidenceDisposition.DISPLAY_PATH_CHANGE, result[0].disposition)
        self.assertEqual(ArchiveEvidenceField.OCCURRENCE_PATH, result[0].differences[0].field)
        self.assertTrue(result[0].externally_reportable)

    def test_license_reference_change_is_confirmed_conflict(self) -> None:
        left_bom = Bom(components=[self._component(external_references=[
            ExternalReference(type=ExternalReferenceType.LICENSE, url=XsUri('https://example.test/license-a'))
        ])])
        right_bom = Bom(components=[self._component(external_references=[
            ExternalReference(type=ExternalReferenceType.LICENSE, url=XsUri('https://example.test/license-b'))
        ])])

        result = ArchiveEvidenceComparator().compare(left_bom, right_bom)

        self.assertEqual(ArchiveEvidenceDisposition.CONFIRMED_CONFLICT, result[0].disposition)
        self.assertEqual(ArchiveEvidenceField.EXTERNAL_REFERENCE, result[0].differences[0].field)

    def test_all_same_hash_candidates_are_compared(self) -> None:
        left_bom = Bom(components=[
            self._component(copyright='Copyright A'),
            self._component(copyright='Copyright B'),
        ])
        right_bom = Bom(components=[self._component(copyright='Copyright A')])

        result = ArchiveEvidenceComparator().compare(left_bom, right_bom)

        self.assertEqual(2, len(result))
        self.assertSetEqual(
            {
                ArchiveEvidenceDisposition.CONSISTENT,
                ArchiveEvidenceDisposition.CONFIRMED_CONFLICT,
            },
            {comparison.disposition for comparison in result}
        )

    def test_components_with_different_hash_sets_are_not_paired(self) -> None:
        left_bom = Bom(components=[self._component(hashes=[
            HashType(alg=HashAlgorithm.SHA_256, content='a' * 64)
        ])])
        right_bom = Bom(components=[self._component(hashes=[
            HashType(alg=HashAlgorithm.SHA_256, content='a' * 64),
            HashType(alg=HashAlgorithm.SHA_512, content='b' * 128),
        ])])

        result = ArchiveEvidenceComparator().compare(left_bom, right_bom)

        self.assertEqual((), result)

    @staticmethod
    def _component(
        *,
        hashes: Optional[list[HashType]] = None,
        copyright: Optional[str] = None,
        licenses: Optional[list[DisjunctiveLicense]] = None,
        external_references: Optional[list[ExternalReference]] = None,
        evidence: Optional[ComponentEvidence] = None,
    ) -> Component:
        return Component(
            name='same-archive',
            version='1.0.0',
            hashes=hashes or [HashType(alg=HashAlgorithm.SHA_256, content='a' * 64)],
            copyright=copyright,
            licenses=licenses or [],
            external_references=external_references or [],
            evidence=evidence,
        )
