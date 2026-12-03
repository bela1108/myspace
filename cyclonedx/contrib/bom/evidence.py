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

"""Horizontal comparison of evidence for byte-identical component archives."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Optional

from ...model import ExternalReference, ExternalReferenceType

if TYPE_CHECKING:  # pragma: no cover
    from ...model.bom import Bom
    from ...model.component import Component
    from ...model.component_evidence import ComponentEvidence


class ArchiveEvidenceDisposition(str, Enum):
    """Classification of a horizontal archive evidence comparison."""

    CONFIRMED_CONFLICT = 'confirmed-conflict'
    INCOMPLETE_SOURCE_MATERIAL = 'incomplete-source-material'
    DISPLAY_PATH_CHANGE = 'display-path-change'
    CONSISTENT = 'consistent'


class ArchiveEvidenceField(str, Enum):
    """Component or evidence field that caused a comparison difference."""

    COPYRIGHT = 'copyright'
    EVIDENCE = 'evidence'
    EVIDENCE_COPYRIGHT = 'evidence-copyright'
    EVIDENCE_LICENSE = 'evidence-license'
    EXTERNAL_REFERENCE = 'external-reference'
    LICENSE = 'license'
    OCCURRENCE_PATH = 'occurrence-path'


_DISPLAY_REFERENCE_TYPES = frozenset({
    ExternalReferenceType.DISTRIBUTION,
    ExternalReferenceType.DISTRIBUTION_INTAKE,
    ExternalReferenceType.SOURCE_DISTRIBUTION,
    ExternalReferenceType.VCS,
    ExternalReferenceType.WEBSITE,
})


@dataclass(frozen=True)
class ArchiveEvidenceDifference:
    """One field-level difference and the confidence of its interpretation."""

    field: ArchiveEvidenceField
    disposition: ArchiveEvidenceDisposition
    left: object = None
    right: object = None


@dataclass(frozen=True)
class ArchiveEvidenceComparison:
    """Complete internal comparison result for two same-hash component records."""

    hashes: frozenset[object]
    left_component: 'Component'
    right_component: 'Component'
    disposition: ArchiveEvidenceDisposition
    differences: tuple[ArchiveEvidenceDifference, ...] = field(default_factory=tuple)

    @property
    def externally_reportable(self) -> bool:
        return self.disposition is not ArchiveEvidenceDisposition.INCOMPLETE_SOURCE_MATERIAL


class ArchiveEvidenceComparator:
    """Compare component records that identify the same archive by hashes."""

    def report(self, left_bom: 'Bom', right_bom: 'Bom') -> tuple[ArchiveEvidenceComparison, ...]:
        """Return only comparisons with externally confirmable conclusions."""
        return tuple(
            comparison
            for comparison in self.compare(left_bom, right_bom)
            if comparison.externally_reportable
        )

    def compare(self, left_bom: 'Bom', right_bom: 'Bom') -> tuple[ArchiveEvidenceComparison, ...]:
        left_groups = self._group_by_hashes(left_bom._get_all_components())
        right_groups = self._group_by_hashes(right_bom._get_all_components())
        return tuple(
            comparison
            for hashes, left_components in left_groups.items()
            for left_component in left_components
            for right_component in right_groups.get(hashes, ())
            for comparison in (self._compare_pair(left_component, right_component),)
        )

    @staticmethod
    def _group_by_hashes(components: Iterable['Component']) -> Mapping[frozenset[object], tuple['Component', ...]]:
        groups: dict[frozenset[object], list['Component']] = {}
        for component in components:
            if component.hashes:
                groups.setdefault(frozenset(component.hashes), []).append(component)
        return {
            hashes: tuple(components)
            for hashes, components in sorted(groups.items(), key=lambda item: str(item[0]))
        }

    def _compare_pair(self, left: 'Component', right: 'Component') -> ArchiveEvidenceComparison:
        differences = (
            *self._compare_copyright(left, right),
            *self._compare_licenses(left, right),
            *self._compare_evidence(left.evidence, right.evidence),
            *self._compare_external_references(left, right),
            *self._compare_occurrence_paths(left.evidence, right.evidence),
        )
        disposition = self._overall_disposition(differences)
        return ArchiveEvidenceComparison(frozenset(left.hashes), left, right, disposition, differences)

    @staticmethod
    def _compare_copyright(left: 'Component', right: 'Component') -> tuple[ArchiveEvidenceDifference, ...]:
        if left.copyright == right.copyright:
            return ()
        if not left.copyright or not right.copyright:
            return (ArchiveEvidenceDifference(
                ArchiveEvidenceField.COPYRIGHT,
                ArchiveEvidenceDisposition.INCOMPLETE_SOURCE_MATERIAL,
                left.copyright,
                right.copyright,
            ),)
        return (ArchiveEvidenceDifference(
            ArchiveEvidenceField.COPYRIGHT,
            ArchiveEvidenceDisposition.CONFIRMED_CONFLICT,
            left.copyright,
            right.copyright,
        ),)

    def _compare_licenses(
        self,
        left: 'Component',
        right: 'Component',
    ) -> tuple[ArchiveEvidenceDifference, ...]:
        left_licenses = set(left.licenses)
        right_licenses = set(right.licenses)
        if left_licenses == right_licenses:
            return ()
        return (ArchiveEvidenceDifference(
            ArchiveEvidenceField.LICENSE,
            self._set_disposition(left_licenses, right_licenses),
            tuple(left_licenses),
            tuple(right_licenses),
        ),)

    def _compare_evidence(
        self,
        left: Optional['ComponentEvidence'],
        right: Optional['ComponentEvidence'],
    ) -> tuple[ArchiveEvidenceDifference, ...]:
        if left == right:
            return ()
        if left is None or right is None:
            return (ArchiveEvidenceDifference(
                ArchiveEvidenceField.EVIDENCE,
                ArchiveEvidenceDisposition.INCOMPLETE_SOURCE_MATERIAL,
                left,
                right,
            ),)
        differences = (
            *self._compare_evidence_licenses(left, right),
            *self._compare_evidence_copyright(left, right),
        )
        left_identity = set(left.identity)
        right_identity = set(right.identity)
        if left_identity != right_identity and not (
            left_identity <= right_identity or right_identity <= left_identity
        ):
            differences += (ArchiveEvidenceDifference(
                ArchiveEvidenceField.EVIDENCE,
                ArchiveEvidenceDisposition.INCOMPLETE_SOURCE_MATERIAL,
                tuple(left_identity),
                tuple(right_identity),
            ),)
        if left.callstack != right.callstack:
            differences += (ArchiveEvidenceDifference(
                ArchiveEvidenceField.EVIDENCE,
                ArchiveEvidenceDisposition.INCOMPLETE_SOURCE_MATERIAL,
                left.callstack,
                right.callstack,
            ),)
        return differences

    def _compare_evidence_licenses(
        self,
        left: 'ComponentEvidence',
        right: 'ComponentEvidence',
    ) -> tuple[ArchiveEvidenceDifference, ...]:
        left_licenses = set(left.licenses)
        right_licenses = set(right.licenses)
        if left_licenses == right_licenses:
            return ()
        return (ArchiveEvidenceDifference(
            ArchiveEvidenceField.EVIDENCE_LICENSE,
            self._set_disposition(left_licenses, right_licenses),
            tuple(left_licenses),
            tuple(right_licenses),
        ),)

    def _compare_evidence_copyright(
        self,
        left: 'ComponentEvidence',
        right: 'ComponentEvidence',
    ) -> tuple[ArchiveEvidenceDifference, ...]:
        left_copyright = set(left.copyright)
        right_copyright = set(right.copyright)
        if left_copyright == right_copyright:
            return ()
        return (ArchiveEvidenceDifference(
            ArchiveEvidenceField.EVIDENCE_COPYRIGHT,
            self._set_disposition(left_copyright, right_copyright),
            tuple(left_copyright),
            tuple(right_copyright),
        ),)

    @staticmethod
    def _set_disposition(left: set[object], right: set[object]) -> ArchiveEvidenceDisposition:
        if not left or not right or left <= right or right <= left or left & right:
            return ArchiveEvidenceDisposition.INCOMPLETE_SOURCE_MATERIAL
        return ArchiveEvidenceDisposition.CONFIRMED_CONFLICT

    def _compare_external_references(
        self,
        left: 'Component',
        right: 'Component',
    ) -> tuple[ArchiveEvidenceDifference, ...]:
        differences = []
        for reference_type in self._reference_types(left, right):
            left_references = self._references(left, reference_type)
            right_references = self._references(right, reference_type)
            if left_references == right_references:
                continue
            disposition = self._reference_disposition(left_references, right_references)
            differences.append(ArchiveEvidenceDifference(
                ArchiveEvidenceField.EXTERNAL_REFERENCE,
                disposition,
                left_references,
                right_references,
            ))
        return tuple(differences)

    @staticmethod
    def _reference_types(left: 'Component', right: 'Component') -> tuple[ExternalReferenceType, ...]:
        return tuple(sorted(
            {reference.type for reference in left.external_references}
            | {reference.type for reference in right.external_references}
        ))

    @staticmethod
    def _references(component: 'Component', reference_type: ExternalReferenceType) -> tuple[ExternalReference, ...]:
        return tuple(sorted(
            reference for reference in component.external_references
            if reference.type is reference_type
        ))

    def _reference_disposition(
        self,
        left: tuple[ExternalReference, ...],
        right: tuple[ExternalReference, ...],
    ) -> ArchiveEvidenceDisposition:
        left_references = set(left)
        right_references = set(right)
        if all(reference.type in _DISPLAY_REFERENCE_TYPES for reference in (*left, *right)):
            return ArchiveEvidenceDisposition.DISPLAY_PATH_CHANGE
        if not left_references or not right_references or left_references <= right_references or \
                right_references <= left_references:
            return ArchiveEvidenceDisposition.INCOMPLETE_SOURCE_MATERIAL
        return ArchiveEvidenceDisposition.CONFIRMED_CONFLICT

    @staticmethod
    def _compare_occurrence_paths(
        left: Optional['ComponentEvidence'],
        right: Optional['ComponentEvidence'],
    ) -> tuple[ArchiveEvidenceDifference, ...]:
        left_paths = () if left is None else tuple(sorted(occurrence.location for occurrence in left.occurrences))
        right_paths = () if right is None else tuple(sorted(occurrence.location for occurrence in right.occurrences))
        if left_paths == right_paths:
            return ()
        left_path_set = set(left_paths)
        right_path_set = set(right_paths)
        if not left_path_set or not right_path_set or left_path_set <= right_path_set or \
                right_path_set <= left_path_set:
            return (ArchiveEvidenceDifference(
                ArchiveEvidenceField.OCCURRENCE_PATH,
                ArchiveEvidenceDisposition.INCOMPLETE_SOURCE_MATERIAL,
                left_paths,
                right_paths,
            ),)
        return (ArchiveEvidenceDifference(
            ArchiveEvidenceField.OCCURRENCE_PATH,
            ArchiveEvidenceDisposition.DISPLAY_PATH_CHANGE,
            tuple(left_path_set),
            tuple(right_path_set),
        ),)

    @staticmethod
    def _overall_disposition(differences: Iterable[ArchiveEvidenceDifference]) -> ArchiveEvidenceDisposition:
        dispositions = {difference.disposition for difference in differences}
        if ArchiveEvidenceDisposition.CONFIRMED_CONFLICT in dispositions:
            return ArchiveEvidenceDisposition.CONFIRMED_CONFLICT
        if ArchiveEvidenceDisposition.INCOMPLETE_SOURCE_MATERIAL in dispositions:
            return ArchiveEvidenceDisposition.INCOMPLETE_SOURCE_MATERIAL
        if ArchiveEvidenceDisposition.DISPLAY_PATH_CHANGE in dispositions:
            return ArchiveEvidenceDisposition.DISPLAY_PATH_CHANGE
        return ArchiveEvidenceDisposition.CONSISTENT
