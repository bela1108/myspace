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
from unittest import TestCase

from packageurl import PackageURL

from cyclonedx.contrib.provenance.audit import ProvenanceAuditor
from cyclonedx.contrib.provenance.models import (
    ApprovalKind,
    ApprovalRecord,
    AuditStatus,
    DistributionScope,
    FindingCode,
    ProductEdge,
    RepackagingRelation,
)
from cyclonedx.model import ExternalReference, ExternalReferenceType, XsUri
from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model.contact import OrganizationalEntity
from cyclonedx.output import make_outputter
from cyclonedx.schema import OutputFormat, SchemaVersion

SHARED_PURL = 'pkg:pypi/acme-lib@1.2.3'
UPSTREAM_PUBLISHER = 'Acme Upstream'
WRAPPER_PUBLISHER = 'Example Corp'
APPROVED_LINK = 'https://upstream.example/acme-lib/sources'
UNAPPROVED_LINK = 'https://random.example/mirror'


def _shared_purl() -> PackageURL:
    return PackageURL.from_string(SHARED_PURL)


def _reference_bom() -> Bom:
    """The upstream manifest: ships acme-lib, published by the supplier."""
    bom = Bom()
    product = Component(
        name='reference-media', type=ComponentType.APPLICATION,
        bom_ref='ref-product', publisher=UPSTREAM_PUBLISHER)
    bom.metadata.component = product
    component = Component(
        name='acme-lib', version='1.2.3', bom_ref='ref-acme-lib',
        publisher=UPSTREAM_PUBLISHER, purl=_shared_purl())
    bom.components.add(component)
    bom.register_dependency(product, [component])
    return bom


def _as_is_bom() -> Bom:
    """An installation medium that redistributes the same component version as-is."""
    bom = Bom()
    product = Component(
        name='as-is-media', type=ComponentType.APPLICATION,
        bom_ref='asis-product', publisher=UPSTREAM_PUBLISHER)
    bom.metadata.component = product
    component = Component(
        name='acme-lib', version='1.2.3', bom_ref='asis-acme-lib',
        publisher=UPSTREAM_PUBLISHER, purl=_shared_purl(),
        external_references=[ExternalReference(
            type=ExternalReferenceType.SOURCE_DISTRIBUTION,
            url=XsUri(APPROVED_LINK))])
    bom.components.add(component)
    bom.register_dependency(product, [component])
    return bom


def _repackaged_bom(*, sample_link: bool = False) -> Bom:
    """An installation medium that wraps the same source in its own component."""
    bom = Bom()
    product = Component(
        name='repackaged-media', type=ComponentType.APPLICATION,
        bom_ref='repack-product', publisher=WRAPPER_PUBLISHER)
    bom.metadata.component = product
    sample = Component(
        name='acme-lib', version='1.2.3', bom_ref='repack-sample',
        purl=_shared_purl(),
        external_references=[ExternalReference(
            type=ExternalReferenceType.SOURCE_DISTRIBUTION,
            url=XsUri(APPROVED_LINK))] if sample_link else [])
    wrapper = Component(
        name='acme-lib-wrapped', version='1.2.3', bom_ref='repack-wrapper',
        publisher=WRAPPER_PUBLISHER, components=[sample])
    bom.components.add(wrapper)
    bom.register_dependency(product, [wrapper])
    bom.register_dependency(wrapper, [sample])
    return bom


def _supplier_approval(scope: DistributionScope = DistributionScope.EXTERNAL) -> ApprovalRecord:
    return ApprovalRecord(
        kind=ApprovalKind.SUPPLIER, subject=SHARED_PURL,
        issuer=UPSTREAM_PUBLISHER, scope=scope)


class TestProvenanceAuditorRelations(TestCase):

    def test_as_is_redistribution_keeps_supplier_approval(self) -> None:
        auditor = ProvenanceAuditor([
            _supplier_approval(),
            ApprovalRecord(kind=ApprovalKind.LINK, subject=APPROVED_LINK),
        ])
        report = auditor.audit(_reference_bom(), _as_is_bom())
        self.assertEqual(1, len(report.candidate))
        item = report.candidate[0]
        self.assertEqual(RepackagingRelation.AS_IS, item.relation)
        self.assertEqual(AuditStatus.APPROVED, item.status)
        self.assertEqual(UPSTREAM_PUBLISHER, item.publisher)
        self.assertEqual((), item.findings)

    def test_same_purl_does_not_copy_supplier_approval_to_wrapper_publisher(self) -> None:
        auditor = ProvenanceAuditor([_supplier_approval()])
        report = auditor.audit(_reference_bom(), _repackaged_bom())
        by_ref = {item.bom_ref: item for item in report.candidate}
        sample = by_ref['repack-sample']
        # the effective publisher is the parent container publisher
        self.assertEqual(WRAPPER_PUBLISHER, sample.publisher)
        self.assertEqual(RepackagingRelation.REPACKAGED, sample.relation)
        # the supplier approval must not be copied to the new wrapper publisher
        self.assertEqual(AuditStatus.UNAPPROVED, sample.status)
        self.assertIn(
            FindingCode.SUPPLIER_APPROVAL_NOT_TRANSFERRED,
            {finding.code for finding in sample.findings})
        # the reference item keeps its own approval
        self.assertEqual(1, len(report.reference))
        self.assertEqual(AuditStatus.APPROVED, report.reference[0].status)
        self.assertEqual(RepackagingRelation.AS_IS, report.reference[0].relation)

    def test_unknown_inventory_item_is_unapproved(self) -> None:
        auditor = ProvenanceAuditor([_supplier_approval()])
        candidate = Bom()
        candidate.components.add(Component(
            name='other-lib', version='9.9', bom_ref='other',
            publisher=UPSTREAM_PUBLISHER,
            purl=PackageURL.from_string('pkg:pypi/other-lib@9.9')))
        report = auditor.audit(_reference_bom(), candidate)
        self.assertEqual(RepackagingRelation.UNKNOWN, report.candidate[0].relation)
        self.assertEqual(AuditStatus.UNAPPROVED, report.candidate[0].status)

    def test_supplier_name_serves_as_publisher_identity(self) -> None:
        auditor = ProvenanceAuditor([_supplier_approval()])
        candidate = Bom()
        component = Component(
            name='acme-lib', version='1.2.3', bom_ref='supplied',
            supplier=OrganizationalEntity(name=UPSTREAM_PUBLISHER),
            purl=_shared_purl())
        candidate.components.add(component)
        report = auditor.audit(_reference_bom(), candidate)
        item = report.candidate[0]
        self.assertEqual(UPSTREAM_PUBLISHER, item.publisher)
        self.assertEqual(RepackagingRelation.AS_IS, item.relation)
        self.assertEqual(AuditStatus.APPROVED, item.status)


class TestProvenanceAuditorMetadata(TestCase):

    def test_incomplete_metadata_is_kept_for_review(self) -> None:
        auditor = ProvenanceAuditor([_supplier_approval()])
        candidate = Bom()
        candidate.components.add(Component(name='mystery', bom_ref='mystery'))
        candidate.components.add(Component(
            name='acme-lib', bom_ref='no-publisher', purl=_shared_purl()))
        report = auditor.audit(_reference_bom(), candidate)
        self.assertEqual(2, len(report.review))
        by_ref = {item.bom_ref: item for item in report.review}
        self.assertEqual({'mystery', 'no-publisher'}, set(by_ref))
        for item in report.review:
            self.assertIn(
                FindingCode.INCOMPLETE_METADATA,
                {finding.code for finding in item.findings})
        # the parent container publisher applies to nested items
        report = auditor.audit(_reference_bom(), _repackaged_bom())
        by_ref = {item.bom_ref: item for item in report.candidate}
        self.assertNotIn('repack-sample', {item.bom_ref for item in report.review})
        self.assertEqual(WRAPPER_PUBLISHER, by_ref['repack-sample'].publisher)


class TestProvenanceAuditorLinks(TestCase):

    def test_unapproved_link_is_flagged(self) -> None:
        auditor = ProvenanceAuditor([_supplier_approval()])
        candidate = _as_is_bom()
        component = next(iter(candidate.components))
        component.external_references.add(ExternalReference(
            type=ExternalReferenceType.WEBSITE, url=XsUri(UNAPPROVED_LINK)))
        report = auditor.audit(_reference_bom(), candidate)
        item = report.candidate[0]
        by_url = {audit.url: audit for audit in item.link_audits}
        self.assertFalse(by_url[APPROVED_LINK].approved)
        self.assertFalse(by_url[UNAPPROVED_LINK].approved)
        self.assertIn(
            FindingCode.UNAPPROVED_LINK,
            {finding.code for finding in item.findings})

    def test_approved_link_is_not_flagged(self) -> None:
        auditor = ProvenanceAuditor([
            _supplier_approval(),
            ApprovalRecord(kind=ApprovalKind.LINK, subject=APPROVED_LINK),
        ])
        report = auditor.audit(_reference_bom(), _as_is_bom())
        item = report.candidate[0]
        self.assertEqual(1, len(item.link_audits))
        self.assertTrue(item.link_audits[0].approved)
        self.assertEqual((), item.findings)


class TestProvenanceAuditorScope(TestCase):

    def test_external_distribution_requires_external_approval_scope(self) -> None:
        candidate = _as_is_bom()
        component = next(iter(candidate.components))
        component.is_external = True
        internal_only = ProvenanceAuditor([_supplier_approval(DistributionScope.INTERNAL)])
        report = internal_only.audit(_reference_bom(), candidate)
        self.assertEqual(AuditStatus.UNAPPROVED, report.candidate[0].status)
        external = ProvenanceAuditor([_supplier_approval(DistributionScope.EXTERNAL)])
        report = external.audit(_reference_bom(), candidate)
        self.assertEqual(AuditStatus.APPROVED, report.candidate[0].status)

    def test_internal_distribution_accepts_any_approval_scope(self) -> None:
        auditor = ProvenanceAuditor([_supplier_approval(DistributionScope.INTERNAL)])
        report = auditor.audit(_reference_bom(), _as_is_bom())
        self.assertEqual(AuditStatus.APPROVED, report.candidate[0].status)


class TestProvenanceAuditorOutput(TestCase):

    def test_independently_approved_sample_finds_product_edge_in_output(self) -> None:
        auditor = ProvenanceAuditor([
            _supplier_approval(),
            ApprovalRecord(
                kind=ApprovalKind.SAMPLE, subject=SHARED_PURL,
                issuer=WRAPPER_PUBLISHER, scope=DistributionScope.EXTERNAL),
        ])
        candidate = _repackaged_bom()
        output = make_outputter(candidate, OutputFormat.JSON, SchemaVersion.V1_7).output_as_string()
        report = auditor.audit_output(_reference_bom(), output)
        by_ref = {item.bom_ref: item for item in report.candidate}
        sample = by_ref['repack-sample']
        # the independent approval was issued to the wrapper publisher
        self.assertEqual(AuditStatus.APPROVED, sample.status)
        self.assertEqual(RepackagingRelation.REPACKAGED, sample.relation)
        # the correct product edge is found in the formal output
        self.assertEqual(
            ProductEdge(source_ref='repack-wrapper', target_ref='repack-sample'),
            sample.product_edge)
        document = json.loads(output)
        edges = {
            (dependency['ref'], target)
            for dependency in document['dependencies']
            for target in dependency.get('dependsOn', [])}
        self.assertIn(('repack-wrapper', 'repack-sample'), edges)
        self.assertIn(('repack-product', 'repack-wrapper'), edges)

    def test_output_audit_matches_model_audit(self) -> None:
        auditor = ProvenanceAuditor([_supplier_approval()])
        reference = _reference_bom()
        candidate = _repackaged_bom()
        output = make_outputter(candidate, OutputFormat.JSON, SchemaVersion.V1_7).output_as_string()
        model_report = auditor.audit(reference, candidate)
        output_report = auditor.audit_output(reference, output)
        self.assertEqual(
            [(item.bom_ref, item.relation, item.status) for item in model_report.candidate],
            [(item.bom_ref, item.relation, item.status) for item in output_report.candidate])

    def test_approved_item_without_any_edge_is_flagged(self) -> None:
        auditor = ProvenanceAuditor([_supplier_approval()])
        candidate = _as_is_bom()
        candidate.dependencies.clear()
        report = auditor.audit(_reference_bom(), candidate)
        item = report.candidate[0]
        self.assertEqual(AuditStatus.APPROVED, item.status)
        self.assertIsNone(item.product_edge)
        self.assertIn(
            FindingCode.PRODUCT_EDGE_MISSING,
            {finding.code for finding in item.findings})


class TestProvenanceAuditReport(TestCase):

    def test_report_groups_candidate_items(self) -> None:
        auditor = ProvenanceAuditor([_supplier_approval()])
        candidate = _repackaged_bom()
        candidate.components.add(Component(name='mystery', bom_ref='mystery'))
        report = auditor.audit(_reference_bom(), candidate)
        self.assertEqual((), report.approved)
        # the repackaged sample is unapproved;
        self.assertEqual(1, len(report.unapproved))
        # the wrapper (no purl) and the mystery item stay for review
        self.assertEqual(2, len(report.review))
        self.assertEqual(
            len(report.candidate),
            len(report.approved) + len(report.unapproved) + len(report.review))
