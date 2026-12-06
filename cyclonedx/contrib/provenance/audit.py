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
Provenance auditing based on repackaging relationships.

The typical scenario involves two installation media that ship the same
software component version: one redistributes the component as-is, the other
places the related source into its own wrapper component. The auditor
classifies the repackaging relationship of every inventory item and decides
which approvals apply - on the CycloneDX model as well as on the formal
(serialized JSON) output.

Audit dimensions, kept strictly separate:

- component identity: items are matched across manifests by PackageURL.
- parent container publisher: the effective publisher identity of an item is
  its own publisher/supplier, or - if unset - the publisher of the parent
  container it is wrapped in.
- link approval: every external reference link needs its own approval.
- distribution scope: internal vs. external distribution
  (see Component.is_external); an external item requires an approval that
  covers external distribution.

Rules:

- Inventory items with incomplete metadata (no PackageURL or no publisher
  identity) are kept in the report for manual review.
- When two manifests contain the same PackageURL, a supplier approval is
  never copied to a new wrapper publisher: the repackaged item needs an
  approval issued to the new publisher identity.
- Independently approved samples are reported with the product edge they
  are reachable through, so the edge can be located in the formal output.
"""

__all__ = [
    'ProvenanceAuditor',
]

import json
from collections.abc import Iterable, Mapping
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Set, Tuple, Union

from packageurl import PackageURL

from ..._internal.compare import ComparablePackageURL as _ComparablePackageURL
from .models import (
    ApprovalKind,
    ApprovalRecord,
    AuditStatus,
    ComponentAudit,
    DistributionScope,
    Finding,
    FindingCode,
    LinkAudit,
    ProductEdge,
    ProvenanceAuditReport,
    RepackagingRelation,
)

if TYPE_CHECKING:  # pragma: no cover
    from ...model.bom import Bom
    from ...model.component import Component

_PurlKey = Tuple[Any, ...]
_Edge = Tuple[str, str]


def _purl_key(purl: Optional[str]) -> Optional[_PurlKey]:
    """Normalize a PackageURL string to a comparable, hashable key."""
    if purl is None:
        return None
    try:
        return tuple(_ComparablePackageURL(PackageURL.from_string(purl)))
    except ValueError:
        return ('raw', purl)


class _ComponentView:
    """Normalized, source-agnostic view of an inventory item."""

    __slots__ = (
        'bom_ref', 'purl', 'identity', 'scope', 'links', 'parent_ref', 'is_product',
    )

    def __init__(
        self, *,
        bom_ref: Optional[str],
        purl: Optional[str],
        identity: Optional[str],
        scope: DistributionScope,
        links: Tuple[str, ...],
        parent_ref: Optional[str],
        is_product: bool,
    ) -> None:
        self.bom_ref = bom_ref
        self.purl = purl
        self.identity = identity
        self.scope = scope
        self.links = links
        self.parent_ref = parent_ref
        self.is_product = is_product


def _scope_of(is_external: Optional[bool]) -> DistributionScope:
    return DistributionScope.EXTERNAL if is_external else DistributionScope.INTERNAL


def _views_from_model(bom: 'Bom') -> Tuple[List[_ComponentView], Set[_Edge], Optional[str]]:
    views: List[_ComponentView] = []
    edges: Set[_Edge] = set()

    def collect(component: 'Component', parent: Optional[_ComponentView], is_product: bool) -> None:
        bom_ref = component.bom_ref.value
        own_identity = component.publisher or (component.supplier.name if component.supplier else None)
        view = _ComponentView(
            bom_ref=bom_ref,
            purl=str(component.purl) if component.purl is not None else None,
            identity=own_identity or (parent.identity if parent else None),
            scope=_scope_of(component.is_external),
            links=tuple(str(er.url) for er in component.external_references),
            parent_ref=parent.bom_ref if parent else None,
            is_product=is_product,
        )
        views.append(view)
        if parent is not None and parent.bom_ref is not None and bom_ref is not None:
            edges.add((parent.bom_ref, bom_ref))
        for child in component.components:
            collect(child, view, False)

    product_ref: Optional[str] = None
    product = bom.metadata.component
    if product is not None:
        product_ref = product.bom_ref.value
        collect(product, None, True)
    for component in bom.components:
        collect(component, None, False)
    for dependency in bom.dependencies:
        source = dependency.ref.value
        for target in dependency.dependencies:
            target_ref = target.ref.value
            if source is not None and target_ref is not None:
                edges.add((source, target_ref))
    return views, edges, product_ref


def _views_from_output(doc: Mapping[str, Any]) -> Tuple[List[_ComponentView], Set[_Edge], Optional[str]]:
    views: List[_ComponentView] = []
    edges: Set[_Edge] = set()

    def collect(component: Mapping[str, Any], parent: Optional[_ComponentView], is_product: bool) -> None:
        bom_ref = component.get('bom-ref')
        supplier = component.get('supplier') or {}
        own_identity = component.get('publisher') or supplier.get('name')
        view = _ComponentView(
            bom_ref=bom_ref,
            purl=component.get('purl'),
            identity=own_identity or (parent.identity if parent else None),
            scope=_scope_of(component.get('isExternal')),
            links=tuple(
                str(er.get('url')) for er in component.get('externalReferences') or []
                if er.get('url') is not None),
            parent_ref=parent.bom_ref if parent else None,
            is_product=is_product,
        )
        views.append(view)
        if parent is not None and parent.bom_ref is not None and bom_ref is not None:
            edges.add((parent.bom_ref, bom_ref))
        for child in component.get('components') or []:
            collect(child, view, False)

    product_ref: Optional[str] = None
    metadata = doc.get('metadata') or {}
    product = metadata.get('component')
    if isinstance(product, Mapping):
        product_ref = product.get('bom-ref')
        collect(product, None, True)
    for component in doc.get('components') or []:
        collect(component, None, False)
    for dependency in doc.get('dependencies') or []:
        source = dependency.get('ref')
        for target_ref in dependency.get('dependsOn') or []:
            if source is not None and target_ref is not None:
                edges.add((source, target_ref))
    return views, edges, product_ref


class ProvenanceAuditor:
    """
    Audit the provenance of inventory items across installation media,
    based on repackaging relationships.

    :param approvals: the approval records the auditor may rely on.
    """

    def __init__(self, approvals: Iterable[ApprovalRecord] = ()) -> None:
        self._approvals = tuple(approvals)

    @property
    def approvals(self) -> Tuple[ApprovalRecord, ...]:
        return self._approvals

    def audit(self, reference: 'Bom', candidate: 'Bom') -> ProvenanceAuditReport:
        """
        Audit a candidate manifest against a reference manifest,
        both as CycloneDX models.
        """
        ref_views, ref_edges, ref_product = _views_from_model(reference)
        cand_views, cand_edges, cand_product = _views_from_model(candidate)
        return self._audit_views(ref_views, ref_edges, ref_product,
                                 cand_views, cand_edges, cand_product)

    def audit_output(
        self, reference: 'Bom', candidate_output: Union[str, Mapping[str, Any]]
    ) -> ProvenanceAuditReport:
        """
        Audit the formal (serialized JSON) output of a candidate manifest
        against a reference manifest model.

        :param candidate_output: the serialized JSON document of the candidate
            manifest, as string or as already-parsed mapping.
        """
        doc = json.loads(candidate_output) if isinstance(candidate_output, str) else candidate_output
        ref_views, ref_edges, ref_product = _views_from_model(reference)
        cand_views, cand_edges, cand_product = _views_from_output(doc)
        return self._audit_views(ref_views, ref_edges, ref_product,
                                 cand_views, cand_edges, cand_product)

    def _audit_views(
        self,
        ref_views: List[_ComponentView], ref_edges: Set[_Edge], ref_product: Optional[str],
        cand_views: List[_ComponentView], cand_edges: Set[_Edge], cand_product: Optional[str],
    ) -> ProvenanceAuditReport:
        ref_by_purl: Dict[_PurlKey, _ComponentView] = {}
        for view in ref_views:
            key = _purl_key(view.purl)
            if key is not None and key not in ref_by_purl:
                ref_by_purl[key] = view
        reference = tuple(
            self._audit_view(view, ref_by_purl, ref_edges, ref_product, check_product_edge=False)
            for view in ref_views if not view.is_product)
        candidate = tuple(
            self._audit_view(view, ref_by_purl, cand_edges, cand_product, check_product_edge=True)
            for view in cand_views if not view.is_product)
        return ProvenanceAuditReport(reference=reference, candidate=candidate)

    def _audit_view(
        self,
        view: _ComponentView,
        ref_by_purl: Dict[_PurlKey, _ComponentView],
        edges: Set[_Edge],
        product_ref: Optional[str],
        *,
        check_product_edge: bool,
    ) -> ComponentAudit:
        findings: List[Finding] = []
        link_audits = tuple(self._audit_link(url, view) for url in view.links)
        findings.extend(audit.finding for audit in link_audits if audit.finding is not None)

        relation = RepackagingRelation.UNKNOWN
        ref_view: Optional[_ComponentView] = None
        key = _purl_key(view.purl)
        if key is not None:
            ref_view = ref_by_purl.get(key)
        if ref_view is not None:
            relation = RepackagingRelation.AS_IS if ref_view.identity == view.identity \
                else RepackagingRelation.REPACKAGED

        if view.purl is None or view.identity is None:
            findings.append(Finding(
                FindingCode.INCOMPLETE_METADATA,
                f'inventory item {view.bom_ref!r} has incomplete metadata'
                f' (purl={view.purl!r}, publisher={view.identity!r}); kept for manual review'))
            status = AuditStatus.REVIEW
        else:
            if relation is RepackagingRelation.REPACKAGED:
                findings.append(Finding(
                    FindingCode.SUPPLIER_APPROVAL_NOT_TRANSFERRED,
                    f'supplier approval issued to {ref_view.identity!r} must not be copied'
                    f' to the new wrapper publisher {view.identity!r}'
                    f' for component {view.purl!r}'))
            if self._applicable_approvals(view):
                status = AuditStatus.APPROVED
            else:
                findings.append(Finding(
                    FindingCode.MISSING_APPROVAL,
                    f'no approval issued to {view.identity!r} covers component {view.purl!r}'
                    f' in {view.scope.value} distribution scope'))
                status = AuditStatus.UNAPPROVED

        product_edges = tuple(
            ProductEdge(source_ref=source, target_ref=target)
            for source, target in sorted(edges)
            if view.bom_ref is not None and target == view.bom_ref)
        product_edge = self._select_product_edge(view, product_edges, product_ref)
        if check_product_edge and status is AuditStatus.APPROVED and product_edge is None:
            findings.append(Finding(
                FindingCode.PRODUCT_EDGE_MISSING,
                f'approved item {view.bom_ref!r} has no product edge in the manifest'))
        return ComponentAudit(
            bom_ref=view.bom_ref,
            purl=view.purl,
            publisher=view.identity,
            relation=relation,
            status=status,
            findings=tuple(findings),
            link_audits=link_audits,
            product_edges=product_edges,
            product_edge=product_edge)

    def _applicable_approvals(self, view: _ComponentView) -> Tuple[ApprovalRecord, ...]:
        key = _purl_key(view.purl)
        return tuple(
            approval for approval in self._approvals
            if approval.kind in (ApprovalKind.SUPPLIER, ApprovalKind.SAMPLE)
            and approval.issuer == view.identity
            and _purl_key(approval.subject) == key
            and self._scope_covered(approval, view))

    def _audit_link(self, url: str, view: _ComponentView) -> LinkAudit:
        approved = any(
            approval.kind is ApprovalKind.LINK
            and approval.subject == url
            and (approval.issuer is None or approval.issuer == view.identity)
            and self._scope_covered(approval, view)
            for approval in self._approvals)
        finding = None if approved else Finding(
            FindingCode.UNAPPROVED_LINK,
            f'external reference link {url!r} of item {view.bom_ref!r} is not approved')
        return LinkAudit(url=url, approved=approved, finding=finding)

    @staticmethod
    def _scope_covered(approval: ApprovalRecord, view: _ComponentView) -> bool:
        """An approval covers external distribution only if it is scoped for it;
        internal distribution is covered by any approval."""
        return approval.scope is DistributionScope.EXTERNAL \
            or view.scope is DistributionScope.INTERNAL

    @staticmethod
    def _select_product_edge(
        view: _ComponentView,
        product_edges: Tuple[ProductEdge, ...],
        product_ref: Optional[str],
    ) -> Optional[ProductEdge]:
        """Pick the product edge an item is reachable through:
        prefer the edge from the direct parent container, then the edge from
        the product root, then any remaining edge."""
        for edge in product_edges:
            if view.parent_ref is not None and edge.source_ref == view.parent_ref:
                return edge
        for edge in product_edges:
            if product_ref is not None and edge.source_ref == product_ref:
                return edge
        return product_edges[0] if product_edges else None
