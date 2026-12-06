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

"""Data models for provenance auditing based on repackaging relationships."""

__all__ = [
    'ApprovalKind',
    'DistributionScope',
    'RepackagingRelation',
    'AuditStatus',
    'FindingCode',
    'ApprovalRecord',
    'Finding',
    'LinkAudit',
    'ProductEdge',
    'ComponentAudit',
    'ProvenanceAuditReport',
]

from dataclasses import dataclass
from enum import Enum
from typing import Optional, Tuple


class ApprovalKind(str, Enum):
    """Kinds of approvals that may be granted for inventory items."""

    SUPPLIER = 'supplier'
    """Approval granted by/to the supplier of a component.
    Bound to the supplier/publisher identity it was issued for."""

    LINK = 'link'
    """Approval of an external reference link (URL)."""

    SAMPLE = 'sample'
    """Independent approval of a specific sample/item,
    granted directly to the (possibly wrapping) publisher."""


class DistributionScope(str, Enum):
    """Internal/external distribution scope of an inventory item or an approval."""

    INTERNAL = 'internal'
    EXTERNAL = 'external'


class RepackagingRelation(str, Enum):
    """How a candidate inventory item relates to the reference manifest."""

    AS_IS = 'as-is'
    """Same component version, redistributed unchanged by the same publisher."""

    REPACKAGED = 'repackaged'
    """Same component version, but wrapped/republished by a different publisher."""

    UNKNOWN = 'unknown'
    """No matching component identity in the reference manifest."""


class AuditStatus(str, Enum):
    """Outcome of the audit of a single inventory item."""

    APPROVED = 'approved'
    UNAPPROVED = 'unapproved'
    REVIEW = 'review'
    """Incomplete metadata - the item is kept in the report for manual review."""


class FindingCode(str, Enum):
    """Machine-readable codes for audit findings."""

    INCOMPLETE_METADATA = 'incomplete-metadata'
    SUPPLIER_APPROVAL_NOT_TRANSFERRED = 'supplier-approval-not-transferred'
    MISSING_APPROVAL = 'missing-approval'
    UNAPPROVED_LINK = 'unapproved-link'
    PRODUCT_EDGE_MISSING = 'product-edge-missing'


@dataclass(frozen=True)
class ApprovalRecord:
    """
    An approval granted for a specific subject.

    Approvals of kind SUPPLIER and SAMPLE are bound to the ``issuer`` identity
    (a supplier/publisher) and to a component identity (``subject`` is the
    PackageURL). They never transfer to another publisher: a new wrapper
    publisher needs its own independent approval.

    Approvals of kind LINK approve an external reference link;
    ``subject`` is the URL.
    """

    kind: ApprovalKind
    subject: str
    issuer: Optional[str] = None
    scope: DistributionScope = DistributionScope.INTERNAL


@dataclass(frozen=True)
class Finding:
    """A single audit finding attached to an inventory item."""

    code: FindingCode
    message: str


@dataclass(frozen=True)
class LinkAudit:
    """Audit result of a single external reference link of an inventory item."""

    url: str
    approved: bool
    finding: Optional[Finding] = None


@dataclass(frozen=True)
class ProductEdge:
    """A directed edge ``source_ref -> target_ref`` in the product structure,
    derived from the dependency graph or from component containment."""

    source_ref: str
    target_ref: str


@dataclass(frozen=True)
class ComponentAudit:
    """Audit result of a single inventory item."""

    bom_ref: Optional[str]
    purl: Optional[str]
    publisher: Optional[str]
    """The effective publisher identity: the own publisher/supplier of the item,
    or - if unset - the publisher of the parent container it is wrapped in."""

    relation: RepackagingRelation
    status: AuditStatus
    findings: Tuple[Finding, ...] = ()
    link_audits: Tuple[LinkAudit, ...] = ()
    product_edges: Tuple[ProductEdge, ...] = ()
    product_edge: Optional[ProductEdge] = None
    """The product edge this item is reachable through, if any."""


@dataclass(frozen=True)
class ProvenanceAuditReport:
    """The result of a provenance audit of a candidate manifest
    against a reference manifest."""

    reference: Tuple[ComponentAudit, ...] = ()
    candidate: Tuple[ComponentAudit, ...] = ()

    @property
    def approved(self) -> Tuple[ComponentAudit, ...]:
        """Candidate items with status APPROVED."""
        return tuple(item for item in self.candidate if item.status is AuditStatus.APPROVED)

    @property
    def unapproved(self) -> Tuple[ComponentAudit, ...]:
        """Candidate items with status UNAPPROVED."""
        return tuple(item for item in self.candidate if item.status is AuditStatus.UNAPPROVED)

    @property
    def review(self) -> Tuple[ComponentAudit, ...]:
        """Candidate items kept for manual review due to incomplete metadata."""
        return tuple(item for item in self.candidate if item.status is AuditStatus.REVIEW)

    @property
    def findings(self) -> Tuple[Finding, ...]:
        """All findings of the candidate items, in deterministic order."""
        return tuple(finding for item in self.candidate for finding in item.findings)

