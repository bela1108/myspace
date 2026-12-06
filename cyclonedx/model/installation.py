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
Installation rationale analysis (why is this component installed?).

The standard CycloneDX dependency graph is a graph of bom-ref edges: it
records that a component depends on another, but not the usage side of an
edge. This module adds a root-centric analysis layer that answers, for every
reachable component:

* which simple dependency paths lead to it from the release root;
* whether each path belongs to the release/install side or to the
  development/test-only side;
* how the component scope (required/optional/excluded) is observed on
  different branches;
* which edges and components are optional;
* whether dependency cycles are involved;
* which approval records exist and whether a development approval may satisfy
  a release acceptance.

The extra graph facts (per-edge channel, optional edges, per-branch scope and
approvals) are supplied through InstallationPolicy. The resulting
InstallationAnalysis is a serializable model: it renders to JSON and XML with
the same py_serializable machinery as the rest of the model. Its conclusions
can additionally be projected back onto a Bom as native CycloneDX property
entries via annotate_bom, so the regular JSON and XML BOM outputters carry
the rationale without extending the CycloneDX schema.

Two policy invariants are enforced by analyze_installation:

* a development approval is never treated as a release approval;
* a component reachable only through development/test paths is never placed
  on the production review queue, even when it lacks a release approval.
"""

import json
from collections.abc import Iterable, Mapping
from enum import Enum
from typing import TYPE_CHECKING, Any, Dict, FrozenSet, List, Optional, Set, Tuple, Union

import py_serializable as serializable

from .bom_ref import BomRef
from .dependency import Dependency

if TYPE_CHECKING:  # pragma: no cover
    from .bom import Bom

__all__ = [
    'APPROVAL_PROPERTY_PREFIX',
    'INSTALLATION_PROPERTY_PREFIX',
    'POLICY_PROPERTY_NAME',
    'QUEUE_PROPERTY_NAME',
    'REPORT_PROPERTY_NAME',
    'AnalysisDiagnostic',
    'Approval',
    'ApprovalKind',
    'ApprovalStatus',
    'DependencyPath',
    'EdgeClassification',
    'InstallationAnalysis',
    'InstallationPolicy',
    'InstallationReason',
    'InstallationSummary',
    'InstallChannel',
    'ProductionReviewItem',
    'ReviewOutcome',
    'ScopeObservation',
    'analyze_installation',
    'annotate_bom',
]

#: Namespace used for CycloneDX property entries carrying approval facts.
APPROVAL_PROPERTY_PREFIX = 'cyclonedx:approval:'
#: Namespace used for CycloneDX property entries carrying the analysis.
INSTALLATION_PROPERTY_PREFIX = 'cyclonedx:installation:'
#: BOM-level property that stores the edge/approval policy as JSON.
POLICY_PROPERTY_NAME = f'{INSTALLATION_PROPERTY_PREFIX}policy'
#: BOM-level property that stores the ordered production review queue.
QUEUE_PROPERTY_NAME = f'{INSTALLATION_PROPERTY_PREFIX}review-queue'
#: BOM-level property that stores a compact analysis report as JSON.
REPORT_PROPERTY_NAME = f'{INSTALLATION_PROPERTY_PREFIX}analysis'

#: Stable review codes emitted on reasons and review items.
CODE_RELEASE_ROOT = 'release_root'
CODE_DEVELOPMENT_PATH_ONLY = 'development_path_only'
CODE_RELEASE_APPROVED = 'release_approval_granted'
CODE_RELEASE_APPROVAL_MISSING = 'release_approval_missing'
CODE_DEV_APPROVAL_NOT_TRANSFERABLE = 'development_approval_does_not_count_as_release'
CODE_OPTIONAL_PACKAGE = 'optional_package'


@serializable.serializable_enum
class InstallChannel(str, Enum):
    """Usage side of a dependency path or edge."""

    #: The path is part of the released/installed product.
    RELEASE = 'release'
    #: The path is used only by development or test tooling and never ships.
    DEVELOPMENT = 'development'


@serializable.serializable_enum
class ApprovalKind(str, Enum):
    """Kind of an approval record.

    The two kinds are tracked separately: a development-machine approval
    (for example a security-team waiver for a local tool) must never be
    counted as a release approval for the shipped artifact.
    """

    DEVELOPMENT = 'development'
    RELEASE = 'release'


@serializable.serializable_enum
class ApprovalStatus(str, Enum):
    """Lifecycle status of an approval record."""

    GRANTED = 'granted'
    PENDING = 'pending'
    DENIED = 'denied'


@serializable.serializable_enum
class ReviewOutcome(str, Enum):
    """Production acceptance outcome for one component."""

    #: Reachable from a release path without a granted release approval.
    INDEPENDENT_REVIEW_REQUIRED = 'independent_review_required'
    #: Reachable from a release path and covered by a granted release approval.
    RELEASE_APPROVED = 'release_approved'
    #: Reachable only from development/test paths; no production slot is used.
    DEVELOPMENT_ONLY = 'development_only'
    #: The release root itself (the component this BOM describes).
    RELEASE_ROOT = 'release_root'


def _ref_value(ref: Union[BomRef, str, None]) -> Optional[str]:
    """Return the stable string value of a BomRef-like reference."""
    if ref is None:
        return None
    if isinstance(ref, BomRef):
        return ref.value
    return str(ref)


def _enum_value(value: Union[Enum, str, None]) -> Optional[str]:
    """Normalize an enum-or-string value to its string value."""
    if value is None:
        return None
    if isinstance(value, Enum):
        return str(value.value)
    return str(value)


class EdgeClassification:
    """Policy annotation for a single dependency edge source -> target.

    :param channel: usage side of the edge; defaults to RELEASE because an
        unannotated edge of a release BOM is a production edge.
    :param optional: whether the edge leads to an optional package.
    :param scope: scope observed for the target through this branch
        (required/optional/excluded), matching ComponentScope values.
    :param note: optional human-readable note.
    """

    __slots__ = ('channel', 'optional', 'scope', 'note')

    def __init__(
        self,
        *,
        channel: InstallChannel = InstallChannel.RELEASE,
        optional: bool = False,
        scope: Union[Enum, str, None] = None,
        note: Optional[str] = None,
    ) -> None:
        self.channel = channel
        self.optional = optional
        self.scope = _enum_value(scope)
        self.note = note

    def to_dict(self) -> Dict[str, Any]:
        return {
            'channel': self.channel.value,
            'optional': self.optional,
            'scope': self.scope,
            'note': self.note,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> 'EdgeClassification':
        return cls(
            channel=InstallChannel(data.get('channel', InstallChannel.RELEASE.value)),
            optional=bool(data.get('optional', False)),
            scope=data.get('scope'),
            note=data.get('note'),
        )

    def __repr__(self) -> str:
        return f'<EdgeClassification channel={self.channel.value} optional={self.optional} scope={self.scope!r}>'


@serializable.serializable_class(ignore_unknown_during_deserialization=True)
class Approval:
    """An approval record attached to a component reference."""

    def __init__(
        self,
        *,
        ref: Union[BomRef, str],
        kind: ApprovalKind,
        status: ApprovalStatus = ApprovalStatus.GRANTED,
        identifier: Optional[str] = None,
        note: Optional[str] = None,
    ) -> None:
        self.ref = _ref_value(ref) or ''
        self.kind = kind
        self.status = status
        self.identifier = identifier
        self.note = note

    @property
    @serializable.xml_attribute()
    def ref(self) -> str:
        return self._ref

    @ref.setter
    def ref(self, ref: str) -> None:
        self._ref = ref

    @property
    def kind(self) -> ApprovalKind:
        return self._kind

    @kind.setter
    def kind(self, kind: ApprovalKind) -> None:
        self._kind = kind

    @property
    def status(self) -> ApprovalStatus:
        return self._status

    @status.setter
    def status(self, status: ApprovalStatus) -> None:
        self._status = status

    @property
    def identifier(self) -> Optional[str]:
        return self._identifier

    @identifier.setter
    def identifier(self, identifier: Optional[str]) -> None:
        self._identifier = identifier

    @property
    def note(self) -> Optional[str]:
        return self._note

    @note.setter
    def note(self, note: Optional[str]) -> None:
        self._note = note

    def is_granted(self, kind: ApprovalKind) -> bool:
        """Whether this record is a granted approval of the given kind."""
        return self.kind == kind and self.status == ApprovalStatus.GRANTED

    def _comparable_tuple(self) -> Tuple[str, str, str, str]:
        return (self.ref, self.kind.value, self.status.value, self.identifier or '')

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Approval):
            return self._comparable_tuple() == other._comparable_tuple()
        return False

    def __lt__(self, other: 'Approval') -> bool:
        return self._comparable_tuple() < other._comparable_tuple()

    def __hash__(self) -> int:
        return hash(self._comparable_tuple())

    def __repr__(self) -> str:
        return f'<Approval ref={self.ref!r} kind={self.kind.value} status={self.status.value}>'


@serializable.serializable_class(ignore_unknown_during_deserialization=True)
class DependencyPath:
    """One simple dependency path from the release root to a component."""

    def __init__(
        self,
        *,
        refs: List[str],
        channel: InstallChannel,
        edge_channels: List[InstallChannel],
        optional_edges: Optional[List[int]] = None,
        contains_cycle: bool = False,
    ) -> None:
        self.refs = refs
        self.channel = channel
        self.edge_channels = edge_channels
        self.optional_edges = optional_edges or []
        self.contains_cycle = contains_cycle

    @property
    @serializable.xml_array(serializable.XmlArraySerializationType.FLAT, 'ref')
    def refs(self) -> List[str]:
        return self._refs

    @refs.setter
    def refs(self, refs: List[str]) -> None:
        self._refs = list(refs)

    @property
    def channel(self) -> InstallChannel:
        return self._channel

    @channel.setter
    def channel(self, channel: InstallChannel) -> None:
        self._channel = channel

    @property
    @serializable.xml_array(serializable.XmlArraySerializationType.FLAT, 'edgeChannel')
    def edge_channels(self) -> List[InstallChannel]:
        return self._edge_channels

    @edge_channels.setter
    def edge_channels(self, edge_channels: List[InstallChannel]) -> None:
        self._edge_channels = list(edge_channels)

    @property
    @serializable.xml_array(serializable.XmlArraySerializationType.FLAT, 'optionalEdgeIndex')
    def optional_edges(self) -> List[int]:
        return self._optional_edges

    @optional_edges.setter
    def optional_edges(self, optional_edges: List[int]) -> None:
        self._optional_edges = list(optional_edges)

    @property
    def contains_cycle(self) -> bool:
        return self._contains_cycle

    @contains_cycle.setter
    def contains_cycle(self, contains_cycle: bool) -> None:
        self._contains_cycle = contains_cycle

    @property
    def target_ref(self) -> str:
        return self._refs[-1] if self._refs else ''

    def _comparable_tuple(self) -> Tuple[Tuple[str, ...], str]:
        return (tuple(self._refs), self.channel.value)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, DependencyPath):
            return self._comparable_tuple() == other._comparable_tuple()
        return False

    def __lt__(self, other: 'DependencyPath') -> bool:
        return self._comparable_tuple() < other._comparable_tuple()

    def __hash__(self) -> int:
        return hash(self._comparable_tuple())

    def __repr__(self) -> str:
        return f'<DependencyPath channel={self.channel.value} refs={self._refs!r}>'


@serializable.serializable_class(ignore_unknown_during_deserialization=True)
class ScopeObservation:
    """Scope of a component as observed on one particular branch/path."""

    def __init__(
        self,
        *,
        channel: InstallChannel,
        scope: Optional[str],
        path_refs: List[str],
        optional: bool = False,
    ) -> None:
        self.channel = channel
        self.scope = scope
        self.path_refs = path_refs
        self.optional = optional

    @property
    def channel(self) -> InstallChannel:
        return self._channel

    @channel.setter
    def channel(self, channel: InstallChannel) -> None:
        self._channel = channel

    @property
    def scope(self) -> Optional[str]:
        return self._scope

    @scope.setter
    def scope(self, scope: Optional[str]) -> None:
        self._scope = scope

    @property
    @serializable.xml_array(serializable.XmlArraySerializationType.FLAT, 'ref')
    def path_refs(self) -> List[str]:
        return self._path_refs

    @path_refs.setter
    def path_refs(self, path_refs: List[str]) -> None:
        self._path_refs = list(path_refs)

    @property
    def optional(self) -> bool:
        return self._optional

    @optional.setter
    def optional(self, optional: bool) -> None:
        self._optional = optional

    def _comparable_tuple(self) -> Tuple[str, str, Tuple[str, ...]]:
        return (self.channel.value, self.scope or '', tuple(self._path_refs))

    def __eq__(self, other: object) -> bool:
        if isinstance(other, ScopeObservation):
            return self._comparable_tuple() == other._comparable_tuple()
        return False

    def __lt__(self, other: 'ScopeObservation') -> bool:
        return self._comparable_tuple() < other._comparable_tuple()

    def __hash__(self) -> int:
        return hash(self._comparable_tuple())


@serializable.serializable_class(ignore_unknown_during_deserialization=True)
class AnalysisDiagnostic:
    """A non-fatal finding produced while analyzing the graph."""

    def __init__(self, *, code: str, message: str, refs: Optional[List[str]] = None) -> None:
        self.code = code
        self.message = message
        self.refs = refs or []

    @property
    @serializable.xml_attribute()
    def code(self) -> str:
        return self._code

    @code.setter
    def code(self, code: str) -> None:
        self._code = code

    @property
    def message(self) -> str:
        return self._message

    @message.setter
    def message(self, message: str) -> None:
        self._message = message

    @property
    @serializable.xml_array(serializable.XmlArraySerializationType.FLAT, 'ref')
    def refs(self) -> List[str]:
        return self._refs

    @refs.setter
    def refs(self, refs: List[str]) -> None:
        self._refs = list(refs)

    def _comparable_tuple(self) -> Tuple[str, str, Tuple[str, ...]]:
        return (self.code, self.message, tuple(self._refs))

    def __eq__(self, other: object) -> bool:
        if isinstance(other, AnalysisDiagnostic):
            return self._comparable_tuple() == other._comparable_tuple()
        return False

    def __lt__(self, other: 'AnalysisDiagnostic') -> bool:
        return self._comparable_tuple() < other._comparable_tuple()

    def __hash__(self) -> int:
        return hash(self._comparable_tuple())

    def __repr__(self) -> str:
        return f'<AnalysisDiagnostic code={self.code!r}>'


@serializable.serializable_class(ignore_unknown_during_deserialization=True)
class ProductionReviewItem:
    """One slot on the production acceptance review queue."""

    def __init__(
        self,
        *,
        slot: int,
        ref: str,
        name: Optional[str] = None,
        purl: Optional[str] = None,
        outcome: ReviewOutcome = ReviewOutcome.INDEPENDENT_REVIEW_REQUIRED,
        reason_codes: Optional[List[str]] = None,
        release_paths: Optional[List[DependencyPath]] = None,
        development_paths: Optional[List[DependencyPath]] = None,
        approvals: Optional[List[Approval]] = None,
    ) -> None:
        self.slot = slot
        self.ref = ref
        self.name = name
        self.purl = purl
        self.outcome = outcome
        self.reason_codes = reason_codes or []
        self.release_paths = release_paths or []
        self.development_paths = development_paths or []
        self.approvals = approvals or []

    @property
    @serializable.xml_attribute()
    def slot(self) -> int:
        return self._slot

    @slot.setter
    def slot(self, slot: int) -> None:
        self._slot = slot

    @property
    @serializable.xml_attribute()
    def ref(self) -> str:
        return self._ref

    @ref.setter
    def ref(self, ref: str) -> None:
        self._ref = ref

    @property
    def name(self) -> Optional[str]:
        return self._name

    @name.setter
    def name(self, name: Optional[str]) -> None:
        self._name = name

    @property
    def purl(self) -> Optional[str]:
        return self._purl

    @purl.setter
    def purl(self, purl: Optional[str]) -> None:
        self._purl = purl

    @property
    def outcome(self) -> ReviewOutcome:
        return self._outcome

    @outcome.setter
    def outcome(self, outcome: ReviewOutcome) -> None:
        self._outcome = outcome

    @property
    @serializable.xml_array(serializable.XmlArraySerializationType.FLAT, 'reasonCode')
    def reason_codes(self) -> List[str]:
        return self._reason_codes

    @reason_codes.setter
    def reason_codes(self, reason_codes: List[str]) -> None:
        self._reason_codes = list(reason_codes)

    @property
    @serializable.json_name('releasePaths')
    @serializable.xml_name('releasePaths')
    @serializable.xml_array(serializable.XmlArraySerializationType.NESTED, 'releasePath')
    def release_paths(self) -> List[DependencyPath]:
        return self._release_paths

    @release_paths.setter
    def release_paths(self, release_paths: List[DependencyPath]) -> None:
        self._release_paths = list(release_paths)

    @property
    @serializable.json_name('developmentPaths')
    @serializable.xml_name('developmentPaths')
    @serializable.xml_array(serializable.XmlArraySerializationType.NESTED, 'developmentPath')
    def development_paths(self) -> List[DependencyPath]:
        return self._development_paths

    @development_paths.setter
    def development_paths(self, development_paths: List[DependencyPath]) -> None:
        self._development_paths = list(development_paths)

    @property
    @serializable.xml_array(serializable.XmlArraySerializationType.NESTED, 'approval')
    def approvals(self) -> List[Approval]:
        return self._approvals

    @approvals.setter
    def approvals(self, approvals: List[Approval]) -> None:
        self._approvals = list(approvals)

    def _comparable_tuple(self) -> Tuple[int, str]:
        return (self._slot, self._ref)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, ProductionReviewItem):
            return self._comparable_tuple() == other._comparable_tuple()
        return False

    def __lt__(self, other: 'ProductionReviewItem') -> bool:
        return self._comparable_tuple() < other._comparable_tuple()

    def __hash__(self) -> int:
        return hash(self._comparable_tuple())


@serializable.serializable_class(ignore_unknown_during_deserialization=True)
class InstallationReason:
    """The complete why-installed verdict for one component reference."""

    def __init__(
        self,
        *,
        ref: str,
        name: Optional[str] = None,
        purl: Optional[str] = None,
        is_root: bool = False,
        paths: Optional[List[DependencyPath]] = None,
        scope_observations: Optional[List[ScopeObservation]] = None,
        approvals: Optional[List[Approval]] = None,
        effective_scope: Optional[str] = None,
        scope_changed_across_branches: bool = False,
        optional: bool = False,
        cycle_involved: bool = False,
        release_reachable: bool = False,
        development_reachable: bool = False,
        development_only: bool = False,
        development_approved: bool = False,
        release_approved: bool = False,
        requires_independent_review: bool = False,
        production_queue_slot: Optional[int] = None,
        review_codes: Optional[List[str]] = None,
        outcome: ReviewOutcome = ReviewOutcome.RELEASE_APPROVED,
    ) -> None:
        self.ref = ref
        self.name = name
        self.purl = purl
        self.is_root = is_root
        self.paths = paths or []
        self.scope_observations = scope_observations or []
        self.approvals = approvals or []
        self.effective_scope = effective_scope
        self.scope_changed_across_branches = scope_changed_across_branches
        self.optional = optional
        self.cycle_involved = cycle_involved
        self.release_reachable = release_reachable
        self.development_reachable = development_reachable
        self.development_only = development_only
        self.development_approved = development_approved
        self.release_approved = release_approved
        self.requires_independent_review = requires_independent_review
        self.production_queue_slot = production_queue_slot
        self.review_codes = review_codes or []
        self.outcome = outcome

    @property
    @serializable.xml_attribute()
    def ref(self) -> str:
        return self._ref

    @ref.setter
    def ref(self, ref: str) -> None:
        self._ref = ref

    @property
    def name(self) -> Optional[str]:
        return self._name

    @name.setter
    def name(self, name: Optional[str]) -> None:
        self._name = name

    @property
    def purl(self) -> Optional[str]:
        return self._purl

    @purl.setter
    def purl(self, purl: Optional[str]) -> None:
        self._purl = purl

    @property
    def is_root(self) -> bool:
        return self._is_root

    @is_root.setter
    def is_root(self, is_root: bool) -> None:
        self._is_root = is_root

    @property
    @serializable.xml_array(serializable.XmlArraySerializationType.NESTED, 'path')
    def paths(self) -> List[DependencyPath]:
        return self._paths

    @paths.setter
    def paths(self, paths: List[DependencyPath]) -> None:
        self._paths = list(paths)

    @property
    @serializable.json_name('scopeObservations')
    @serializable.xml_name('scopeObservations')
    @serializable.xml_array(serializable.XmlArraySerializationType.NESTED, 'scopeObservation')
    def scope_observations(self) -> List[ScopeObservation]:
        return self._scope_observations

    @scope_observations.setter
    def scope_observations(self, scope_observations: List[ScopeObservation]) -> None:
        self._scope_observations = list(scope_observations)

    @property
    @serializable.xml_array(serializable.XmlArraySerializationType.NESTED, 'approval')
    def approvals(self) -> List[Approval]:
        return self._approvals

    @approvals.setter
    def approvals(self, approvals: List[Approval]) -> None:
        self._approvals = list(approvals)

    @property
    def effective_scope(self) -> Optional[str]:
        return self._effective_scope

    @effective_scope.setter
    def effective_scope(self, effective_scope: Optional[str]) -> None:
        self._effective_scope = effective_scope

    @property
    def scope_changed_across_branches(self) -> bool:
        return self._scope_changed_across_branches

    @scope_changed_across_branches.setter
    def scope_changed_across_branches(self, value: bool) -> None:
        self._scope_changed_across_branches = value

    @property
    def optional(self) -> bool:
        return self._optional

    @optional.setter
    def optional(self, optional: bool) -> None:
        self._optional = optional

    @property
    def cycle_involved(self) -> bool:
        return self._cycle_involved

    @cycle_involved.setter
    def cycle_involved(self, cycle_involved: bool) -> None:
        self._cycle_involved = cycle_involved

    @property
    def release_reachable(self) -> bool:
        return self._release_reachable

    @release_reachable.setter
    def release_reachable(self, value: bool) -> None:
        self._release_reachable = value

    @property
    def development_reachable(self) -> bool:
        return self._development_reachable

    @development_reachable.setter
    def development_reachable(self, value: bool) -> None:
        self._development_reachable = value

    @property
    def development_only(self) -> bool:
        return self._development_only

    @development_only.setter
    def development_only(self, value: bool) -> None:
        self._development_only = value

    @property
    def development_approved(self) -> bool:
        return self._development_approved

    @development_approved.setter
    def development_approved(self, value: bool) -> None:
        self._development_approved = value

    @property
    def release_approved(self) -> bool:
        return self._release_approved

    @release_approved.setter
    def release_approved(self, value: bool) -> None:
        self._release_approved = value

    @property
    def requires_independent_review(self) -> bool:
        return self._requires_independent_review

    @requires_independent_review.setter
    def requires_independent_review(self, value: bool) -> None:
        self._requires_independent_review = value

    @property
    def production_queue_slot(self) -> Optional[int]:
        return self._production_queue_slot

    @production_queue_slot.setter
    def production_queue_slot(self, slot: Optional[int]) -> None:
        self._production_queue_slot = slot

    @property
    @serializable.xml_array(serializable.XmlArraySerializationType.FLAT, 'reviewCode')
    def review_codes(self) -> List[str]:
        return self._review_codes

    @review_codes.setter
    def review_codes(self, review_codes: List[str]) -> None:
        self._review_codes = list(review_codes)

    @property
    def outcome(self) -> ReviewOutcome:
        return self._outcome

    @outcome.setter
    def outcome(self, outcome: ReviewOutcome) -> None:
        self._outcome = outcome

    def __eq__(self, other: object) -> bool:
        if isinstance(other, InstallationReason):
            return self.ref == other.ref
        return False

    def __lt__(self, other: 'InstallationReason') -> bool:
        return self.ref < other.ref

    def __hash__(self) -> int:
        return hash(self.ref)

    def __repr__(self) -> str:
        return f'<InstallationReason ref={self.ref!r} queue_slot={self.production_queue_slot}>'


@serializable.serializable_class(ignore_unknown_during_deserialization=True)
class InstallationSummary:
    """Stable counters for an InstallationAnalysis."""

    def __init__(
        self,
        *,
        component_count: int = 0,
        path_count: int = 0,
        release_path_count: int = 0,
        development_path_count: int = 0,
        review_queue_size: int = 0,
        development_only_count: int = 0,
        cycle_count: int = 0,
        scope_variation_count: int = 0,
    ) -> None:
        self.component_count = component_count
        self.path_count = path_count
        self.release_path_count = release_path_count
        self.development_path_count = development_path_count
        self.review_queue_size = review_queue_size
        self.development_only_count = development_only_count
        self.cycle_count = cycle_count
        self.scope_variation_count = scope_variation_count

    @property
    def component_count(self) -> int:
        return self._component_count

    @component_count.setter
    def component_count(self, value: int) -> None:
        self._component_count = value

    @property
    def path_count(self) -> int:
        return self._path_count

    @path_count.setter
    def path_count(self, value: int) -> None:
        self._path_count = value

    @property
    def release_path_count(self) -> int:
        return self._release_path_count

    @release_path_count.setter
    def release_path_count(self, value: int) -> None:
        self._release_path_count = value

    @property
    def development_path_count(self) -> int:
        return self._development_path_count

    @development_path_count.setter
    def development_path_count(self, value: int) -> None:
        self._development_path_count = value

    @property
    def review_queue_size(self) -> int:
        return self._review_queue_size

    @review_queue_size.setter
    def review_queue_size(self, value: int) -> None:
        self._review_queue_size = value

    @property
    def development_only_count(self) -> int:
        return self._development_only_count

    @development_only_count.setter
    def development_only_count(self, value: int) -> None:
        self._development_only_count = value

    @property
    def cycle_count(self) -> int:
        return self._cycle_count

    @cycle_count.setter
    def cycle_count(self, value: int) -> None:
        self._cycle_count = value

    @property
    def scope_variation_count(self) -> int:
        return self._scope_variation_count

    @scope_variation_count.setter
    def scope_variation_count(self, value: int) -> None:
        self._scope_variation_count = value


@serializable.serializable_class(ignore_unknown_during_deserialization=True)
class InstallationAnalysis:
    """Root-centric why-installed analysis of a BOM dependency graph."""

    def __init__(
        self,
        *,
        root_ref: Optional[str],
        root_name: Optional[str] = None,
        summary: Optional[InstallationSummary] = None,
        reasons: Optional[List[InstallationReason]] = None,
        review_queue: Optional[List[ProductionReviewItem]] = None,
        diagnostics: Optional[List[AnalysisDiagnostic]] = None,
    ) -> None:
        self.root_ref = root_ref
        self.root_name = root_name
        self.summary = summary or InstallationSummary()
        self.reasons = reasons or []
        self.review_queue = review_queue or []
        self.diagnostics = diagnostics or []

    @property
    @serializable.xml_attribute()
    @serializable.json_name('rootRef')
    @serializable.xml_name('rootRef')
    def root_ref(self) -> Optional[str]:
        return self._root_ref

    @root_ref.setter
    def root_ref(self, root_ref: Optional[str]) -> None:
        self._root_ref = root_ref

    @property
    def root_name(self) -> Optional[str]:
        return self._root_name

    @root_name.setter
    def root_name(self, root_name: Optional[str]) -> None:
        self._root_name = root_name

    @property
    def summary(self) -> InstallationSummary:
        return self._summary

    @summary.setter
    def summary(self, summary: InstallationSummary) -> None:
        self._summary = summary

    @property
    @serializable.xml_array(serializable.XmlArraySerializationType.NESTED, 'reason')
    def reasons(self) -> List[InstallationReason]:
        return self._reasons

    @reasons.setter
    def reasons(self, reasons: List[InstallationReason]) -> None:
        self._reasons = list(reasons)

    @property
    @serializable.json_name('reviewQueue')
    @serializable.xml_name('reviewQueue')
    @serializable.xml_array(serializable.XmlArraySerializationType.NESTED, 'reviewItem')
    def review_queue(self) -> List[ProductionReviewItem]:
        return self._review_queue

    @review_queue.setter
    def review_queue(self, review_queue: List[ProductionReviewItem]) -> None:
        self._review_queue = list(review_queue)

    @property
    @serializable.xml_array(serializable.XmlArraySerializationType.NESTED, 'diagnostic')
    def diagnostics(self) -> List[AnalysisDiagnostic]:
        return self._diagnostics

    @diagnostics.setter
    def diagnostics(self, diagnostics: List[AnalysisDiagnostic]) -> None:
        self._diagnostics = list(diagnostics)

    def reason_for(self, ref: Union[BomRef, str]) -> Optional[InstallationReason]:
        """Return the reason for ref or None if it was not analyzed."""
        wanted = _ref_value(ref)
        for reason in self._reasons:
            if reason.ref == wanted:
                return reason
        return None

    def queue_refs(self) -> List[str]:
        """Return the queued component refs in production slot order."""
        return [item.ref for item in sorted(self._review_queue, key=lambda item: item.slot)]

    def development_only_refs(self) -> List[str]:
        """Return refs reachable only from development/test paths."""
        return [reason.ref for reason in self._reasons if reason.development_only]

    def __repr__(self) -> str:
        return (
            f'<InstallationAnalysis root={self._root_ref!r} reasons={len(self._reasons)} '
            f'queue={len(self._review_queue)} diagnostics={len(self._diagnostics)}>'
        )


class InstallationPolicy:
    """Explicit graph annotations and approval records for an analysis.

    The policy is the extension point for facts that CycloneDX dependency
    edges do not carry: the usage channel of an edge, whether an edge is
    optional, the scope observed through a branch, and approval records.

    A policy can be built programmatically with classify_edge and
    add_approval, harvested from native CycloneDX properties with from_bom,
    or round-tripped through a BOM property via to_dict / from_dict.
    """

    def __init__(self) -> None:
        self._edges: Dict[Tuple[str, str], EdgeClassification] = {}
        self._approvals: Dict[str, List[Approval]] = {}
        self._default_scopes: Dict[str, str] = {}

    def classify_edge(
        self,
        source: Union[BomRef, str],
        target: Union[BomRef, str],
        *,
        channel: InstallChannel = InstallChannel.RELEASE,
        optional: bool = False,
        scope: Union[Enum, str, None] = None,
        note: Optional[str] = None,
    ) -> 'InstallationPolicy':
        """Annotate the edge source -> target and return self."""
        source_ref = _ref_value(source) or ''
        target_ref = _ref_value(target) or ''
        self._edges[(source_ref, target_ref)] = EdgeClassification(
            channel=channel, optional=optional, scope=scope, note=note)
        return self

    def add_approval(self, approval: Approval) -> 'InstallationPolicy':
        """Register an approval record for its component reference."""
        self._approvals.setdefault(approval.ref, []).append(approval)
        return self

    def set_default_scope(self, ref: Union[BomRef, str], scope: Union[Enum, str]) -> 'InstallationPolicy':
        """Set the fallback declared scope for a component reference."""
        self._default_scopes[_ref_value(ref) or ''] = _enum_value(scope) or ''
        return self

    def edge_classification(self, source: str, target: str) -> EdgeClassification:
        """Return the annotation for an edge, or the release default."""
        return self._edges.get((source, target), EdgeClassification())

    def approvals_for(self, ref: str) -> Tuple[Approval, ...]:
        """Return all approval records registered for ref."""
        return tuple(self._approvals.get(ref, ()))

    def default_scope(self, ref: str) -> Optional[str]:
        """Return the fallback scope for ref, if any."""
        return self._default_scopes.get(ref)

    def merge_dict(self, data: Mapping[str, Any]) -> 'InstallationPolicy':
        """Merge a serialized policy dictionary into this policy."""
        for edge in data.get('edges', []) or []:
            source, target = edge.get('source'), edge.get('target')
            if source is None or target is None:
                continue
            self._edges[(str(source), str(target))] = EdgeClassification.from_dict(
                edge.get('classification', {}))
        for approval in data.get('approvals', []) or []:
            self.add_approval(Approval(
                ref=str(approval['ref']),
                kind=ApprovalKind(approval['kind']),
                status=ApprovalStatus(approval.get('status', ApprovalStatus.GRANTED.value)),
                identifier=approval.get('identifier'),
                note=approval.get('note'),
            ))
        for ref, scope in (data.get('default_scopes') or {}).items():
            self._default_scopes[str(ref)] = str(scope)
        return self

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the policy to a JSON-safe dictionary."""
        return {
            'edges': [
                {'source': source, 'target': target, 'classification': edge.to_dict()}
                for (source, target), edge in sorted(self._edges.items())
            ],
            'approvals': [
                {
                    'ref': approval.ref,
                    'kind': approval.kind.value,
                    'status': approval.status.value,
                    'identifier': approval.identifier,
                    'note': approval.note,
                }
                for ref in sorted(self._approvals)
                for approval in sorted(self._approvals[ref])
            ],
            'default_scopes': dict(sorted(self._default_scopes.items())),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> 'InstallationPolicy':
        """Build a policy from a dictionary produced by to_dict."""
        return cls().merge_dict(data)

    @classmethod
    def from_bom(cls, bom: 'Bom') -> 'InstallationPolicy':
        """Harvest a policy from native CycloneDX data.

        Reads each component declared scope as the fallback scope, component
        properties named cyclonedx:approval:<kind> with values like granted
        or granted:<ticket-id>, and the BOM property
        cyclonedx:installation:policy carrying a to_dict JSON document.
        """
        policy = cls()
        for component in bom._get_all_components():  # noqa: SLF001
            ref = str(component.bom_ref)
            if component.scope is not None:
                policy.set_default_scope(ref, component.scope)
            for prop in getattr(component, 'properties', ()):
                name = prop.name or ''
                if not name.startswith(APPROVAL_PROPERTY_PREFIX):
                    continue
                kind_name = name[len(APPROVAL_PROPERTY_PREFIX):]
                try:
                    kind = ApprovalKind(kind_name)
                except ValueError:
                    continue
                raw_value = prop.value or ''
                status_name, _, identifier = raw_value.partition(':')
                try:
                    status = ApprovalStatus(status_name) if status_name else ApprovalStatus.GRANTED
                except ValueError:
                    status = ApprovalStatus.PENDING
                policy.add_approval(Approval(
                    ref=ref, kind=kind, status=status, identifier=identifier or None))
        for prop in getattr(bom, 'properties', ()):
            if prop.name == POLICY_PROPERTY_NAME and prop.value:
                try:
                    policy.merge_dict(json.loads(prop.value))
                except (ValueError, TypeError):
                    # A malformed policy property must not break the analysis.
                    continue
        return policy


def _build_adjacency(dependencies: Iterable[Dependency]) -> Dict[str, List[str]]:
    """Build a merged ref -> sorted target refs adjacency map.

    The in-memory dependency graph is nested and may contain the same ref in
    several places; object identity is used only to avoid re-walking the same
    nested Dependency instance, mirroring BomDependencyGraphFlatMerger.
    """
    adjacency: Dict[str, Set[str]] = {}
    todos: List[Dependency] = list(dependencies)
    seen_objects: Set[int] = set()
    while todos:
        dependency = todos.pop()
        if id(dependency) in seen_objects:
            continue
        seen_objects.add(id(dependency))
        source = _ref_value(dependency.ref)
        if source is None:
            continue
        targets = adjacency.setdefault(source, set())
        for child in dependency.dependencies:
            target = _ref_value(child.ref)
            if target is not None:
                targets.add(target)
            todos.append(child)
    return {source: sorted(targets) for source, targets in adjacency.items()}


def _resolve_root(
    bom: 'Bom', adjacency: Mapping[str, List[str]], root_ref: Optional[str]
) -> Tuple[Optional[str], bool]:
    """Resolve the release root and report whether it was inferred."""
    if root_ref is not None:
        return root_ref, False
    metadata_component = getattr(getattr(bom, 'metadata', None), 'component', None)
    if metadata_component is not None and metadata_component.bom_ref is not None:
        return str(metadata_component.bom_ref), False
    top_level = sorted(
        str(dependency.ref) for dependency in bom.dependencies if dependency.ref is not None)
    if top_level:
        return top_level[0], True
    if adjacency:
        return sorted(adjacency)[0], True
    return None, False


def _enumerate_paths(
    adjacency: Mapping[str, List[str]],
    root: str,
    max_paths_per_component: int,
    max_depth: int,
) -> Tuple[Dict[str, List[List[str]]], List[List[str]], bool]:
    """Enumerate all simple root-to-node paths, cycle-safe.

    A per-path visited map makes traversal safe: an edge back to a node
    already on the current path is recorded as a cycle and not followed.
    Paths sharing nodes across different branches are all retained.
    """
    paths_by_target: Dict[str, List[List[str]]] = {}
    cycle_sequences: List[List[str]] = []
    seen_cycles: Set[Tuple[str, ...]] = set()
    truncated = False

    def record(node: str, path: List[str]) -> None:
        nonlocal truncated
        bucket = paths_by_target.setdefault(node, [])
        if len(bucket) < max_paths_per_component:
            bucket.append(list(path))
        else:
            truncated = True

    def walk(node: str, path: List[str], on_path: Dict[str, int]) -> None:
        record(node, path)
        if len(path) - 1 >= max_depth:
            return
        for target in adjacency.get(node, []):
            if target in on_path:
                sequence = path[on_path[target]:] + [target]
                key = tuple(sequence)
                if key not in seen_cycles:
                    seen_cycles.add(key)
                    cycle_sequences.append(sequence)
                continue
            on_path[target] = len(path)
            path.append(target)
            walk(target, path, on_path)
            path.pop()
            del on_path[target]

    walk(root, [root], {root: 0})
    return paths_by_target, cycle_sequences, truncated


def _path_to_dto(
    path: List[str], policy: InstallationPolicy, cycle_nodes: FrozenSet[str]
) -> Tuple[DependencyPath, List[ScopeObservation]]:
    """Convert a raw ref path into a path DTO plus a scope observation."""
    edge_channels: List[InstallChannel] = []
    optional_edges: List[int] = []
    for index in range(len(path) - 1):
        classification = policy.edge_classification(path[index], path[index + 1])
        edge_channels.append(classification.channel)
        if classification.optional:
            optional_edges.append(index)
    channel = (
        InstallChannel.DEVELOPMENT
        if any(edge_channel == InstallChannel.DEVELOPMENT for edge_channel in edge_channels)
        else InstallChannel.RELEASE
    )
    contains_cycle = any(ref in cycle_nodes for ref in path)
    path_dto = DependencyPath(
        refs=list(path),
        channel=channel,
        edge_channels=edge_channels,
        optional_edges=optional_edges,
        contains_cycle=contains_cycle,
    )
    observations: List[ScopeObservation] = []
    target_ref = path[-1]
    branch_scope: Optional[str] = None
    if len(path) >= 2:
        branch_scope = policy.edge_classification(path[-2], path[-1]).scope
    scope_value = branch_scope or policy.default_scope(target_ref)
    if scope_value is not None or len(path) == 1:
        observations.append(ScopeObservation(
            channel=channel,
            scope=scope_value,
            path_refs=list(path),
            optional=bool(optional_edges) or scope_value == 'optional',
        ))
    return path_dto, observations


def _merge_effective_scope(observations: Iterable[ScopeObservation]) -> Optional[str]:
    """Resolve the conservative effective scope from branch observations."""
    priority = {'required': 0, 'optional': 1, 'excluded': 2}
    observed = [observation.scope for observation in observations if observation.scope]
    release_scopes = [
        observation.scope for observation in observations
        if observation.channel == InstallChannel.RELEASE and observation.scope
    ]
    candidates = release_scopes or observed
    if not candidates:
        return None
    return min(candidates, key=lambda scope: priority.get(scope, 9))


def _component_index(bom: 'Bom') -> Dict[str, Tuple[Optional[str], Optional[str], Optional[str]]]:
    """Map every known component/service ref to (name, purl, declared scope)."""
    index: Dict[str, Tuple[Optional[str], Optional[str], Optional[str]]] = {}
    for component in bom._get_all_components():  # noqa: SLF001
        purl = getattr(component, 'purl', None)
        scope = getattr(component, 'scope', None)
        index[str(component.bom_ref)] = (
            getattr(component, 'name', None),
            str(purl) if purl is not None else None,
            scope.value if scope is not None else None,
        )
    for service in getattr(bom, 'services', ()):
        index.setdefault(
            str(service.bom_ref), (getattr(service, 'name', None), None, None))
    return index


def analyze_installation(
    bom: 'Bom',
    policy: Optional[InstallationPolicy] = None,
    *,
    root_ref: Union[BomRef, str, None] = None,
    max_paths_per_component: int = 512,
    max_depth: int = 128,
) -> InstallationAnalysis:
    """Analyze why components are installed from the release root.

    :param bom: the CycloneDX BOM whose dependency graph is analyzed.
    :param policy: edge/channel/scope/approvals annotations. When omitted, a
        policy is harvested from native component scopes and
        cyclonedx:approval:* / cyclonedx:installation:policy properties;
        every unannotated edge is treated as a release edge.
    :param root_ref: explicit release root; defaults to metadata.component
        and then to the first top-level dependency.
    :param max_paths_per_component: safety bound for path enumeration.
    :param max_depth: maximum simple-path edge depth.
    :returns: a serializable InstallationAnalysis.
    """
    active_policy = policy or InstallationPolicy.from_bom(bom)
    adjacency = _build_adjacency(bom.dependencies)
    wanted_root = _ref_value(root_ref)
    root, root_inferred = _resolve_root(bom, adjacency, wanted_root)
    component_index = _component_index(bom)
    diagnostics: List[AnalysisDiagnostic] = []

    if root is None:
        diagnostics.append(AnalysisDiagnostic(
            code='release_root_missing',
            message='No release root could be resolved from metadata.component or the dependency graph.',
        ))
        return InstallationAnalysis(root_ref=None, diagnostics=sorted(diagnostics))

    if root_inferred:
        diagnostics.append(AnalysisDiagnostic(
            code='release_root_inferred',
            message=f'No metadata component root was declared; using {root!r} as the release root.',
            refs=[root],
        ))
    if root not in adjacency and root not in component_index:
        diagnostics.append(AnalysisDiagnostic(
            code='release_root_unknown',
            message=f'Release root {root!r} is neither a known component nor a dependency node.',
            refs=[root],
        ))

    paths_by_target, cycle_sequences, truncated = _enumerate_paths(
        adjacency, root, max_paths_per_component, max_depth)
    if truncated:
        diagnostics.append(AnalysisDiagnostic(
            code='path_enumeration_truncated',
            message=(
                f'Path enumeration hit the bound of {max_paths_per_component} paths per component '
                f'or depth {max_depth}; some why-paths may be omitted.'
            ),
        ))

    cycle_nodes = frozenset(ref for sequence in cycle_sequences for ref in sequence)
    for sequence in cycle_sequences:
        diagnostics.append(AnalysisDiagnostic(
            code='dependency_cycle',
            message='Dependency cycle detected: ' + ' -> '.join(sequence) + ' (back to the first ref).',
            refs=sorted(set(sequence)),
        ))

    evaluations = _evaluate_all_refs(
        root=root,
        policy=active_policy,
        component_index=component_index,
        paths_by_target=paths_by_target,
        cycle_nodes=cycle_nodes,
        diagnostics=diagnostics,
    )
    queue_refs = sorted(
        ref for ref, evaluation in evaluations.items()
        if evaluation['requires_review'] and not evaluation['is_root']
    )
    queue_slots = {ref: index + 1 for index, ref in enumerate(queue_refs)}
    reasons, queue_items = _build_reasons_and_queue(evaluations, queue_slots)

    root_name = component_index.get(root, (None, None, None))[0]
    summary = _build_summary(reasons, queue_items, cycle_sequences)
    diagnostics.sort(key=lambda diagnostic: (diagnostic.code, diagnostic.message))
    return InstallationAnalysis(
        root_ref=root,
        root_name=root_name,
        summary=summary,
        reasons=reasons,
        review_queue=queue_items,
        diagnostics=diagnostics,
    )


def _evaluate_all_refs(
    *,
    root: str,
    policy: InstallationPolicy,
    component_index: Dict[str, Tuple[Optional[str], Optional[str], Optional[str]]],
    paths_by_target: Dict[str, List[List[str]]],
    cycle_nodes: FrozenSet[str],
    diagnostics: List[AnalysisDiagnostic],
) -> Dict[str, Dict[str, Any]]:
    """Build the per-component evaluation map and append graph diagnostics."""
    evaluations: Dict[str, Dict[str, Any]] = {}
    for ref in sorted(paths_by_target):
        path_dtos: List[DependencyPath] = []
        observations: List[ScopeObservation] = []
        for raw_path in paths_by_target[ref]:
            path_dto, path_observations = _path_to_dto(raw_path, policy, cycle_nodes)
            path_dtos.append(path_dto)
            observations.extend(path_observations)
        approvals = list(policy.approvals_for(ref))
        component_name, component_purl, declared_scope = component_index.get(ref, (None, None, None))
        component_scope = declared_scope or policy.default_scope(ref)
        evaluations[ref] = _evaluate_ref(
            ref=ref,
            is_root=ref == root,
            name=component_name,
            purl=component_purl,
            component_scope=component_scope,
            paths=path_dtos,
            observations=observations,
            approvals=approvals,
            cycle_involved=ref in cycle_nodes or any(path.contains_cycle for path in path_dtos),
        )
        if ref not in component_index:
            diagnostics.append(AnalysisDiagnostic(
                code='component_not_declared',
                message=f'Dependency graph references {ref!r} but no matching component or service is declared.',
                refs=[ref],
            ))
        if evaluations[ref]['scope_changed']:
            observed = sorted({observation.scope or '' for observation in observations if observation.scope})
            diagnostics.append(AnalysisDiagnostic(
                code='scope_varies_across_branches',
                message=f'Component {ref!r} is observed with different scopes across branches: {observed}.',
                refs=[ref],
            ))
    return evaluations


def _build_reasons_and_queue(
    evaluations: Dict[str, Dict[str, Any]],
    queue_slots: Dict[str, int],
) -> Tuple[List[InstallationReason], List[ProductionReviewItem]]:
    """Assemble serializable reasons and the ordered production queue."""
    reasons: List[InstallationReason] = []
    queue_items: List[ProductionReviewItem] = []
    for ref in sorted(evaluations):
        evaluation = evaluations[ref]
        slot = queue_slots.get(ref)
        reasons.append(InstallationReason(
            ref=ref,
            name=evaluation['name'],
            purl=evaluation['purl'],
            is_root=evaluation['is_root'],
            paths=evaluation['paths'],
            scope_observations=evaluation['observations'],
            approvals=evaluation['approvals'],
            effective_scope=evaluation['effective_scope'],
            scope_changed_across_branches=evaluation['scope_changed'],
            optional=evaluation['optional'],
            cycle_involved=evaluation['cycle_involved'],
            release_reachable=evaluation['release_reachable'],
            development_reachable=evaluation['development_reachable'],
            development_only=evaluation['development_only'],
            development_approved=evaluation['development_approved'],
            release_approved=evaluation['release_approved'],
            requires_independent_review=evaluation['requires_review'],
            production_queue_slot=slot,
            review_codes=evaluation['codes'],
            outcome=evaluation['outcome'],
        ))
        if slot is not None:
            queue_items.append(ProductionReviewItem(
                slot=slot,
                ref=ref,
                name=evaluation['name'],
                purl=evaluation['purl'],
                outcome=ReviewOutcome.INDEPENDENT_REVIEW_REQUIRED,
                reason_codes=evaluation['codes'],
                release_paths=[
                    path for path in evaluation['paths']
                    if path.channel == InstallChannel.RELEASE],
                development_paths=[
                    path for path in evaluation['paths']
                    if path.channel == InstallChannel.DEVELOPMENT],
                approvals=evaluation['approvals'],
            ))
    return reasons, queue_items


def _build_summary(
    reasons: List[InstallationReason],
    queue_items: List[ProductionReviewItem],
    cycle_sequences: List[List[str]],
) -> InstallationSummary:
    """Count the analysis outcomes for the report summary."""
    return InstallationSummary(
        component_count=len(reasons),
        path_count=sum(len(reason.paths) for reason in reasons),
        release_path_count=sum(
            1 for reason in reasons for path in reason.paths if path.channel == InstallChannel.RELEASE),
        development_path_count=sum(
            1 for reason in reasons for path in reason.paths if path.channel == InstallChannel.DEVELOPMENT),
        review_queue_size=len(queue_items),
        development_only_count=sum(1 for reason in reasons if reason.development_only),
        cycle_count=len(cycle_sequences),
        scope_variation_count=sum(1 for reason in reasons if reason.scope_changed_across_branches),
    )


def _evaluate_ref(
    *,
    ref: str,
    is_root: bool,
    name: Optional[str],
    purl: Optional[str],
    component_scope: Optional[str],
    paths: List[DependencyPath],
    observations: List[ScopeObservation],
    approvals: List[Approval],
    cycle_involved: bool,
) -> Dict[str, Any]:
    """Apply the approval/reachability policy for one component reference."""
    release_paths = [path for path in paths if path.channel == InstallChannel.RELEASE]
    development_paths = [path for path in paths if path.channel == InstallChannel.DEVELOPMENT]
    release_reachable = bool(release_paths) or is_root
    development_reachable = bool(development_paths)
    development_only = development_reachable and not release_reachable

    development_approved = any(approval.is_granted(ApprovalKind.DEVELOPMENT) for approval in approvals)
    release_approved = any(approval.is_granted(ApprovalKind.RELEASE) for approval in approvals)

    effective_scope = _merge_effective_scope(observations) or component_scope
    scopes = {observation.scope for observation in observations if observation.scope}
    scope_changed = len(scopes) > 1
    optional = (
        component_scope == 'optional'
        or any(bool(path.optional_edges) for path in paths)
        or effective_scope == 'optional'
    )

    codes: List[str] = []
    if is_root:
        outcome = ReviewOutcome.RELEASE_ROOT
        requires_review = False
        codes.append(CODE_RELEASE_ROOT)
    elif development_only:
        outcome = ReviewOutcome.DEVELOPMENT_ONLY
        requires_review = False
        codes.append(CODE_DEVELOPMENT_PATH_ONLY)
        if development_approved:
            codes.append(CODE_DEV_APPROVAL_NOT_TRANSFERABLE)
    elif release_approved:
        outcome = ReviewOutcome.RELEASE_APPROVED
        requires_review = False
        codes.append(CODE_RELEASE_APPROVED)
        if optional:
            codes.append(CODE_OPTIONAL_PACKAGE)
    else:
        outcome = ReviewOutcome.INDEPENDENT_REVIEW_REQUIRED
        requires_review = True
        codes.append(CODE_RELEASE_APPROVAL_MISSING)
        if development_approved:
            # The core policy invariant: the existing dev approval does not
            # satisfy the release acceptance gate.
            codes.append(CODE_DEV_APPROVAL_NOT_TRANSFERABLE)
        if optional:
            codes.append(CODE_OPTIONAL_PACKAGE)

    if scope_changed:
        codes.append('scope_varies_across_branches')
    if cycle_involved:
        codes.append('dependency_cycle')

    return {
        'ref': ref,
        'name': name,
        'purl': purl,
        'is_root': is_root,
        'paths': paths,
        'observations': observations,
        'approvals': approvals,
        'effective_scope': effective_scope,
        'scope_changed': scope_changed,
        'optional': optional,
        'cycle_involved': cycle_involved,
        'release_reachable': release_reachable,
        'development_reachable': development_reachable,
        'development_only': development_only,
        'development_approved': development_approved,
        'release_approved': release_approved,
        'requires_review': requires_review,
        'codes': codes,
        'outcome': outcome,
    }


def annotate_bom(bom: 'Bom', analysis: InstallationAnalysis) -> 'Bom':
    """Project an analysis onto bom as native CycloneDX properties.

    Per-component properties record reachability, scope variation, optional
    and cycle flags, approval state, the review slot and the concrete why-paths
    as JSON. BOM-level properties record the ordered production queue and a
    compact report summary. The mutation is additive and uses only the standard
    propertyType extension point, so the regular JSON and XML BOM outputters
    render the rationale.
    """
    from . import Property

    components_by_ref: Dict[str, Any] = {}
    for component in bom._get_all_components():  # noqa: SLF001
        components_by_ref[str(component.bom_ref)] = component

    for reason in analysis.reasons:
        component = components_by_ref.get(reason.ref)
        if component is None:
            continue
        component.properties.add(Property(
            name=f'{INSTALLATION_PROPERTY_PREFIX}release-reachable',
            value='true' if reason.release_reachable else 'false'))
        component.properties.add(Property(
            name=f'{INSTALLATION_PROPERTY_PREFIX}development-only',
            value='true' if reason.development_only else 'false'))
        component.properties.add(Property(
            name=f'{INSTALLATION_PROPERTY_PREFIX}is-root',
            value='true' if reason.is_root else 'false'))
        component.properties.add(Property(
            name=f'{INSTALLATION_PROPERTY_PREFIX}effective-scope',
            value=reason.effective_scope or 'unknown'))
        component.properties.add(Property(
            name=f'{INSTALLATION_PROPERTY_PREFIX}scope-changed',
            value='true' if reason.scope_changed_across_branches else 'false'))
        component.properties.add(Property(
            name=f'{INSTALLATION_PROPERTY_PREFIX}optional',
            value='true' if reason.optional else 'false'))
        component.properties.add(Property(
            name=f'{INSTALLATION_PROPERTY_PREFIX}cycle-involved',
            value='true' if reason.cycle_involved else 'false'))
        component.properties.add(Property(
            name=f'{APPROVAL_PROPERTY_PREFIX}development',
            value=_approval_property_value(reason.approvals, ApprovalKind.DEVELOPMENT)))
        component.properties.add(Property(
            name=f'{APPROVAL_PROPERTY_PREFIX}release',
            value=_approval_property_value(reason.approvals, ApprovalKind.RELEASE)))
        component.properties.add(Property(
            name=f'{INSTALLATION_PROPERTY_PREFIX}review',
            value='independent' if reason.requires_independent_review else 'none'))
        if reason.production_queue_slot is not None:
            component.properties.add(Property(
                name=f'{INSTALLATION_PROPERTY_PREFIX}review-slot',
                value=str(reason.production_queue_slot)))
        component.properties.add(Property(
            name=f'{INSTALLATION_PROPERTY_PREFIX}why-paths',
            value=json.dumps(
                [path.refs for path in reason.paths], ensure_ascii=False, separators=(',', ':'))))

    bom.properties.add(Property(name=QUEUE_PROPERTY_NAME, value=','.join(analysis.queue_refs())))
    bom.properties.add(Property(
        name=REPORT_PROPERTY_NAME,
        value=json.dumps({
            'rootRef': analysis.root_ref,
            'summary': {
                'componentCount': analysis.summary.component_count,
                'pathCount': analysis.summary.path_count,
                'reviewQueueSize': analysis.summary.review_queue_size,
                'developmentOnlyCount': analysis.summary.development_only_count,
                'cycleCount': analysis.summary.cycle_count,
            },
            'reviewQueue': [
                {'slot': item.slot, 'ref': item.ref, 'name': item.name}
                for item in analysis.review_queue
            ],
            'diagnostics': [
                {'code': diagnostic.code, 'message': diagnostic.message, 'refs': diagnostic.refs}
                for diagnostic in analysis.diagnostics
            ],
        }, ensure_ascii=False, separators=(',', ':'))))
    return bom


def _approval_property_value(approvals: List[Approval], kind: ApprovalKind) -> str:
    """Render approval state for a cyclonedx:approval:<kind> property."""
    matching = [approval for approval in approvals if approval.kind == kind]
    granted = next(
        (approval for approval in matching if approval.status == ApprovalStatus.GRANTED), None)
    if granted is not None:
        return f'granted:{granted.identifier}' if granted.identifier else 'granted'
    if any(approval.status == ApprovalStatus.PENDING for approval in matching):
        return 'pending'
    if any(approval.status == ApprovalStatus.DENIED for approval in matching):
        return 'denied'
    return 'none'
