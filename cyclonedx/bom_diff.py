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

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from .model.bom import Bom
from .model.bom_ref import BomRef
from .model.component import Component, ComponentScope


class ComponentChangeType(Enum):
    """Ways in which a component identity can change between two releases."""

    ADDED = 'added'
    REMOVED = 'removed'
    RETAINED = 'retained'


class DeploymentStatus(Enum):
    """Presence of a current-release component in the selected target deployment."""

    PRESENT = 'present'
    ABSENT = 'absent'
    NOT_APPLICABLE = 'not-applicable'


class DependencyEdgeChangeType(Enum):
    ADDED = 'added'
    REMOVED = 'removed'


@dataclass(frozen=True)
class DependencyEdgeEvidence:
    """A dependency edge with both BOM refs and stable component identities."""

    source_ref: Optional[str]
    target_ref: Optional[str]
    source_key: Optional[str]
    target_key: Optional[str]


@dataclass(frozen=True)
class ReleaseScope:
    """Release-level scope and graph position for a component."""

    component: Component
    scope: Optional[ComponentScope]
    is_external: Optional[bool]
    is_direct: Optional[bool]
    is_root: bool


@dataclass(frozen=True)
class ComponentReleaseEvidence:
    """Component, scope and upstream/downstream evidence in one release."""

    component: Optional[Component]
    scope: Optional[ReleaseScope]
    upstream: tuple[DependencyEdgeEvidence, ...]
    downstream: tuple[DependencyEdgeEvidence, ...]
    is_direct: Optional[bool]
    is_root: bool


@dataclass(frozen=True)
class ComponentDifference:
    """Difference for one stable component identity across releases."""

    key: str
    old: Optional[ComponentReleaseEvidence]
    new: Optional[ComponentReleaseEvidence]
    change_type: ComponentChangeType
    target_deployment_status: DeploymentStatus

    @property
    def old_version(self) -> Optional[str]:
        return None if self.old is None or self.old.component is None else self.old.component.version

    @property
    def new_version(self) -> Optional[str]:
        return None if self.new is None or self.new.component is None else self.new.component.version

    @property
    def eligible_for_closure_review(self) -> bool:
        return self.target_deployment_status is DeploymentStatus.ABSENT


@dataclass(frozen=True)
class BomSnapshot:
    """Indexed component inventory, release scope and dependency graph for a BOM."""

    bom: Bom
    components_by_key: dict[str, Component] = field(default_factory=dict)
    refs_by_key: dict[str, set[str]] = field(default_factory=dict)
    keys_by_ref: dict[str, set[str]] = field(default_factory=dict)
    edges: set[DependencyEdgeEvidence] = field(default_factory=set)
    upstream: dict[str, set[DependencyEdgeEvidence]] = field(default_factory=dict)
    downstream: dict[str, set[DependencyEdgeEvidence]] = field(default_factory=dict)
    root_ref: Optional[str] = None
    direct_refs: set[str] = field(default_factory=set)

    @classmethod
    def from_bom(cls, bom: Bom) -> 'BomSnapshot':
        """Create an analysis snapshot without modifying the BOM."""
        components_by_key: dict[str, Component] = {}
        refs_by_key: dict[str, set[str]] = {}
        keys_by_ref: dict[str, set[str]] = {}
        root_component = bom.metadata.component
        root_ref: Optional[str] = None
        if root_component is not None:
            _index_component(
                root_component,
                components_by_key,
                refs_by_key,
                keys_by_ref,
            )
            root_ref = _ref_value(root_component.bom_ref)
        for component in bom.components:
            for nested_component in component.iter_all_nested_components(include_self=True):
                _index_component(
                    nested_component,
                    components_by_key,
                    refs_by_key,
                    keys_by_ref,
                )

        edges: set[DependencyEdgeEvidence] = set()
        upstream: dict[str, set[DependencyEdgeEvidence]] = {}
        downstream: dict[str, set[DependencyEdgeEvidence]] = {}
        for dependency in bom.dependencies:
            source_ref = _ref_value(dependency.ref)
            for target in dependency.dependencies:
                target_ref = _ref_value(target.ref)
                edge = DependencyEdgeEvidence(
                    source_ref=source_ref,
                    target_ref=target_ref,
                    source_key=_single_key_for_ref(source_ref, keys_by_ref),
                    target_key=_single_key_for_ref(target_ref, keys_by_ref),
                )
                edges.add(edge)
                _index_edge(edge, upstream, downstream)

        direct_refs: set[str] = set()
        if root_ref is not None:
            root_dependency = next(
                (dependency for dependency in bom.dependencies if _ref_value(dependency.ref) == root_ref),
                None,
            )
            if root_dependency is not None:
                direct_refs = {
                    _ref_value(dependency.ref) for dependency in root_dependency.dependencies
                }

        return cls(
            bom=bom,
            components_by_key=components_by_key,
            refs_by_key=refs_by_key,
            keys_by_ref=keys_by_ref,
            edges=edges,
            upstream=upstream,
            downstream=downstream,
            root_ref=root_ref,
            direct_refs=direct_refs,
        )

    def component_evidence(self, key: str) -> Optional[ComponentReleaseEvidence]:
        component = self.components_by_key.get(key)
        if component is None:
            return None
        ref = _ref_value(component.bom_ref)
        is_root = ref == self.root_ref
        is_direct = ref in self.direct_refs if self.root_ref is not None else None
        scope = ReleaseScope(
            component=component,
            scope=component.scope,
            is_external=component.is_external,
            is_direct=is_direct,
            is_root=is_root,
        )
        return ComponentReleaseEvidence(
            component=component,
            scope=scope,
            upstream=tuple(sorted(self.upstream.get(key, set()), key=_edge_sort_key)),
            downstream=tuple(sorted(self.downstream.get(key, set()), key=_edge_sort_key)),
            is_direct=is_direct,
            is_root=is_root,
        )


def _index_component(
    component: Component,
    components_by_key: dict[str, Component],
    refs_by_key: dict[str, set[str]],
    keys_by_ref: dict[str, set[str]],
) -> None:
    key = component_key(component)
    components_by_key.setdefault(key, component)
    ref = _ref_value(component.bom_ref)
    refs_by_key.setdefault(key, set()).add(ref)
    keys_by_ref.setdefault(ref, set()).add(key)


def _index_edge(
    edge: DependencyEdgeEvidence,
    upstream: dict[str, set[DependencyEdgeEvidence]],
    downstream: dict[str, set[DependencyEdgeEvidence]],
) -> None:
    if edge.target_key is not None:
        upstream.setdefault(edge.target_key, set()).add(edge)
    if edge.source_key is not None:
        downstream.setdefault(edge.source_key, set()).add(edge)


def _single_key_for_ref(ref: Optional[str], keys_by_ref: dict[str, set[str]]) -> Optional[str]:
    if ref is None:
        return None
    keys = keys_by_ref.get(ref, set())
    return next(iter(keys)) if len(keys) == 1 else None


@dataclass(frozen=True)
class DependencyEdgeDifference:
    edge: DependencyEdgeEvidence
    change_type: DependencyEdgeChangeType


@dataclass(frozen=True)
class BomVersionDiff:
    """Version view combining components, dependency edges, scopes and deployment."""

    old: BomSnapshot
    new: BomSnapshot
    target_deployment: Optional[BomSnapshot]
    component_differences: tuple[ComponentDifference, ...]
    dependency_edge_differences: tuple[DependencyEdgeDifference, ...]

    @property
    def closure_review_candidates(self) -> tuple[ComponentDifference, ...]:
        return tuple(
            difference for difference in self.component_differences
            if difference.eligible_for_closure_review
        )


def component_key(component: Component) -> str:
    """Return the version-independent identity used to match components across BOMs."""
    group = component.group or ''
    name = component.name
    return f'component:{group}/{name}'


def make_bom_snapshot(bom: Bom) -> BomSnapshot:
    """Build the reusable indexed snapshot consumed by version comparison."""
    return BomSnapshot.from_bom(bom)


def diff_bom_versions(
    old_bom: Bom,
    new_bom: Bom,
    target_deployment: Optional[Bom] = None,
) -> BomVersionDiff:
    """Compare two release BOMs and optionally check them against one target deployment."""
    old_snapshot = make_bom_snapshot(old_bom)
    new_snapshot = make_bom_snapshot(new_bom)
    target_snapshot = make_bom_snapshot(target_deployment) if target_deployment is not None else None
    differences = []
    for key in sorted(set(old_snapshot.components_by_key) | set(new_snapshot.components_by_key)):
        old_evidence = old_snapshot.component_evidence(key)
        new_evidence = new_snapshot.component_evidence(key)
        if old_evidence is None:
            change_type = ComponentChangeType.ADDED
        elif new_evidence is None:
            change_type = ComponentChangeType.REMOVED
        else:
            change_type = ComponentChangeType.RETAINED
        differences.append(ComponentDifference(
            key=key,
            old=old_evidence,
            new=new_evidence,
            change_type=change_type,
            target_deployment_status=_deployment_status(key, old_evidence, new_evidence, target_snapshot),
        ))
    return BomVersionDiff(
        old=old_snapshot,
        new=new_snapshot,
        target_deployment=target_snapshot,
        component_differences=tuple(differences),
        dependency_edge_differences=_dependency_edge_differences(old_snapshot, new_snapshot),
    )


def compare_bom_versions(
    old_bom: Bom,
    new_bom: Bom,
    target_deployment: Optional[Bom] = None,
) -> BomVersionDiff:
    """Compatibility alias for :func:`diff_bom_versions`."""
    return diff_bom_versions(old_bom, new_bom, target_deployment)


def _dependency_edge_differences(
    old_snapshot: BomSnapshot,
    new_snapshot: BomSnapshot,
) -> tuple[DependencyEdgeDifference, ...]:
    removed = (
        DependencyEdgeDifference(edge=edge, change_type=DependencyEdgeChangeType.REMOVED)
        for edge in old_snapshot.edges - new_snapshot.edges
    )
    added = (
        DependencyEdgeDifference(edge=edge, change_type=DependencyEdgeChangeType.ADDED)
        for edge in new_snapshot.edges - old_snapshot.edges
    )
    return tuple(sorted(
        (*removed, *added),
        key=lambda difference: (difference.change_type.value, _edge_sort_key(difference.edge)),
    ))


def _deployment_status(
    key: str,
    old_evidence: Optional[ComponentReleaseEvidence],
    new_evidence: Optional[ComponentReleaseEvidence],
    target_snapshot: Optional[BomSnapshot],
) -> DeploymentStatus:
    if target_snapshot is None or old_evidence is None or new_evidence is None:
        return DeploymentStatus.NOT_APPLICABLE
    if key in target_snapshot.components_by_key:
        return DeploymentStatus.PRESENT
    return DeploymentStatus.ABSENT


def _edge_sort_key(
    edge: DependencyEdgeEvidence,
) -> tuple[Optional[str], Optional[str], Optional[str], Optional[str]]:
    return edge.source_ref, edge.target_ref, edge.source_key, edge.target_key


def _ref_value(ref: BomRef) -> str:
    return ref.value or ''
