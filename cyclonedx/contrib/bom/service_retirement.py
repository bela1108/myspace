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

"""Utilities for auditing services that are approved for retirement."""

__all__ = [
    'ComponentRetirementAudit',
    'DependencyEdge',
    'EdgeRemovalImpact',
    'RetirementReferenceState',
    'ServiceRetirementAudit',
    'ServiceRetirementAuditor',
]

from collections import deque
from dataclasses import dataclass
from enum import Enum
from itertools import chain
from typing import TYPE_CHECKING, Dict, Iterable, Mapping, Optional, Sequence, Set, Tuple, Union

from ...model.bom_ref import BomRef
from ...model.component import Component
from ...model.dependency import Dependable, Dependency
from ...model.service import Service

if TYPE_CHECKING:  # pragma: no cover
    from ...model.bom import Bom


EdgeTarget = Union[Dependable, BomRef]


class RetirementReferenceState(str, Enum):
    """Reference state of a high-risk component relative to the service boundary."""

    #: Reachable only from services approved for retirement.
    HISTORICAL = 'historical'

    #: Reachable from at least one service that will remain in the release.
    ACTIVE = 'active'

    #: Part of a dependency cycle, so ownership cannot be decided from reachability alone.
    UNDETERMINED = 'undetermined'

    #: Not reachable from any known service through the dependency graph.
    UNREFERENCED = 'unreferenced'


@dataclass(frozen=True)
class DependencyEdge:
    """One directed ``source -> target`` dependency edge represented by BomRefs."""

    source: BomRef
    target: BomRef


@dataclass(frozen=True)
class ComponentRetirementAudit:
    """Classification and shortest service-rooted reference for one component."""

    component: Component
    state: RetirementReferenceState
    #: BomRef path from a service root. Empty when no service-rooted path exists.
    shortest_reference: Tuple[BomRef, ...]


@dataclass(frozen=True)
class ServiceRetirementAudit:
    """Immutable result of auditing high-risk components against a service BOM."""

    retiring_services: Tuple[Service, ...]
    active_services: Tuple[Service, ...]
    component_audits: Mapping[Component, ComponentRetirementAudit]
    historical_components: Tuple[Component, ...]
    active_components: Tuple[Component, ...]
    undetermined_components: Tuple[Component, ...]
    unreferenced_components: Tuple[Component, ...]
    retained_components: Tuple[Component, ...]
    shortest_in_use_references: Mapping[Component, Tuple[BomRef, ...]]


@dataclass(frozen=True)
class EdgeRemovalImpact:
    """Exact legacy-set differences caused by removing one dependency edge."""

    edge: DependencyEdge
    before: ServiceRetirementAudit
    after: ServiceRetirementAudit
    state_changes: Mapping[Component, Tuple[RetirementReferenceState, RetirementReferenceState]]
    removed_from_historical: Tuple[Component, ...]
    added_to_historical: Tuple[Component, ...]
    removed_from_active: Tuple[Component, ...]
    added_to_active: Tuple[Component, ...]
    removed_from_undetermined: Tuple[Component, ...]
    added_to_undetermined: Tuple[Component, ...]
    removed_from_unreferenced: Tuple[Component, ...]
    added_to_unreferenced: Tuple[Component, ...]


class ServiceRetirementAuditor:
    """Audit high-risk component reachability across services in a BOM."""

    def __init__(
        self,
        bom: 'Bom',
        retiring_services: Iterable[Union[Service, BomRef]],
        high_risk_components: Iterable[Component],
    ) -> None:
        """
        Args:
            bom: BOM containing the two or more services and dependency edges.
            retiring_services: Services approved for removal, given as objects or BomRefs.
            high_risk_components: Components whose release inclusion must be audited.
        """
        self._services = self._collect_services(bom.services)
        self._components = self._collect_components(bom)
        self._retiring_refs = frozenset(self._require_service_ref(item) for item in retiring_services)
        self._high_risk_components = self._require_high_risk_components(high_risk_components)
        self._edges = frozenset(self._collect_edges(bom.dependencies))
        self.audit = self._build_audit(self._edges)

    def analyze(self) -> ServiceRetirementAudit:
        """Return the immutable service retirement audit."""
        return self.audit

    def remove_edge(
        self,
        source: Union[EdgeTarget, DependencyEdge],
        target: Optional[EdgeTarget] = None,
    ) -> EdgeRemovalImpact:
        """Return the exact audit-set changes after one directed edge is removed."""
        if isinstance(source, DependencyEdge):
            source_ref = source.source
            target_ref = source.target
        else:
            if target is None:
                raise ValueError('A target BomRef is required when source is not a DependencyEdge')
            source_ref = self._as_bom_ref(source)
            target_ref = self._as_bom_ref(target)
        edge = (source_ref, target_ref)
        if edge not in self._edges:
            raise ValueError(f'Dependency edge does not exist: {source_ref!r} -> {target_ref!r}')

        after = self._build_audit(self._edges - {edge})
        before_states = {
            component: audit.state for component, audit in self.audit.component_audits.items()
        }
        after_states = {
            component: audit.state for component, audit in after.component_audits.items()
        }
        state_changes = {
            component: (before_states[component], after_states[component])
            for component in self._high_risk_components
            if before_states[component] != after_states[component]
        }

        return EdgeRemovalImpact(
            edge=DependencyEdge(source_ref, target_ref),
            before=self.audit,
            after=after,
            state_changes=state_changes,
            removed_from_historical=self._components_in_state(before_states, after_states,
                                                             RetirementReferenceState.HISTORICAL, removed=True),
            added_to_historical=self._components_in_state(before_states, after_states,
                                                          RetirementReferenceState.HISTORICAL, removed=False),
            removed_from_active=self._components_in_state(before_states, after_states,
                                                          RetirementReferenceState.ACTIVE, removed=True),
            added_to_active=self._components_in_state(before_states, after_states,
                                                      RetirementReferenceState.ACTIVE, removed=False),
            removed_from_undetermined=self._components_in_state(before_states, after_states,
                                                                RetirementReferenceState.UNDETERMINED, removed=True),
            added_to_undetermined=self._components_in_state(before_states, after_states,
                                                            RetirementReferenceState.UNDETERMINED, removed=False),
            removed_from_unreferenced=self._components_in_state(before_states, after_states,
                                                                RetirementReferenceState.UNREFERENCED, removed=True),
            added_to_unreferenced=self._components_in_state(before_states, after_states,
                                                            RetirementReferenceState.UNREFERENCED, removed=False),
        )

    def _build_audit(self, edges: frozenset[Tuple[BomRef, BomRef]]) -> ServiceRetirementAudit:
        adjacency = self._build_adjacency(edges)
        cyclic_refs = self._find_cyclic_refs(adjacency)
        active_refs = frozenset(self._services) - self._retiring_refs
        active_paths = self._shortest_paths(active_refs, adjacency)
        retiring_paths = self._shortest_paths(self._retiring_refs, adjacency)
        all_service_paths = self._shortest_paths(self._services.keys(), adjacency)

        component_audits: Dict[Component, ComponentRetirementAudit] = {}
        historical = []
        active = []
        undetermined = []
        unreferenced = []

        for component in self._high_risk_components:
            ref = component.bom_ref
            if ref in cyclic_refs:
                state = RetirementReferenceState.UNDETERMINED
                path = self._reconstruct_path(all_service_paths, ref)
                undetermined.append(component)
            elif ref in active_paths:
                state = RetirementReferenceState.ACTIVE
                path = self._reconstruct_path(active_paths, ref)
                active.append(component)
            elif ref in retiring_paths:
                state = RetirementReferenceState.HISTORICAL
                path = self._reconstruct_path(retiring_paths, ref)
                historical.append(component)
            else:
                state = RetirementReferenceState.UNREFERENCED
                path = ()
                unreferenced.append(component)
            component_audits[component] = ComponentRetirementAudit(component, state, path)

        return ServiceRetirementAudit(
            retiring_services=tuple(
                self._services[ref] for ref in sorted(self._retiring_refs)
            ),
            active_services=tuple(
                self._services[ref]
                for ref in sorted(frozenset(self._services) - self._retiring_refs)
            ),
            component_audits=component_audits,
            historical_components=tuple(historical),
            active_components=tuple(active),
            undetermined_components=tuple(undetermined),
            unreferenced_components=tuple(unreferenced),
            retained_components=tuple(chain(active, undetermined)),
            shortest_in_use_references={
                component: component_audits[component].shortest_reference
                for component in chain(active, undetermined)
            },
        )

    def _components_in_state(
        self,
        before: Mapping[Component, RetirementReferenceState],
        after: Mapping[Component, RetirementReferenceState],
        state: RetirementReferenceState,
        removed: bool,
    ) -> Tuple[Component, ...]:
        before_set = {component for component, component_state in before.items() if component_state == state}
        after_set = {component for component, component_state in after.items() if component_state == state}
        changed = before_set - after_set if removed else after_set - before_set
        return tuple(component for component in self._high_risk_components if component in changed)

    def _require_service_ref(self, item: Union[Service, BomRef]) -> BomRef:
        ref = self._as_bom_ref(item)
        if ref not in self._services:
            raise ValueError(f'Service is not part of the BOM: {ref!r}')
        return ref

    def _require_high_risk_components(self, components: Iterable[Component]) -> Tuple[Component, ...]:
        result = []
        known_refs = set()
        for component in components:
            if component.bom_ref not in self._components:
                raise ValueError(f'Component is not part of the BOM: {component.bom_ref!r}')
            if component.bom_ref not in known_refs:
                result.append(component)
                known_refs.add(component.bom_ref)
        return tuple(result)

    @staticmethod
    def _as_bom_ref(item: EdgeTarget) -> BomRef:
        return item.bom_ref if isinstance(item, Dependable) else item

    @staticmethod
    def _collect_services(services: Iterable[Service]) -> Dict[BomRef, Service]:
        result = {}
        pending = list(services)
        while pending:
            service = pending.pop()
            result.setdefault(service.bom_ref, service)
            pending.extend(service.services)
        return result

    @staticmethod
    def _collect_components(bom: 'Bom') -> Dict[BomRef, Component]:
        return {component.bom_ref: component for component in bom._get_all_components()}

    @staticmethod
    def _collect_edges(dependencies: Iterable[Dependency]) -> Set[Tuple[BomRef, BomRef]]:
        edges = set()
        seen = set()

        def visit(dependency: Dependency) -> None:
            dependency_id = id(dependency)
            if dependency_id in seen:
                return
            seen.add(dependency_id)
            for child in dependency.dependencies:
                edges.add((dependency.ref, child.ref))
                visit(child)

        for dependency in dependencies:
            visit(dependency)
        return edges

    @staticmethod
    def _build_adjacency(edges: frozenset[Tuple[BomRef, BomRef]]) -> Dict[BomRef, Tuple[BomRef, ...]]:
        adjacency: Dict[BomRef, Set[BomRef]] = {}
        for source, target in edges:
            adjacency.setdefault(source, set()).add(target)
            adjacency.setdefault(target, set())
        return {source: tuple(sorted(targets)) for source, targets in adjacency.items()}

    @staticmethod
    def _find_cyclic_refs(adjacency: Mapping[BomRef, Sequence[BomRef]]) -> Set[BomRef]:
        indices: Dict[BomRef, int] = {}
        low_links: Dict[BomRef, int] = {}
        stack = []
        on_stack: Set[BomRef] = set()
        cyclic_refs: Set[BomRef] = set()
        next_index = 0

        for root in sorted(adjacency):
            if root in indices:
                continue
            work = [(root, iter(adjacency[root]))]
            indices[root] = low_links[root] = next_index
            next_index += 1
            stack.append(root)
            on_stack.add(root)

            while work:
                node, neighbors = work[-1]
                try:
                    neighbor = next(neighbors)
                except StopIteration:
                    if low_links[node] == indices[node]:
                        component = []
                        while True:
                            member = stack.pop()
                            on_stack.remove(member)
                            component.append(member)
                            if member == node:
                                break
                        if len(component) > 1 or node in adjacency.get(node, ()):
                            cyclic_refs.update(component)
                    work.pop()
                    if work:
                        parent = work[-1][0]
                        low_links[parent] = min(low_links[parent], low_links[node])
                    continue

                if neighbor not in indices:
                    indices[neighbor] = low_links[neighbor] = next_index
                    next_index += 1
                    stack.append(neighbor)
                    on_stack.add(neighbor)
                    work.append((neighbor, iter(adjacency.get(neighbor, ()))))
                elif neighbor in on_stack:
                    low_links[node] = min(low_links[node], indices[neighbor])

        return cyclic_refs

    @staticmethod
    def _shortest_paths(
        roots: Iterable[BomRef],
        adjacency: Mapping[BomRef, Sequence[BomRef]],
    ) -> Dict[BomRef, Optional[BomRef]]:
        parents: Dict[BomRef, Optional[BomRef]] = {}
        queue = deque()
        for root in sorted(set(roots)):
            if root not in parents:
                parents[root] = None
                queue.append(root)

        while queue:
            node = queue.popleft()
            for neighbor in adjacency.get(node, ()):
                if neighbor not in parents:
                    parents[neighbor] = node
                    queue.append(neighbor)
        return parents

    @staticmethod
    def _reconstruct_path(
        parents: Mapping[BomRef, Optional[BomRef]],
        target: BomRef,
    ) -> Tuple[BomRef, ...]:
        if target not in parents:
            return ()
        path = []
        current: Optional[BomRef] = target
        while current is not None:
            path.append(current)
            current = parents[current]
        return tuple(reversed(path))
