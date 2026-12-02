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

"""Deterministic indexing of BOM subjects and dependency relationships."""

from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from ..model.bom import Bom
from ..model.component import Component
from ..model.dependency import Dependency
from ..model.service import Service
from .model import SEVERITY_ERROR, SEVERITY_WARNING, Finding


@dataclass(frozen=True)
class IndexedSubject:
    ref: str
    kind: str
    name: str
    version: Optional[str]
    identity: str


@dataclass(frozen=True)
class BomInspection:
    subjects: Tuple[IndexedSubject, ...]
    by_ref: Dict[str, IndexedSubject]
    root: Optional[IndexedSubject]
    edges: Dict[str, Set[str]]
    dependency_nodes: Set[str]
    cycles: Tuple[Tuple[str, ...], ...]
    findings: Tuple[Finding, ...]


def _ref_value(ref: object) -> str:
    value = getattr(ref, 'value', None)
    return value if isinstance(value, str) else ''


def _component_key(component: Component) -> Tuple[str, str, str, str]:
    return (_ref_value(component.bom_ref), component.group or '', component.name, component.version or '')


def _service_key(service: Service) -> Tuple[str, str, str, str]:
    return (_ref_value(service.bom_ref), service.group or '', service.name, service.version or '')


def _component_identity(component: Component) -> str:
    if component.purl is not None:
        return f'purl:{component.purl}'
    if component.cpe:
        return f'cpe:{component.cpe}'
    return f'component:{component.group or ""}/{component.name}@{component.version or ""}'


def _service_identity(service: Service) -> str:
    return f'service:{service.group or ""}/{service.name}@{service.version or ""}'


def _iter_components(components: Iterable[Component]) -> Iterable[Component]:
    seen: Set[int] = set()

    def visit(items: Iterable[Component]) -> Iterable[Component]:
        for item in sorted(items, key=_component_key):
            if id(item) in seen:
                continue
            seen.add(id(item))
            yield item
            yield from visit(item.components)

    return visit(components)


def _iter_services(services: Iterable[Service]) -> Iterable[Service]:
    seen: Set[int] = set()

    def visit(items: Iterable[Service]) -> Iterable[Service]:
        for item in sorted(items, key=_service_key):
            if id(item) in seen:
                continue
            seen.add(id(item))
            yield item
            yield from visit(item.services)

    return visit(services)


def _subject(component: Component) -> IndexedSubject:
    return IndexedSubject(_ref_value(component.bom_ref), 'component', component.name,
                          component.version, _component_identity(component))


def _service_subject(service: Service) -> IndexedSubject:
    return IndexedSubject(_ref_value(service.bom_ref), 'service', service.name,
                          service.version, _service_identity(service))


def _finding(artifact_ref: str, code: str, severity: str, subject_ref: str, message: str) -> Finding:
    return Finding(code=code, severity=severity, artifact_ref=artifact_ref,
                   subject_ref=subject_ref, message=message)


def _collect_subjects(bom: Bom, artifact_ref: str) -> Tuple[List[IndexedSubject], List[Finding]]:
    subjects: List[IndexedSubject] = []
    findings: List[Finding] = []
    seen: Set[int] = set()
    if bom.metadata.component is not None:
        subjects.append(_subject(bom.metadata.component))
        seen.add(id(bom.metadata.component))
        for component in _iter_components(bom.metadata.component.components):
            if id(component) in seen:
                continue
            subjects.append(_subject(component))
            seen.add(id(component))
    for component in _iter_components(bom.components):
        if id(component) in seen:
            continue
        subjects.append(_subject(component))
        seen.add(id(component))
    for service in _iter_services(bom.services):
        subjects.append(_service_subject(service))
    subjects.sort(key=lambda s: (s.identity, s.ref, s.kind, s.name, s.version or ''))
    for subject in subjects:
        if not subject.ref:
            findings.append(_finding(artifact_ref, 'missing-bom-ref', SEVERITY_WARNING, subject.identity,
                                     f'audited {subject.kind} {subject.identity} has no bom-ref and cannot be '
                                     'targeted by dependencies or approvals'))
    refs = [s.ref for s in subjects if s.ref]
    for ref in sorted(set(ref for ref in refs if refs.count(ref) > 1)):
        findings.append(_finding(artifact_ref, 'duplicate-bom-ref', SEVERITY_ERROR, ref,
                                 f'bom-ref {ref} is used by more than one audited subject'))
    return subjects, findings


def _walk_dependency(dependency: Dependency, seen: Set[int], edges: Dict[str, Set[str]],
                     nodes: Set[str]) -> None:
    if id(dependency) in seen:
        return
    seen.add(id(dependency))
    ref = _ref_value(dependency.ref)
    nodes.add(ref)
    edges.setdefault(ref, set())
    for child in sorted(dependency.dependencies, key=lambda d: _ref_value(d.ref)):
        child_ref = _ref_value(child.ref)
        edges[ref].add(child_ref)
        _walk_dependency(child, seen, edges, nodes)


def _dependency_graph(bom: Bom, artifact_ref: str, by_ref: Dict[str, IndexedSubject]) -> Tuple[
        Dict[str, Set[str]], Set[str], List[Finding]]:
    edges: Dict[str, Set[str]] = {}
    nodes: Set[str] = set()
    findings: List[Finding] = []
    seen: Set[int] = set()
    for dependency in sorted(bom.dependencies, key=lambda d: _ref_value(d.ref)):
        _walk_dependency(dependency, seen, edges, nodes)
    if not edges:
        findings.append(_finding(artifact_ref, 'missing-dependency-graph', SEVERITY_WARNING, artifact_ref,
                                 'no dependency relationships were recorded; reachability cannot be verified'))
    for node in sorted(nodes):
        if node not in by_ref:
            findings.append(_finding(artifact_ref, 'orphan-dependency-node', SEVERITY_WARNING, node,
                                     f'dependency node {node or "<empty>"} does not identify a component or service'))
    for parent in sorted(edges):
        for child in sorted(edges[parent]):
            if child not in by_ref:
                findings.append(_finding(artifact_ref, 'dangling-dependency', SEVERITY_ERROR, child,
                                         f'dependency {parent or "<empty>"} -> {child or "<empty>"} targets an '
                                         'unknown component or service'))
    return edges, nodes, findings


def _reachable(root_ref: str, edges: Dict[str, Set[str]]) -> Set[str]:
    reached: Set[str] = set()
    pending = [root_ref]
    while pending:
        current = pending.pop()
        if current in reached:
            continue
        reached.add(current)
        pending.extend(sorted(edges.get(current, ()), reverse=True))
    return reached


def _strongly_connected(edges: Dict[str, Set[str]]) -> List[List[str]]:
    index = 0
    indices: Dict[str, int] = {}
    low: Dict[str, int] = {}
    stack: List[str] = []
    on_stack: Set[str] = set()
    result: List[List[str]] = []

    def visit(node: str) -> None:
        nonlocal index
        indices[node] = index
        low[node] = index
        index += 1
        stack.append(node)
        on_stack.add(node)
        for child in sorted(edges.get(node, ())):
            if child not in indices:
                visit(child)
                low[node] = min(low[node], low[child])
            elif child in on_stack:
                low[node] = min(low[node], indices[child])
        if low[node] == indices[node]:
            component: List[str] = []
            while True:
                member = stack.pop()
                on_stack.discard(member)
                component.append(member)
                if member == node:
                    break
            result.append(component)

    nodes = set(edges) | {child for children in edges.values() for child in children}
    for node in sorted(nodes):
        if node not in indices:
            visit(node)
    return result


def _cycle_path(component: Sequence[str], edges: Dict[str, Set[str]]) -> Tuple[str, ...]:
    members = set(component)
    start = min(members)

    def find(current: str, path: List[str]) -> Optional[List[str]]:
        for child in sorted(edges.get(current, ())):
            if child not in members:
                continue
            if child == start:
                return path + [start]
            if child not in path:
                found = find(child, path + [child])
                if found is not None:
                    return found
        return None

    path = find(start, [start])
    return tuple(path) if path is not None else (start, start)


def _cycles(edges: Dict[str, Set[str]]) -> Tuple[Tuple[str, ...], ...]:
    found: Set[Tuple[str, ...]] = set()
    for component in _strongly_connected(edges):
        if len(component) > 1 or (len(component) == 1 and component[0] in edges.get(component[0], ())):
            found.add(_cycle_path(component, edges))
    return tuple(sorted(found))


def inspect_bom(bom: Bom, artifact_ref: str) -> BomInspection:
    """Index subjects, flatten dependencies, and report graph defects."""

    subjects, findings = _collect_subjects(bom, artifact_ref)
    by_ref = {s.ref: s for s in subjects if s.ref}
    edges, nodes, graph_findings = _dependency_graph(bom, artifact_ref, by_ref)
    findings.extend(graph_findings)
    root = _subject(bom.metadata.component) if bom.metadata.component is not None else None
    if root is None or not root.ref:
        findings.append(_finding(artifact_ref, 'missing-artifact-identity', SEVERITY_ERROR, artifact_ref,
                                 'BOM metadata.component is missing a bom-ref; artifact identity cannot be verified'))
    elif edges:
        reached = _reachable(root.ref, edges)
        for subject in subjects:
            if subject.ref and subject.ref not in reached:
                findings.append(_finding(artifact_ref, 'unreachable-subject', SEVERITY_WARNING, subject.ref,
                                         f'{subject.kind} {subject.identity} is not reachable from artifact root '
                                         f'{root.ref} through recorded dependencies'))
    cycles = _cycles(edges)
    for cycle in cycles:
        findings.append(_finding(artifact_ref, 'dependency-cycle', SEVERITY_ERROR, cycle[0],
                                 'dependency cycle detected: ' + ' -> '.join(cycle)))
    findings.sort()
    return BomInspection(tuple(subjects), by_ref, root, edges, nodes, cycles, tuple(findings))
