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
Offline, deployment-aware impact analysis over a CycloneDX dependency graph.

The analysis answers a deliberately narrow question: for each service, is a queried component reachable from
that service's entry component under a legal deployment?  Reachability uses the unconditional dependency edges
from the BOM plus the optional deployment edges that are enabled by the selected options.

Deployment choices are defined by option groups.  Every active group contributes exactly one selected option.
Groups are mandatory by default; a group can be made optional when its absence is meaningful.  Constraints can be
declared between groups, between individual option selections, and on conditional dependency edges.
"""

from collections import deque
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from itertools import product
from typing import Optional, Union

from .model.bom import Bom
from .model.bom_ref import BomRef
from .model.component import Component
from .model.service import Service

RefLike = Union[str, BomRef]
SelectionInput = Union[Mapping[str, str], Iterable['OptionSelection']]
ServiceEntryInput = Union[RefLike, Iterable[RefLike]]


def _ref_value(ref: RefLike) -> str:
    if isinstance(ref, BomRef):
        return ref.value or ''
    return str(ref)


def _coerce_texts(value: Union[str, Iterable[str]]) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,)
    return tuple(value)


def _coerce_selections(value: SelectionInput) -> tuple['OptionSelection', ...]:
    if isinstance(value, Mapping):
        return tuple(OptionSelection(str(group), str(option)) for group, option in value.items())
    selections: list[OptionSelection] = []
    for item in value:
        if isinstance(item, OptionSelection):
            selections.append(item)
        elif isinstance(item, str):
            selections.append(OptionSelection.parse(item))
        elif isinstance(item, (tuple, list)) and len(item) == 2:
            selections.append(OptionSelection(str(item[0]), str(item[1])))
        else:
            raise TypeError(f'Unsupported option selection: {item!r}')
    return tuple(selections)


@dataclass(frozen=True, order=True)
class OptionSelection:
    """A single ``group=option`` choice."""

    group: str
    option: str

    @classmethod
    def parse(cls, value: str) -> 'OptionSelection':
        group, separator, option = value.partition('=')
        if not separator or not group or not option:
            raise ValueError(f'Option selection must be "group=option": {value!r}')
        return cls(group, option)

    def __str__(self) -> str:
        return f'{self.group}={self.option}'


@dataclass(frozen=True)
class OptionGroup:
    """A group of mutually exclusive options.

    A mandatory group contributes exactly one option to every legal deployment.  An optional group may contribute
    either one option or no option at all.  ``requires`` names groups that must also be active; ``conflicts_with``
    names groups that must not be active at the same time.
    """

    id: str
    options: tuple[str, ...]
    optional: bool = False
    conflicts_with: tuple[str, ...] = ()
    requires: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, 'options', _coerce_texts(self.options))
        object.__setattr__(self, 'conflicts_with', _coerce_texts(self.conflicts_with))
        object.__setattr__(self, 'requires', _coerce_texts(self.requires))

    @property
    def requires_groups(self) -> tuple[str, ...]:
        return self.requires


@dataclass(frozen=True)
class OptionRule:
    """A conditional requirement or exclusion between individual option selections."""

    when: OptionSelection
    requires: tuple[OptionSelection, ...] = ()
    excludes: tuple[OptionSelection, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, 'requires', _coerce_selections(self.requires))
        object.__setattr__(self, 'excludes', _coerce_selections(self.excludes))


@dataclass(frozen=True)
class ConditionalDependency:
    """A dependency edge that is active only for deployments satisfying its selections."""

    source: str
    target: str
    requires: tuple[OptionSelection, ...] = ()
    excludes: tuple[OptionSelection, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, 'source', _ref_value(self.source))
        object.__setattr__(self, 'target', _ref_value(self.target))
        object.__setattr__(self, 'requires', _coerce_selections(self.requires))
        object.__setattr__(self, 'excludes', _coerce_selections(self.excludes))


@dataclass(frozen=True)
class DependencyStep:
    """One witness edge in a reference path."""

    source: str
    target: str
    conditional: bool = False
    requires: tuple[OptionSelection, ...] = ()
    excludes: tuple[OptionSelection, ...] = ()


@dataclass(frozen=True)
class ReferencePath:
    """A shortest path from a service entry to a queried component."""

    entry_ref: str
    target_ref: str
    steps: tuple[DependencyStep, ...]

    @property
    def refs(self) -> tuple[str, ...]:
        if not self.steps:
            return (self.target_ref,)
        return (self.entry_ref, *(step.target for step in self.steps))

    @property
    def length(self) -> int:
        return len(self.steps)


@dataclass(frozen=True)
class DanglingReference:
    """A reference that could not be resolved against components/services declared in the BOM."""

    ref: str
    origin: str


@dataclass(frozen=True)
class OptionTableProblem:
    """A structural or satisfiability problem in the deployment option table."""

    code: str
    message: str


@dataclass(frozen=True)
class ServiceImpact:
    """Impact result for one service under one deployment."""

    service: str
    entry_refs: tuple[str, ...]
    affected_components: frozenset[str] = frozenset()
    paths: Mapping[str, ReferencePath] = field(default_factory=dict)

    @property
    def affected(self) -> bool:
        return bool(self.affected_components)


@dataclass(frozen=True)
class DeploymentImpact:
    """Impact result for every service under one legal deployment."""

    selection: tuple[OptionSelection, ...]
    services: Mapping[str, ServiceImpact]

    @property
    def choices(self) -> dict[str, str]:
        return {selection.group: selection.option for selection in self.selection}

    @property
    def affected_services(self) -> frozenset[str]:
        return frozenset(name for name, impact in self.services.items() if impact.affected)

    @property
    def affected_service_count(self) -> int:
        return len(self.affected_services)

    @property
    def count(self) -> int:
        return self.affected_service_count


@dataclass(frozen=True)
class ImpactAnalysisResult:
    """Aggregated union/intersection/min/max plus per-deployment reconciliation witnesses.

    When the option table has no legal deployment, the aggregate sets are empty and the min/max counts are
    ``None``; the reason is available in :attr:`option_table_problems`.
    """

    deployments: tuple[DeploymentImpact, ...]
    affected_services_union: frozenset[str]
    affected_services_intersection: frozenset[str]
    min_affected_services: Optional[int]
    max_affected_services: Optional[int]
    dangling_references: tuple[DanglingReference, ...]
    option_table_problems: tuple[OptionTableProblem, ...]
    target_refs: tuple[str, ...]
    service_names: tuple[str, ...]
    reachable_target_refs: frozenset[str]

    @property
    def option_table_satisfiable(self) -> bool:
        return bool(self.deployments)

    @property
    def unreachable_target_refs(self) -> frozenset[str]:
        return frozenset(self.target_refs) - self.reachable_target_refs

    @property
    def min_deployments(self) -> tuple[DeploymentImpact, ...]:
        if self.min_affected_services is None:
            return ()
        return tuple(d for d in self.deployments if d.affected_service_count == self.min_affected_services)

    @property
    def max_deployments(self) -> tuple[DeploymentImpact, ...]:
        if self.max_affected_services is None:
            return ()
        return tuple(d for d in self.deployments if d.affected_service_count == self.max_affected_services)

    @property
    def min_deployment(self) -> Optional[DeploymentImpact]:
        return next(iter(self.min_deployments), None)

    @property
    def max_deployment(self) -> Optional[DeploymentImpact]:
        return next(iter(self.max_deployments), None)

    @property
    def union(self) -> frozenset[str]:
        return self.affected_services_union

    @property
    def intersection(self) -> frozenset[str]:
        return self.affected_services_intersection

    @property
    def option_table_errors(self) -> tuple[OptionTableProblem, ...]:
        return self.option_table_problems

    def deployment_for(self, choices: Mapping[str, str]) -> Optional[DeploymentImpact]:
        wanted = frozenset(OptionSelection(group, option) for group, option in choices.items())
        for deployment in self.deployments:
            if frozenset(deployment.selection) == wanted:
                return deployment
        return None


def _iter_service_refs(services: Iterable[Service]) -> Iterator[str]:
    for service in services:
        yield _ref_value(service.bom_ref)
        yield from _iter_service_refs(service.services)


def _declared_refs(bom: Bom) -> set[str]:
    refs: set[str] = set()
    components: list[Component] = []
    if bom.metadata.component is not None:
        components.append(bom.metadata.component)
    components.extend(bom.components)
    for component in components:
        for nested in component.iter_all_nested_components(include_self=True):
            value = _ref_value(nested.bom_ref)
            if value:
                refs.add(value)
    for value in _iter_service_refs(bom.services):
        if value:
            refs.add(value)
    return refs


def _normalize_refs(refs: Iterable[RefLike]) -> tuple[str, ...]:
    return tuple(sorted({_ref_value(ref) for ref in refs}))


def _normalize_service_refs(value: ServiceEntryInput) -> tuple[str, ...]:
    if isinstance(value, (str, BomRef)):
        return (_ref_value(value),)
    return _normalize_refs(value)


def _report_unknown(ref: str, origin: str, known_refs: set[str], dangling: list[DanglingReference]) -> None:
    if not ref or ref not in known_refs:
        dangling.append(DanglingReference(ref=ref, origin=origin))


def _base_edges(bom: Bom, known_refs: set[str], dangling: list[DanglingReference]) -> list[DependencyStep]:
    edges: list[DependencyStep] = []
    for dependency in bom.dependencies:
        source = _ref_value(dependency.ref)
        _report_unknown(source, f'bom.dependency[{source}].ref', known_refs, dangling)
        for child in dependency.dependencies:
            target = _ref_value(child.ref)
            _report_unknown(target, f'bom.dependency[{source}].dependsOn', known_refs, dangling)
            if source and source in known_refs and target and target in known_refs:
                edges.append(DependencyStep(source=source, target=target))
    return edges


def _normalize_groups(
    groups: Iterable[OptionGroup], problems: list[OptionTableProblem]
) -> tuple[OptionGroup, ...]:
    normalized: list[OptionGroup] = []
    seen_groups: set[str] = set()
    for group in sorted(groups, key=lambda current: current.id):
        if not group.id:
            problems.append(OptionTableProblem('empty_group_id', 'An option group has an empty id.'))
            continue
        if group.id in seen_groups:
            problems.append(OptionTableProblem('duplicate_group', f'Option group {group.id!r} is declared twice.'))
            continue
        seen_groups.add(group.id)
        options: list[str] = []
        seen_options: set[str] = set()
        for option in group.options:
            if not option:
                problems.append(OptionTableProblem(
                    'empty_option', f'Option group {group.id!r} contains an empty option.'))
            elif option in seen_options:
                problems.append(OptionTableProblem(
                    'duplicate_option', f'Option {group.id}={option} is declared twice.'))
            else:
                seen_options.add(option)
                options.append(option)
        if not options:
            problems.append(OptionTableProblem(
                'empty_option_group', f'Option group {group.id!r} has no usable options.'))
        normalized.append(replace(group, options=tuple(options)))
    return tuple(normalized)


def _validate_group_relations(groups: tuple[OptionGroup, ...], problems: list[OptionTableProblem]) -> None:
    group_ids = {group.id for group in groups}
    for group in groups:
        for required in group.requires:
            if required not in group_ids:
                problems.append(OptionTableProblem(
                    'unknown_group', f'Option group {group.id!r} requires unknown group {required!r}.'))
        for conflict in group.conflicts_with:
            if conflict not in group_ids:
                problems.append(OptionTableProblem(
                    'unknown_group', f'Option group {group.id!r} conflicts with unknown group {conflict!r}.'))


def _validate_selection(
    selection: OptionSelection, valid: set[tuple[str, str]], context: str,
    problems: list[OptionTableProblem]
) -> None:
    if (selection.group, selection.option) not in valid:
        problems.append(OptionTableProblem(
            'unknown_option', f'{context} references unknown option {selection.group}={selection.option}.'))


def _validate_rule(
    rule: OptionRule, index: int, valid: set[tuple[str, str]], problems: list[OptionTableProblem]
) -> None:
    context = f'Option rule [{index}]'
    _validate_selection(rule.when, valid, f'{context} condition', problems)
    for selection in rule.requires:
        _validate_selection(selection, valid, f'{context} requirement', problems)
    for selection in rule.excludes:
        _validate_selection(selection, valid, f'{context} exclusion', problems)


def _prepare_option_table(
    options: 'DeploymentOptions', known_refs: set[str], dangling: list[DanglingReference]
) -> tuple[
    tuple[OptionGroup, ...], tuple[OptionRule, ...], tuple[ConditionalDependency, ...], list[OptionTableProblem]
]:
    problems: list[OptionTableProblem] = []
    groups = _normalize_groups(options.groups, problems)
    _validate_group_relations(groups, problems)
    valid = {(group.id, option) for group in groups for option in group.options}
    rules = tuple(options.rules)
    for index, rule in enumerate(rules):
        _validate_rule(rule, index, valid, problems)
    edges: list[ConditionalDependency] = []
    for index, edge in enumerate(options.conditional_edges):
        _report_unknown(edge.source, f'conditional_edge[{index}].source', known_refs, dangling)
        _report_unknown(edge.target, f'conditional_edge[{index}].target', known_refs, dangling)
        for selection in edge.requires:
            _validate_selection(selection, valid, f'Conditional edge [{index}] requirement', problems)
        for selection in edge.excludes:
            _validate_selection(selection, valid, f'Conditional edge [{index}] exclusion', problems)
        if edge.source in known_refs and edge.target in known_refs:
            edges.append(edge)
    return groups, rules, tuple(edges), problems


def _selection_candidates(groups: tuple[OptionGroup, ...]) -> Iterator[tuple[OptionSelection, ...]]:
    choices: list[list[Optional[str]]] = []
    for group in groups:
        group_choices: list[Optional[str]] = [None] if group.optional else []
        group_choices.extend(group.options)
        choices.append(group_choices)
    for combination in product(*choices):
        yield tuple(
            OptionSelection(group.id, option)
            for group, option in zip(groups, combination) if option is not None
        )


def _selection_is_valid(
    selection: tuple[OptionSelection, ...], groups_by_id: Mapping[str, OptionGroup], rules: tuple[OptionRule, ...]
) -> bool:
    selected: set[OptionSelection] = set(selection)
    active_groups = {item.group for item in selection}
    for item in selection:
        group = groups_by_id[item.group]
        if any(required not in active_groups for required in group.requires):
            return False
        if any(conflict in active_groups for conflict in group.conflicts_with):
            return False
    for rule in rules:
        if rule.when not in selected:
            continue
        if any(required not in selected for required in rule.requires):
            return False
        if any(excluded in selected for excluded in rule.excludes):
            return False
    return True


def _legal_selections(
    groups: tuple[OptionGroup, ...], rules: tuple[OptionRule, ...]
) -> list[tuple[OptionSelection, ...]]:
    groups_by_id = {group.id: group for group in groups}
    legal: list[tuple[OptionSelection, ...]] = [
        selection for selection in _selection_candidates(groups)
        if _selection_is_valid(selection, groups_by_id, rules)
    ]
    return sorted(legal, key=lambda current: tuple((item.group, item.option) for item in current))


def _edge_enabled(edge: ConditionalDependency, selected: set[OptionSelection]) -> bool:
    return all(required in selected for required in edge.requires) \
        and not any(excluded in selected for excluded in edge.excludes)


def _active_edges(
    base_edges: Iterable[DependencyStep], conditional_edges: Iterable[ConditionalDependency],
    selection: tuple[OptionSelection, ...]
) -> list[DependencyStep]:
    selected: set[OptionSelection] = set(selection)
    edges: list[DependencyStep] = list(base_edges)
    for edge in conditional_edges:
        if _edge_enabled(edge, selected):
            edges.append(DependencyStep(
                source=edge.source, target=edge.target, conditional=True,
                requires=edge.requires, excludes=edge.excludes,
            ))
    return edges


def _edge_sort_key(
    edge: DependencyStep
) -> tuple[str, bool, tuple[tuple[str, str], ...], tuple[tuple[str, str], ...]]:
    return (
        edge.target, edge.conditional,
        tuple((item.group, item.option) for item in edge.requires),
        tuple((item.group, item.option) for item in edge.excludes),
    )


def _adjacency(edges: Iterable[DependencyStep]) -> dict[str, list[DependencyStep]]:
    adjacency: dict[str, list[DependencyStep]] = {}
    for edge in edges:
        adjacency.setdefault(edge.source, []).append(edge)
    for outgoing in adjacency.values():
        outgoing.sort(key=_edge_sort_key)
    return adjacency


def _service_impact(
    service: str, entry_refs: tuple[str, ...], known_refs: set[str],
    adjacency: Mapping[str, list[DependencyStep]], target_refs: tuple[str, ...]
) -> ServiceImpact:
    visited: set[str] = set()
    parents: dict[str, DependencyStep] = {}
    queue: deque[str] = deque()
    for entry in entry_refs:
        if entry and entry in known_refs and entry not in visited:
            visited.add(entry)
            queue.append(entry)
    while queue:
        current = queue.popleft()
        for edge in adjacency.get(current, []):
            if edge.target in visited:
                continue
            visited.add(edge.target)
            parents[edge.target] = edge
            queue.append(edge.target)
    affected: frozenset[str] = frozenset(target for target in target_refs if target in visited)
    paths: dict[str, ReferencePath] = {}
    for target in sorted(affected):
        steps: list[DependencyStep] = []
        current = target
        while current in parents:
            edge = parents[current]
            steps.append(edge)
            current = edge.source
        paths[target] = ReferencePath(
            entry_ref=current, target_ref=target, steps=tuple(reversed(steps)))
    return ServiceImpact(
        service=service, entry_refs=entry_refs, affected_components=affected, paths=paths)


def _aggregate(
    deployments: tuple[DeploymentImpact, ...]
) -> tuple[frozenset[str], frozenset[str], Optional[int], Optional[int]]:
    if not deployments:
        return frozenset[str](), frozenset[str](), None, None
    affected_sets = [deployment.affected_services for deployment in deployments]
    union: frozenset[str] = frozenset[str]().union(*affected_sets)
    intersection: frozenset[str] = affected_sets[0].intersection(*affected_sets[1:])
    counts = [len(affected) for affected in affected_sets]
    return union, intersection, min(counts), max(counts)


def analyze_impact(
    bom: Bom, target_refs: Iterable[RefLike], service_entries: Mapping[str, ServiceEntryInput],
    options: 'DeploymentOptions'
) -> ImpactAnalysisResult:
    """Analyze queried component reachability for services across all legal deployments.

    Args:
        bom: The shared BOM to analyze.
        target_refs: Component/ref names to look for.  A component reachable by several paths is counted once.
        service_entries: Mapping of service name to its entry component reference(s).
        options: Deployment groups, option rules, and conditional dependency edges.

    Returns:
        Aggregated service sets and counts, plus per-deployment paths and separate problem reports.
    """
    targets = _normalize_refs(target_refs)
    services: dict[str, tuple[str, ...]] = {
        name: _normalize_service_refs(value) for name, value in service_entries.items()
    }
    known_refs = _declared_refs(bom)
    dangling: list[DanglingReference] = []
    for target in targets:
        _report_unknown(target, 'query', known_refs, dangling)
    for name, entries in services.items():
        for entry in entries:
            _report_unknown(entry, f'service_entry[{name}]', known_refs, dangling)
    base_edges = _base_edges(bom, known_refs, dangling)
    groups, rules, conditional_edges, problems = _prepare_option_table(options, known_refs, dangling)
    legal = _legal_selections(groups, rules)
    if not legal:
        problems.append(OptionTableProblem(
            'no_legal_deployment', 'The deployment option table has no legal combination of options.'))
    deployments: list[DeploymentImpact] = []
    for selection in legal:
        adjacency = _adjacency(_active_edges(base_edges, conditional_edges, selection))
        impacts = {
            name: _service_impact(name, entries, known_refs, adjacency, targets)
            for name, entries in sorted(services.items())
        }
        deployments.append(DeploymentImpact(selection=selection, services=impacts))
    deployment_tuple = tuple(deployments)
    union, intersection, min_count, max_count = _aggregate(deployment_tuple)
    reachable_targets: frozenset[str] = frozenset[str]().union(*(
        impact.affected_components for deployment in deployment_tuple for impact in deployment.services.values()
    ))
    return ImpactAnalysisResult(
        deployments=deployment_tuple,
        affected_services_union=union,
        affected_services_intersection=intersection,
        min_affected_services=min_count,
        max_affected_services=max_count,
        dangling_references=tuple(sorted(set(dangling), key=lambda item: (item.ref, item.origin))),
        option_table_problems=tuple(sorted(set(problems), key=lambda item: (item.code, item.message))),
        target_refs=targets,
        service_names=tuple(sorted(services)),
        reachable_target_refs=reachable_targets,
    )


class DeploymentOptions:
    """The deployment option table supplied to :func:`analyze_impact`."""

    def __init__(
        self, groups: Union[Mapping[str, Iterable[str]], Iterable[OptionGroup]], *,
        conditional_edges: Iterable[ConditionalDependency] = (), rules: Iterable[OptionRule] = ()
    ) -> None:
        normalized_groups: Iterable[OptionGroup]
        if isinstance(groups, Mapping):
            normalized_groups = (
                OptionGroup(str(group_id), _coerce_texts(options)) for group_id, options in groups.items()
            )
        else:
            normalized_groups = groups
        self.groups: tuple[OptionGroup, ...] = tuple(normalized_groups)
        self.conditional_edges: tuple[ConditionalDependency, ...] = tuple(conditional_edges)
        self.rules: tuple[OptionRule, ...] = tuple(rules)

    @property
    def edges(self) -> tuple[ConditionalDependency, ...]:
        return self.conditional_edges


analyze_deployment_impact = analyze_impact


__all__ = [
    'ConditionalDependency',
    'DanglingReference',
    'DependencyStep',
    'DeploymentImpact',
    'DeploymentOptions',
    'ImpactAnalysisResult',
    'OptionGroup',
    'OptionRule',
    'OptionSelection',
    'OptionTableProblem',
    'ReferencePath',
    'ServiceImpact',
    'analyze_deployment_impact',
    'analyze_impact',
]
