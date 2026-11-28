#!/usr/bin/env python3

# Copyright 2026 Ryan Benson
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Provenance-aware corrections for observations and their dependencies.

Unfurl's graph is a collection of observations: a URL is parsed into pieces, and
each piece is supported by the observation it came from.  That parent/child
relationship is also a dependency edge.  When an analyst later corrects an
observation, the old value is no longer evidence, and anything that rests only
on that old value has to stop being used.  A value that was independently
observed somewhere else, however, is still real evidence and must survive.

This module implements that small truth-maintenance system without tying it to
the parser pipeline.  An :class:`ObservationGraph` stores observations, their
supporting dependency edges, and offline :class:`Correction` records.  Applying
a correction retracts exactly the object named by the record and recomputes
validity for every observation downstream of it.  Corrections are idempotent:
the same record replayed a second time is a no-op, and a dependency edge that
was confirmed after the first application is not swept away by the replay.

The acceptance scenario lives in ``acceptance/five_node_graph.json``.  It uses
five observations: two submissions of the same email link, the legacy target
from the first submission, the corrected target, and the domain that was
derived from the legacy target and later independently observed by the second
submission.
"""

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Hashable, Iterable, Iterator, List, Mapping, Optional, Set


OBSERVATION_TYPES = frozenset({
    'observation', 'node', 'target', 'element', 'fact', 'assertion'
})
EDGE_TYPES = frozenset({
    'dependency', 'edge', 'support', 'link', 'derivation', 'relationship'
})


def _normalise_target_type(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    value = str(value).strip().lower()
    if value in OBSERVATION_TYPES:
        return 'observation'
    if value in EDGE_TYPES:
        return 'dependency'
    raise ValueError(f'Unknown correction target type: {value!r}')


def _contains(container: Mapping, value: Any) -> bool:
    try:
        return value in container
    except TypeError:
        return False


def _as_records(value: Any) -> List[Any]:
    if not value:
        return []
    if isinstance(value, Mapping):
        return list(value.values())
    return list(value)


@dataclass
class Observation:
    """One thing the platform saw, plus whether it is still usable."""

    id: Hashable
    kind: str = 'observation'
    value: Any = None
    source: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    valid: bool = True
    retracted_by: Optional[str] = None

    @property
    def node_id(self) -> Hashable:
        return self.id

    @property
    def active(self) -> bool:
        return self.valid

    def to_dict(self) -> Dict[str, Any]:
        result = {
            'id': self.id,
            'kind': self.kind,
            'value': self.value,
            'source': self.source,
            'valid': self.valid,
        }
        if self.retracted_by is not None:
            result['retracted_by'] = self.retracted_by
        if self.metadata:
            result['metadata'] = dict(self.metadata)
        return result

    @classmethod
    def from_record(cls, record: Mapping[str, Any]) -> 'Observation':
        metadata = dict(record.get('metadata') or {})
        known = {'id', 'kind', 'value', 'source', 'valid', 'retracted_by', 'metadata'}
        metadata.update({key: value for key, value in record.items() if key not in known})
        return cls(
            id=record['id'],
            kind=record.get('kind', record.get('type', 'observation')),
            value=record.get('value'),
            source=record.get('source'),
            metadata=metadata,
        )

    from_dict = from_record


@dataclass
class Dependency:
    """A directed support edge: ``target`` was derived from ``source``."""

    id: Hashable
    source: Hashable
    target: Hashable
    label: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    valid: bool = True
    retracted_by: Optional[str] = None

    @property
    def source_id(self) -> Hashable:
        return self.source

    @property
    def target_id(self) -> Hashable:
        return self.target

    @property
    def active(self) -> bool:
        return self.valid

    def to_dict(self) -> Dict[str, Any]:
        result = {
            'id': self.id,
            'source': self.source,
            'target': self.target,
            'label': self.label,
            'valid': self.valid,
        }
        if self.retracted_by is not None:
            result['retracted_by'] = self.retracted_by
        if self.metadata:
            result['metadata'] = dict(self.metadata)
        return result

    @classmethod
    def from_record(cls, record: Mapping[str, Any]) -> 'Dependency':
        metadata = dict(record.get('metadata') or {})
        known = {'id', 'source', 'from', 'parent', 'parent_id',
                 'target', 'to', 'child', 'child_id',
                 'label', 'type', 'valid', 'retracted_by', 'metadata'}
        metadata.update({key: value for key, value in record.items() if key not in known})
        source = record.get('source', record.get('from', record.get('parent_id')))
        target = record.get('target', record.get('to', record.get('child_id')))
        if source is None or target is None:
            raise ValueError('A dependency needs both a source and a target')
        return cls(
            id=record['id'],
            source=source,
            target=target,
            label=record.get('label'),
            metadata=metadata,
        )

    from_dict = from_record


@dataclass
class Correction:
    """An offline analyst decision that one observation or edge was wrong.

    ``target_type`` and ``target_id`` name the object to retract.  For an edge
    correction, either name the edge directly with ``target_id`` or give its
    two endpoints (``source_id`` and ``child_id``).  An endpoint-only record is
    bound to the edge that exists when it is first applied, so replaying the
    same record after a new parallel edge has been confirmed does not touch
    that later edge.
    """

    id: str
    target_type: Optional[str] = None
    target_id: Any = None
    target_kind: Optional[str] = None
    target_value: Any = None
    target_source: Optional[str] = None
    source_id: Any = None
    child_id: Any = None
    replacement: Any = None
    reason: Optional[str] = None
    recorded_at: Optional[str] = None
    resolved_target_type: Optional[str] = None
    resolved_target_id: Any = None
    status: str = 'pending'
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def correction_id(self) -> str:
        return self.id

    @property
    def source(self) -> Any:
        return self.source_id

    @property
    def target(self) -> Any:
        return self.child_id if self.child_id is not None else self.target_id

    def to_dict(self) -> Dict[str, Any]:
        result = {
            'id': self.id,
            'status': self.status,
        }
        if self.resolved_target_type is not None:
            result['resolved_target_type'] = self.resolved_target_type
            result['target_type'] = self.resolved_target_type
        elif self.target_type is not None:
            result['target_type'] = self.target_type
        if self.target_id is not None:
            result['target_id'] = self.target_id
        if self.target_kind is not None:
            result['target_kind'] = self.target_kind
        if self.target_value is not None:
            result['target_value'] = self.target_value
        if self.target_source is not None:
            result['target_source'] = self.target_source
        if self.source_id is not None:
            result['source'] = self.source_id
        if self.child_id is not None:
            result['target'] = self.child_id
        if self.replacement is not None:
            result['replacement'] = self.replacement
        if self.reason is not None:
            result['reason'] = self.reason
        if self.recorded_at is not None:
            result['recorded_at'] = self.recorded_at
        if self.resolved_target_id is not None:
            result['resolved_target_id'] = self.resolved_target_id
        if self.metadata:
            result['metadata'] = dict(self.metadata)
        return result

    @classmethod
    def from_record(cls, record: Any) -> 'Correction':
        if isinstance(record, cls):
            return record
        if not isinstance(record, Mapping):
            raise TypeError('A correction must be a Correction or a mapping')

        correction_id = record.get(
            'id', record.get('correction_id', record.get('record_id')))
        target_type = record.get(
            'target_type', record.get('correction_type', record.get('kind')))
        target_id = record.get(
            'target_id', record.get(
                'observation_id', record.get('node_id', record.get('dependency_id',
                                                                   record.get('edge_id')))))
        target_kind = record.get(
            'target_kind', record.get(
                'observation_kind', record.get('data_type', record.get('node_kind'))))
        target_value = record.get(
            'target_value', record.get(
                'old_value', record.get('observed_value', record.get('target_text'))))
        target_source = record.get(
            'target_source', record.get(
                'submission_id', record.get('origin', record.get('origin_id'))))
        source_id = record.get(
            'source_id', record.get(
                'source', record.get('from', record.get('parent_id'))))
        child_id = record.get(
            'child_id', record.get(
                'child', record.get('to')))

        # ``target`` can be either a generic target id or an edge endpoint.
        # Keep both readings until the graph can say which one exists.
        if target_id is None and 'target' in record:
            target_id = record['target']
        if source_id is not None and child_id is None and 'target' in record:
            child_id = record['target']

        replacement = record.get(
            'replacement', record.get(
                'corrected_value', record.get('new_value', record.get('value'))))
        reason = record.get('reason', record.get('note', record.get('comment')))
        recorded_at = record.get(
            'recorded_at', record.get('timestamp', record.get('created_at')))

        known = {'id', 'correction_id', 'record_id', 'target_type', 'correction_type',
                 'kind', 'target_id', 'observation_id', 'node_id', 'dependency_id',
                 'edge_id', 'source_id', 'source', 'from', 'parent_id', 'child_id',
                 'child', 'to', 'target', 'replacement', 'corrected_value', 'new_value',
                 'value', 'reason', 'note', 'comment', 'recorded_at', 'timestamp',
                 'created_at', 'status', 'resolved_target_type', 'resolved_target_id',
                 'metadata', 'target_kind', 'observation_kind', 'data_type', 'node_kind',
                 'target_value', 'old_value', 'observed_value', 'target_text',
                 'target_source', 'submission_id', 'origin', 'origin_id'}
        metadata = dict(record.get('metadata') or {})
        metadata.update({key: value for key, value in record.items() if key not in known})

        normalised_type = _normalise_target_type(target_type)
        if normalised_type is None and source_id is not None and child_id is not None:
            normalised_type = 'dependency'

        if correction_id is None:
            stable = {
                'target_type': normalised_type,
                'target_id': target_id,
                'target_kind': target_kind,
                'target_value': target_value,
                'target_source': target_source,
                'source_id': source_id,
                'child_id': child_id,
                'replacement': replacement,
                'reason': reason,
            }
            digest = hashlib.sha256(
                json.dumps(stable, sort_keys=True, default=str).encode('utf-8')).hexdigest()
            correction_id = f'correction-{digest[:16]}'
        else:
            correction_id = str(correction_id)

        return cls(
            id=correction_id,
            target_type=normalised_type,
            target_id=target_id,
            target_kind=target_kind,
            target_value=target_value,
            target_source=target_source,
            source_id=source_id,
            child_id=child_id,
            replacement=replacement,
            reason=reason,
            recorded_at=recorded_at,
            resolved_target_type=record.get('resolved_target_type'),
            resolved_target_id=record.get('resolved_target_id'),
            status=record.get('status', 'pending'),
            metadata=metadata,
        )

    from_dict = from_record


class CorrectionResult(dict):
    """A dict-like result that also supports attribute access."""

    def __getattr__(self, name: str) -> Any:
        try:
            return self[name]
        except KeyError as exc:
            raise AttributeError(name) from exc


class ObservationGraph:
    """A directed observation graph with offline, idempotent corrections."""

    def __init__(self) -> None:
        self.nodes: Dict[Hashable, Observation] = {}
        self.edges: Dict[Hashable, Dependency] = {}
        self.corrections: Dict[str, Correction] = {}
        self._applied_corrections: Set[str] = set()
        self._applied_keys: Dict[str, str] = {}
        self._retracted_nodes: Set[Hashable] = set()
        self._retracted_edges: Set[Hashable] = set()
        self._next_node = 1
        self._next_edge = 1

    # ------------------------------------------------------------------
    # Graph construction
    # ------------------------------------------------------------------
    def add_observation(
            self,
            observation_id: Any = None,
            kind: str = 'observation',
            value: Any = None,
            source: Optional[str] = None,
            metadata: Optional[Mapping[str, Any]] = None,
            **extra: Any) -> Hashable:
        """Add an observed value and return its id.

        The first argument may also be an :class:`Observation` or a mapping
        describing one.  ``extra`` fields are retained as metadata.
        """

        if isinstance(observation_id, Observation):
            observation = observation_id
        elif isinstance(observation_id, Mapping):
            observation = Observation.from_record(observation_id)
        else:
            if observation_id is None:
                observation_id = self._new_node_id()
            observation = Observation(
                id=observation_id,
                kind=kind,
                value=value,
                source=source,
                metadata={**(metadata or {}), **extra},
            )

        if observation.id in self.nodes:
            raise ValueError(f'Observation already exists: {observation.id!r}')
        self.nodes[observation.id] = observation
        self._recompute()
        return observation.id

    def add_dependency(
            self,
            source_id: Any,
            target_id: Any = None,
            edge_id: Any = None,
            label: Optional[str] = None,
            metadata: Optional[Mapping[str, Any]] = None,
            **extra: Any) -> Hashable:
        """Add a dependency edge from ``source_id`` to ``target_id``."""

        if isinstance(source_id, Dependency):
            dependency = source_id
        elif isinstance(source_id, Mapping):
            dependency = Dependency.from_record(source_id)
        else:
            if target_id is None:
                raise ValueError('A dependency needs a target')
            if edge_id is None:
                edge_id = self._new_edge_id()
            dependency = Dependency(
                id=edge_id,
                source=source_id,
                target=target_id,
                label=label,
                metadata={**(metadata or {}), **extra},
            )

        if dependency.id in self.edges:
            raise ValueError(f'Dependency already exists: {dependency.id!r}')
        missing = [node_id for node_id in (dependency.source, dependency.target)
                   if node_id not in self.nodes]
        if missing:
            raise KeyError(f'Unknown observation(s): {missing!r}')
        self.edges[dependency.id] = dependency
        self._recompute()
        return dependency.id

    def _new_node_id(self) -> str:
        while True:
            candidate = f'observation-{self._next_node}'
            self._next_node += 1
            if candidate not in self.nodes:
                return candidate

    def _new_edge_id(self) -> str:
        while True:
            candidate = f'dependency-{self._next_edge}'
            self._next_edge += 1
            if candidate not in self.edges:
                return candidate

    # ------------------------------------------------------------------
    # Correction intake
    # ------------------------------------------------------------------
    def record_correction(self, record: Any = None, **fields: Any) -> CorrectionResult:
        """Store and apply an offline correction record.

        Missing targets are retained as pending records; :meth:`replay_pending`
        applies them once the referenced observation or edge is present.
        """

        return self.apply_correction(record, **fields)

    def apply_correction(self, record: Any = None, **fields: Any) -> CorrectionResult:
        """Apply one correction, returning a summary of what changed."""

        correction = Correction.from_record(self._correction_input(record, fields))
        existing = self.corrections.get(correction.id)
        if correction.id in self._applied_corrections:
            return CorrectionResult(
                correction_id=correction.id,
                applied=False,
                duplicate=True,
                pending=False,
                target_type=(existing.resolved_target_type if existing else None),
                target_id=(existing.resolved_target_id if existing else None),
                retracted=[],
                invalidated=[],
                surviving_independent=[],
            )
        correction_key = self._correction_key(correction)
        if correction_key in self._applied_keys:
            applied_id = self._applied_keys[correction_key]
            applied = self.corrections.get(applied_id)
            return CorrectionResult(
                correction_id=correction.id,
                applied=False,
                duplicate=True,
                pending=False,
                target_type=(applied.resolved_target_type if applied else None),
                target_id=(applied.resolved_target_id if applied else None),
                retracted=[],
                invalidated=[],
                surviving_independent=[],
            )
        if existing is not None and existing.status == 'pending':
            correction = existing

        resolved = self._resolve_target(correction)
        if resolved is None:
            correction.status = 'pending'
            self.corrections[correction.id] = correction
            return CorrectionResult(
                correction_id=correction.id,
                applied=False,
                duplicate=False,
                pending=True,
                target_type=correction.target_type,
                target_id=correction.target_id,
                retracted=[],
                invalidated=[],
                surviving_independent=[],
            )

        target_type, target_id = resolved
        correction.resolved_target_type = target_type
        correction.resolved_target_id = target_id
        correction.status = 'applied'
        self.corrections[correction.id] = correction
        self._applied_corrections.add(correction.id)
        self._applied_keys[correction_key] = correction.id

        before = {node_id: node.valid for node_id, node in self.nodes.items()}
        if target_type == 'observation':
            self._retracted_nodes.add(target_id)
            self.nodes[target_id].retracted_by = correction.id
            scope = set(self._descendants(target_id))
            scope.add(target_id)
        else:
            self._retracted_edges.add(target_id)
            self.edges[target_id].retracted_by = correction.id
            child = self.edges[target_id].target
            scope = set(self._descendants(child))
            scope.add(child)

        self._recompute()
        invalidated = [node_id for node_id in scope
                       if before.get(node_id, True) and not self.nodes[node_id].valid]
        surviving = [node_id for node_id in scope
                     if self.nodes[node_id].valid and self._has_independent_support(
                         node_id, scope)]
        retracted = [target_id]

        return CorrectionResult(
            correction_id=correction.id,
            applied=True,
            duplicate=False,
            pending=False,
            target_type=target_type,
            target_id=target_id,
            retracted=retracted,
            invalidated=invalidated,
            surviving_independent=surviving,
        )

    def apply_corrections(self, records: Iterable[Any]) -> List[CorrectionResult]:
        if isinstance(records, (str, bytes, Path)):
            records = load_corrections(records)
        elif isinstance(records, Mapping):
            records = [records]
        return [self.apply_correction(record) for record in records]

    def replay_pending(self) -> List[CorrectionResult]:
        """Retry corrections whose targets were missing when first recorded."""

        return [self.apply_correction(correction)
                for correction in list(self.corrections.values())
                if correction.status == 'pending']

    def retract_observation(
            self, observation_id: Hashable, reason: Optional[str] = None,
            correction_id: Optional[str] = None,
            recorded_at: Optional[str] = None) -> CorrectionResult:
        return self.apply_correction({
            'id': correction_id,
            'target_type': 'observation',
            'target_id': observation_id,
            'reason': reason,
            'recorded_at': recorded_at,
        })

    def retract_dependency(
            self, dependency_id: Hashable = None, source_id: Hashable = None,
            target_id: Hashable = None, reason: Optional[str] = None,
            correction_id: Optional[str] = None,
            recorded_at: Optional[str] = None) -> CorrectionResult:
        return self.apply_correction({
            'id': correction_id,
            'target_type': 'dependency',
            'target_id': dependency_id,
            'source_id': source_id,
            'child_id': target_id,
            'reason': reason,
            'recorded_at': recorded_at,
        })

    def retract(self, target: Any, **kwargs: Any) -> CorrectionResult:
        if _contains(self.edges, target):
            return self.retract_dependency(target, **kwargs)
        return self.retract_observation(target, **kwargs)

    def _resolve_target(
            self, correction: Correction) -> Optional[tuple[str, Hashable]]:
        if correction.resolved_target_type is not None \
                and correction.resolved_target_id is not None:
            target_type = correction.resolved_target_type
            target_id = correction.resolved_target_id
            if target_type == 'observation' and _contains(self.nodes, target_id):
                return target_type, target_id
            if target_type == 'dependency' and _contains(self.edges, target_id):
                return target_type, target_id

        target_in_nodes = isinstance(correction.target_id, Hashable) \
            and correction.target_id in self.nodes
        target_in_edges = isinstance(correction.target_id, Hashable) \
            and correction.target_id in self.edges
        source_in_nodes = False
        if isinstance(correction.source_id, Hashable):
            source_in_nodes = correction.source_id in self.nodes

        # ``source`` is also a common name for "where did this record come
        # from".  If it is not an observation in this graph, a target that is
        # an observation must be the thing being corrected.
        if correction.target_type == 'dependency' and target_in_nodes \
                and not source_in_nodes:
            return 'observation', correction.target_id

        def edge_by_endpoints():
            if correction.source_id is None or correction.child_id is None:
                return None
            for dependency in self.edges.values():
                if dependency.source == correction.source_id \
                        and dependency.target == correction.child_id \
                        and dependency.valid:
                    return dependency.id
            for dependency in self.edges.values():
                if dependency.source == correction.source_id \
                        and dependency.target == correction.child_id:
                    return dependency.id
            return None

        if correction.target_type == 'observation':
            if target_in_nodes:
                return 'observation', correction.target_id
        elif correction.target_type == 'dependency':
            if target_in_edges:
                return 'dependency', correction.target_id
            edge_id = edge_by_endpoints()
            if edge_id is not None:
                return 'dependency', edge_id
            edge_id = self._edge_id_from_target(correction.target_id)
            if edge_id is not None:
                return 'dependency', edge_id
        else:
            edge_id = edge_by_endpoints()
            if edge_id is not None:
                return 'dependency', edge_id
            if target_in_edges:
                return 'dependency', correction.target_id
            if target_in_nodes:
                return 'observation', correction.target_id

        if (correction.target_kind is not None
                or correction.target_value is not None
                or correction.target_source is not None):
            candidates = list(self.nodes.values())
            if correction.target_kind is not None:
                candidates = [node for node in candidates
                              if node.kind == correction.target_kind]
            if correction.target_value is not None:
                candidates = [node for node in candidates
                              if node.value == correction.target_value]
            if correction.target_source is not None:
                candidates = [node for node in candidates
                              if node.source == correction.target_source]
            if len(candidates) == 1:
                return 'observation', candidates[0].id
        return None

    def _edge_id_from_target(self, target_id: Any) -> Optional[Hashable]:
        if isinstance(target_id, Hashable):
            try:
                if target_id in self.edges:
                    return target_id
            except TypeError:
                pass
        source_id = child_id = None
        if isinstance(target_id, (tuple, list)) and len(target_id) == 2:
            source_id, child_id = target_id
        elif isinstance(target_id, str) and '->' in target_id:
            source_id, _, child_id = target_id.partition('->')
        if source_id is not None and child_id is not None:
            for dependency in self.edges.values():
                if dependency.source == source_id and dependency.target == child_id:
                    return dependency.id
        return None

    @staticmethod
    def _correction_input(record: Any, fields: Mapping[str, Any]) -> Any:
        if record is None:
            return dict(fields)
        if isinstance(record, Correction):
            return {**record.to_dict(), **fields} if fields else record
        if isinstance(record, Mapping):
            return {**record, **fields} if fields else record
        return {'target_id': record, **fields}

    @staticmethod
    def _correction_key(correction: Correction) -> str:
        return json.dumps({
            'target_type': correction.target_type,
            'target_id': correction.target_id,
            'target_kind': correction.target_kind,
            'target_value': correction.target_value,
            'target_source': correction.target_source,
            'source_id': correction.source_id,
            'child_id': correction.child_id,
            'replacement': correction.replacement,
        }, sort_keys=True, default=str)

    # ------------------------------------------------------------------
    # Validity
    # ------------------------------------------------------------------
    def _recompute(self) -> None:
        """Recompute validity until no further observation loses its support."""

        for node_id, node in self.nodes.items():
            node.valid = node_id not in self._retracted_nodes
        for edge_id, dependency in self.edges.items():
            dependency.valid = edge_id not in self._retracted_edges

        changed = True
        while changed:
            changed = False
            for edge_id, dependency in self.edges.items():
                if edge_id in self._retracted_edges:
                    dependency.valid = False
                    continue
                source_valid = self.nodes[dependency.source].valid
                target_retracted = dependency.target in self._retracted_nodes
                new_valid = source_valid and not target_retracted
                if dependency.valid and not new_valid:
                    changed = True
                dependency.valid = new_valid

            for node_id, node in self.nodes.items():
                if node_id in self._retracted_nodes:
                    node.valid = False
                    continue
                incoming = [dependency for dependency in self.edges.values()
                            if dependency.target == node_id]
                if incoming and not any(dependency.valid for dependency in incoming):
                    if node.valid:
                        node.valid = False
                        changed = True

    def _descendants(self, start: Hashable) -> Iterator[Hashable]:
        seen: Set[Hashable] = set()
        pending = [start]
        while pending:
            current = pending.pop(0)
            for dependency in self.edges.values():
                if dependency.source != current or dependency.target in seen:
                    continue
                seen.add(dependency.target)
                yield dependency.target
                pending.append(dependency.target)

    def _has_independent_support(self, node_id: Hashable, scope: Set[Hashable]) -> bool:
        node = self.nodes[node_id]
        if not node.valid:
            return False
        incoming = [dependency for dependency in self.edges.values()
                    if dependency.target == node_id and dependency.valid]
        if not incoming:
            return node_id not in self._retracted_nodes
        return any(dependency.source not in scope for dependency in incoming)

    def is_valid(self, target: Any) -> bool:
        if isinstance(target, Mapping):
            target = target.get('id')
        if isinstance(target, Observation):
            target = target.id
        if isinstance(target, Dependency):
            return target.valid
        if target in self.nodes:
            return self.nodes[target].valid
        if target in self.edges:
            return self.edges[target].valid
        raise KeyError(f'Unknown observation or dependency: {target!r}')

    def observation(self, observation_id: Hashable) -> Observation:
        return self.nodes[observation_id]

    def dependency(self, dependency_id: Hashable) -> Dependency:
        return self.edges[dependency_id]

    def supports(self, observation_id: Hashable) -> List[Dependency]:
        """The dependency edges that currently feed ``observation_id``."""

        return [dependency for dependency in self.edges.values()
                if dependency.target == observation_id]

    def __len__(self) -> int:
        return len(self.nodes)

    def __iter__(self) -> Iterator[Observation]:
        return iter(self.nodes.values())

    @property
    def node_count(self) -> int:
        return len(self.nodes)

    @property
    def edge_count(self) -> int:
        return len(self.edges)

    @property
    def active_nodes(self) -> Dict[Hashable, Observation]:
        return {node_id: node for node_id, node in self.nodes.items() if node.valid}

    @property
    def valid_nodes(self) -> Dict[Hashable, Observation]:
        return self.active_nodes

    @property
    def invalid_nodes(self) -> Dict[Hashable, Observation]:
        return {node_id: node for node_id, node in self.nodes.items() if not node.valid}

    @property
    def active_edges(self) -> Dict[Hashable, Dependency]:
        return {edge_id: edge for edge_id, edge in self.edges.items() if edge.valid}

    def prune_invalid(self) -> None:
        """Remove invalid observations and dependency edges from the graph view."""

        invalid_nodes = [node_id for node_id, node in self.nodes.items() if not node.valid]
        invalid_edges = [edge_id for edge_id, edge in self.edges.items() if not edge.valid]
        for edge_id in invalid_edges:
            del self.edges[edge_id]
        for node_id in invalid_nodes:
            del self.nodes[node_id]
        self._recompute()

    # ------------------------------------------------------------------
    # Serialisation
    # ------------------------------------------------------------------
    def to_dict(self, include_corrections: bool = True) -> Dict[str, Any]:
        result = {
            'nodes': [node.to_dict() for node in self.nodes.values()],
            'edges': [edge.to_dict() for edge in self.edges.values()],
        }
        if include_corrections:
            result['corrections'] = [correction.to_dict()
                                     for correction in self.corrections.values()]
        return result

    def to_active_dict(self, include_corrections: bool = False) -> Dict[str, Any]:
        """Serialise only observations and edges that are still usable."""

        result = {
            'nodes': [node.to_dict() for node in self.active_nodes.values()],
            'edges': [edge.to_dict() for edge in self.active_edges.values()],
        }
        if include_corrections:
            result['corrections'] = [correction.to_dict()
                                     for correction in self.corrections.values()]
        return result

    to_valid_dict = to_active_dict

    @classmethod
    def from_dict(cls, data: Mapping[str, Any],
                  apply_corrections: bool = True) -> 'ObservationGraph':
        graph = cls()
        for record in _as_records(data.get('nodes')):
            graph.add_observation(record)
        for record in _as_records(data.get('edges')):
            graph.add_dependency(record)

        corrections = _as_records(data.get('corrections'))
        late_edges = _as_records(data.get('late_edges'))
        replays = _as_records(data.get('replays'))

        if apply_corrections:
            graph.apply_corrections(corrections)
        for record in late_edges:
            graph.add_dependency(record)
        if apply_corrections:
            graph.replay_pending()
            graph.apply_corrections(replays)
        graph._recompute()
        return graph

    def to_json(self, include_corrections: bool = True, indent: int = 2) -> str:
        return json.dumps(self.to_dict(include_corrections=include_corrections),
                          indent=indent, sort_keys=False, default=str)

    @classmethod
    def from_json(cls, payload: str, apply_corrections: bool = True) -> 'ObservationGraph':
        return cls.from_dict(json.loads(payload), apply_corrections=apply_corrections)

    def save(self, path: Any, include_corrections: bool = True) -> None:
        Path(path).write_text(self.to_json(include_corrections=include_corrections),
                              encoding='utf-8')

    @classmethod
    def load(cls, path: Any, apply_corrections: bool = True) -> 'ObservationGraph':
        return cls.from_json(Path(path).read_text(encoding='utf-8'),
                             apply_corrections=apply_corrections)

    from_file = load
    to_file = save

    # Convenient spellings used by graph callers.
    add_node = add_observation
    add_edge = add_dependency
    observe = add_observation
    derive = add_dependency
    add_correction = record_correction
    correct = record_correction
    retract_node = retract_observation
    retract_edge = retract_dependency
    node_valid = is_valid
    edge_valid = is_valid
    is_active = is_valid
    valid = is_valid
    active = is_valid
    withdraw = retract


def load_corrections(path: Any) -> List[Correction]:
    """Load an offline correction file containing a list or a ``corrections`` key."""

    data = json.loads(Path(path).read_text(encoding='utf-8'))
    if isinstance(data, Mapping):
        data = data.get('corrections', [data])
    return [Correction.from_record(record) for record in _as_records(data)]


def save_corrections(path: Any, records: Iterable[Any]) -> None:
    payload = [Correction.from_record(record).to_dict() for record in records]
    Path(path).write_text(json.dumps(payload, indent=2, default=str), encoding='utf-8')


def apply_correction(graph: ObservationGraph, record: Any = None,
                     **fields: Any) -> CorrectionResult:
    """Module-level convenience wrapper for a single correction."""

    return graph.apply_correction(record, **fields)


def retract(graph: ObservationGraph, target: Any, **fields: Any) -> CorrectionResult:
    """Module-level convenience wrapper for retracting a node or edge."""

    return graph.retract(target, **fields)


def retract_observation(graph: ObservationGraph, observation_id: Any,
                        **fields: Any) -> CorrectionResult:
    return graph.retract_observation(observation_id, **fields)


def retract_dependency(graph: ObservationGraph, dependency_id: Any,
                       **fields: Any) -> CorrectionResult:
    return graph.retract_dependency(dependency_id, **fields)


__all__ = [
    'Correction',
    'CorrectionRecord',
    'CorrectionResult',
    'CorrectionStore',
    'CorrectionLedger',
    'DependencyEdge',
    'Dependency',
    'Edge',
    'Node',
    'Observation',
    'ObservationGraph',
    'ObservationNode',
    'ObservationStore',
    'ProvenanceGraph',
    'ProvenanceStore',
    'Retraction',
    'apply_correction',
    'load_corrections',
    'save_corrections',
    'retract',
    'retract_dependency',
    'retract_observation',
]

# Readable aliases for callers that think in graph terms.
Node = Observation
Edge = Dependency
CorrectionStore = ObservationGraph
CorrectionRecord = Correction
ProvenanceGraph = ObservationGraph
ObservationNode = Observation
DependencyEdge = Dependency
CorrectionLedger = ObservationGraph
ObservationStore = ObservationGraph
ProvenanceStore = ObservationGraph
Retraction = Correction
