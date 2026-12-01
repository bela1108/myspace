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
Offline SBOM lineage and admission reconciliation.

This module is intended for air-gapped or otherwise offline supply-chain
checks.  It compares a previously admitted BOM with a newer BOM and decides
which components may inherit a historical admission and which components must
be reviewed again.

The important rule is deliberately conservative: a historical admission may
only be carried across a split or a merge when the transition is backed by an
explicit build activity.  A newly appearing component, a same-name component
with a different source, and a split/merge without verifiable build activity
are all reported individually as requiring review.

The admission ledger is append-only.  Recomputing a report never rewrites or
removes older records, so an audit trail remains queryable after re-evaluation.
"""

from __future__ import annotations

import json
import os
import tempfile
from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Optional, Union

from packageurl import PackageURL

from ...model.bom import Bom
from ...model.component import Component


__all__ = [
    'Admission',
    'AdmissionDecision',
    'AdmissionLedger',
    'AdmissionRecord',
    'BuildActivity',
    'ComponentIdentity',
    'ComponentKey',
    'ComponentFingerprint',
    'InheritanceDecision',
    'LineageLedger',
    'LineageChecker',
    'LineageReconciler',
    'LineageReport',
    'LineageResult',
    'LineageTransition',
    'LineageVerifier',
    'OfflineLineageChecker',
    'OfflineLineageVerifier',
    'ReviewItem',
    'ReviewReason',
    'TransitionClaim',
    'TransitionKind',
    'load_bom',
    'reconcile',
    'reconcile_documents',
    'reconcile_files',
    'reconcile_lineage',
    'recompute_lineage',
    'verify_lineage',
]


ComponentLike = Union[Component, 'ComponentIdentity', str, Mapping[str, Any]]


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: Optional[datetime]) -> Optional[str]:
    return None if value is None else value.isoformat()


def _parse_datetime(value: Optional[str]) -> Optional[datetime]:
    if value is None:
        return None
    return datetime.fromisoformat(value.replace('Z', '+00:00'))


def _enum_value(value: Any) -> str:
    return str(getattr(value, 'value', value))


def _component_ref(component: Component) -> Optional[str]:
    return component.bom_ref.value


def _all_components(bom: Bom) -> Iterator[Component]:
    """Yield every component in a BOM, including the metadata root component."""
    yield from bom._get_all_components()


def _coerce_bom(document: Union[Bom, Mapping[str, Any], str, os.PathLike[str]]) -> Bom:
    if isinstance(document, Bom):
        return document
    if isinstance(document, (str, os.PathLike)):
        return load_bom(document)
    if isinstance(document, Mapping):
        bom = Bom.from_json(dict(document))
        if bom is None:
            raise ValueError('could not deserialize BOM document')
        return bom
    raise TypeError(f'expected a Bom or a BOM document, got {type(document)!r}')


@dataclass(frozen=True)
class ComponentIdentity:
    """Identity of a component that is independent of its local ``bom-ref``.

    Matching on identity rather than on ``bom-ref`` is what makes the check
    useful across releases: build pipelines are free to renumber references,
    but an unchanged dependency still has the same canonical identity.

    A PURL, CPE or content hash is authoritative when present.  Otherwise the
    coordinate tuple (type, group, name, version, supplier, publisher) is used.
    Two components with the same name but different source therefore remain
    distinct.
    """

    type: str = 'library'
    name: str = ''
    version: Optional[str] = None
    group: Optional[str] = None
    purl: Optional[str] = None
    cpe: Optional[str] = None
    supplier: Optional[str] = None
    publisher: Optional[str] = None
    hashes: tuple[tuple[str, str], ...] = field(default_factory=tuple)
    key_override: Optional[str] = None

    @property
    def key(self) -> str:
        if self.key_override is not None:
            return self.key_override
        if self.purl:
            return f'purl:{self.purl}'
        if self.cpe:
            return f'cpe:{self.cpe}'
        if self.hashes:
            return 'hash:' + '|'.join(f'{algorithm}:{content}' for algorithm, content in self.hashes)
        parts = (
            self.type,
            self.group or '',
            self.name,
            self.version or '',
            self.supplier or '',
            self.publisher or '',
        )
        return 'coordinate:' + '|'.join(parts)

    @property
    def coordinates(self) -> tuple[str, str, str, str]:
        """Coordinate tuple without any source information."""
        return (self.type, self.group or '', self.name, self.version or '')

    @property
    def source(self) -> str:
        """A human-readable source descriptor used in review messages."""
        if self.purl:
            return self.purl
        if self.cpe:
            return self.cpe
        return self.supplier or self.publisher or self.group or ''

    @property
    def display_name(self) -> str:
        if self.group:
            return f'{self.group}/{self.name}'
        return self.name

    def same_coordinates(self, other: 'ComponentIdentity') -> bool:
        """Whether two identities describe the same name/version coordinates."""
        return self.coordinates == other.coordinates

    def same_name(self, other: 'ComponentIdentity') -> bool:
        """Whether two identities describe the same name/version, regardless of source."""
        return (self.type, self.name, self.version or '') == (other.type, other.name, other.version or '')

    @classmethod
    def from_component(cls, component: Component) -> 'ComponentIdentity':
        hashes: list[tuple[str, str]] = []
        for component_hash in component.hashes:
            content = getattr(component_hash, 'content', None)
            if content is None:
                continue
            hashes.append((_enum_value(component_hash.alg).lower(), str(content).lower()))
        supplier = component.supplier.name if component.supplier is not None else None
        return cls(
            type=_enum_value(component.type),
            name=component.name,
            version=component.version,
            group=component.group,
            purl=str(component.purl) if component.purl is not None else None,
            cpe=component.cpe,
            supplier=supplier,
            publisher=component.publisher,
            hashes=tuple(sorted(hashes)),
        )

    @classmethod
    def from_key(cls, value: str) -> 'ComponentIdentity':
        """Create an identity from a PURL, a key string or an opaque reference."""
        if value.startswith('pkg:'):
            purl = PackageURL.from_string(value)
            return cls(
                type='library',
                name=purl.name or '',
                version=purl.version,
                group=purl.namespace,
                purl=str(purl),
            )
        if value.startswith('purl:'):
            return cls.from_key(value[len('purl:'):])
        return cls(key_override=value)

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            'type': self.type,
            'name': self.name,
        }
        for name in ('version', 'group', 'purl', 'cpe', 'supplier', 'publisher', 'key_override'):
            value = getattr(self, name)
            if value is not None:
                result[name] = value
        if self.hashes:
            result['hashes'] = [list(item) for item in self.hashes]
        return result

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> 'ComponentIdentity':
        return cls(
            type=str(data.get('type', 'library')),
            name=str(data.get('name', '')),
            version=data.get('version'),
            group=data.get('group'),
            purl=data.get('purl'),
            cpe=data.get('cpe'),
            supplier=data.get('supplier'),
            publisher=data.get('publisher'),
            hashes=tuple((str(pair[0]), str(pair[1])) for pair in data.get('hashes', ())),
            key_override=data.get('key_override'),
        )

    def __repr__(self) -> str:
        return f'<ComponentIdentity key={self.key!r}>'


ComponentKey = ComponentIdentity
ComponentFingerprint = ComponentIdentity


class AdmissionDecision(str, Enum):
    ADMITTED = 'admitted'
    REJECTED = 'rejected'
    REVIEW_REQUIRED = 'review-required'


class ReviewReason(str, Enum):
    NEW_COMPONENT = 'new-component'
    SOURCE_CHANGED = 'source-changed'
    UNVERIFIED_TRANSITION = 'unverified-transition'
    REPLACEMENT_NOT_ALLOWED = 'replacement-not-allowed'
    PREVIOUS_NOT_ADMITTED = 'previous-not-admitted'
    PREVIOUSLY_REJECTED = 'previously-rejected'
    AMBIGUOUS_COMPONENT = 'ambiguous-component'


class TransitionKind(str, Enum):
    SPLIT = 'split'
    MERGE = 'merge'
    REPLACE = 'replace'
    INVALID = 'invalid'


def _as_decision(value: Union[AdmissionDecision, str]) -> AdmissionDecision:
    if isinstance(value, AdmissionDecision):
        return value
    return AdmissionDecision(value)


@dataclass(frozen=True)
class BuildActivity:
    """An explicit build activity that may justify a split or merge.

    The usual source for these records is CycloneDX ``formulation`` data, but
    callers may also provide them directly.  Only activities that carry a
    ``build`` task type are considered explicit build evidence.
    """

    activity_id: str = ''
    task_types: tuple[str, ...] = field(default_factory=tuple)
    input_refs: tuple[str, ...] = field(default_factory=tuple)
    output_refs: tuple[str, ...] = field(default_factory=tuple)
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    description: Optional[str] = None
    properties: tuple[tuple[str, str], ...] = field(default_factory=tuple)

    def __init__(
        self,
        activity_id: Optional[str] = None,
        *,
        id: Optional[str] = None,
        task_type: Optional[Union[str, Iterable[str]]] = None,
        task_types: Optional[Iterable[Union[str, Any]]] = None,
        inputs: Optional[Iterable[Any]] = None,
        input_refs: Optional[Iterable[Any]] = None,
        outputs: Optional[Iterable[Any]] = None,
        output_refs: Optional[Iterable[Any]] = None,
        started_at: Optional[datetime] = None,
        finished_at: Optional[datetime] = None,
        description: Optional[str] = None,
        properties: Optional[Union[Mapping[str, Any], Iterable[tuple[str, Any]]]] = None,
    ) -> None:
        object.__setattr__(self, 'activity_id', activity_id or id or '')
        raw_types: Iterable[Any]
        if task_types is not None:
            raw_types = task_types
        elif task_type is None:
            raw_types = ()
        elif isinstance(task_type, str):
            raw_types = (task_type,)
        else:
            raw_types = task_type
        object.__setattr__(self, 'task_types', tuple(
            _enum_value(value).strip().lower() for value in raw_types if value is not None
        ))
        object.__setattr__(self, 'input_refs', tuple(_ref_value(value) for value in (input_refs or inputs or ())))
        object.__setattr__(self, 'output_refs', tuple(_ref_value(value) for value in (output_refs or outputs or ())))
        object.__setattr__(self, 'started_at', started_at)
        object.__setattr__(self, 'finished_at', finished_at)
        object.__setattr__(self, 'description', description)
        if properties is None:
            pairs: Iterable[tuple[str, str]] = ()
        elif isinstance(properties, Mapping):
            pairs = ((str(key), str(value)) for key, value in properties.items())
        else:
            pairs = ((str(pair[0]), str(pair[1])) for pair in properties)
        object.__setattr__(self, 'properties', tuple(sorted(pairs)))

    @property
    def id(self) -> str:
        return self.activity_id

    @property
    def task_type(self) -> Optional[str]:
        return self.task_types[0] if self.task_types else None

    @property
    def is_build(self) -> bool:
        return 'build' in self.task_types

    @property
    def is_merge(self) -> bool:
        return 'merge' in self.task_types

    @property
    def is_explicit(self) -> bool:
        return self.is_build and bool(self.input_refs) and bool(self.output_refs)

    def to_dict(self) -> dict[str, Any]:
        return {
            'id': self.activity_id,
            'taskTypes': list(self.task_types),
            'inputs': list(self.input_refs),
            'outputs': list(self.output_refs),
            'startedAt': _iso(self.started_at),
            'finishedAt': _iso(self.finished_at),
            'description': self.description,
            'properties': [list(pair) for pair in self.properties],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> 'BuildActivity':
        raw_task_types = data.get('taskTypes') or data.get('task_types') or data.get('task_type') or ()
        if isinstance(raw_task_types, str):
            raw_task_types = (raw_task_types,)
        return cls(
            activity_id=str(data.get('id') or data.get('activity_id') or data.get('bom-ref') or ''),
            task_types=raw_task_types,
            input_refs=_refs_from_io(data.get('inputs') or data.get('input_refs') or ()),
            output_refs=_refs_from_io(data.get('outputs') or data.get('output_refs') or ()),
            started_at=_parse_datetime(data.get('startedAt') or data.get('started_at')),
            finished_at=_parse_datetime(data.get('finishedAt') or data.get('finished_at')),
            description=data.get('description'),
            properties=data.get('properties') or (),
        )

    @classmethod
    def from_document(cls, document: Any) -> tuple['BuildActivity', ...]:  # noqa: C901
        """Extract explicit build activities from a BOM document or formulation.

        ``document`` may be the decoded JSON of a BOM, the ``formulation``
        array itself, a single formula, or an iterable of activities.
        References are collected from task/workflow inputs and outputs.  The
        extraction is intentionally permissive about unknown fields because it
        only needs enough information to verify lineage transitions.
        """
        if document is None:
            return ()
        formulas: list[Mapping[str, Any]]
        if isinstance(document, Mapping):
            if 'formulation' in document:
                return cls.from_document(document['formulation'])
            if 'activities' in document:
                return tuple(cls.from_dict(item) for item in document['activities'])
            if 'workflows' in document or 'formulas' in document:
                formulas = [document]
            elif 'taskTypes' in document or 'task_type' in document:
                return (cls._from_workflow_or_task(document, 'activity'),)
            else:
                formulas = [document]
        elif isinstance(document, Sequence) and not isinstance(document, (str, bytes, bytearray)):
            values = list(document)
            if not values:
                return ()
            if all(isinstance(value, Mapping)
                   and ('taskTypes' in value or 'taskType' in value or 'task_type' in value)
                   for value in values):
                return tuple(cls._from_workflow_or_task(value, f'activity-{index}')
                             for index, value in enumerate(values))
            formulas = values
        else:
            return ()
        activities: list[BuildActivity] = []
        for formula in formulas:
            if not isinstance(formula, Mapping):
                continue
            for workflow in formula.get('workflows') or ():
                if not isinstance(workflow, Mapping):
                    continue
                activities.append(cls._from_workflow_or_task(workflow, 'workflow'))
                for task in workflow.get('tasks') or ():
                    if isinstance(task, Mapping):
                        activities.append(cls._from_workflow_or_task(task, 'task'))
        return tuple(activity for activity in activities if activity.activity_id)

    @classmethod
    def from_formulation(cls, document: Any) -> tuple['BuildActivity', ...]:
        """Alias for :meth:`from_document` for formulation-focused callers."""
        return cls.from_document(document)

    @classmethod
    def _from_workflow_or_task(cls, data: Mapping[str, Any], fallback_id: str) -> 'BuildActivity':
        activity_id = str(data.get('bom-ref') or data.get('uid') or data.get('name') or fallback_id)
        raw_types = data.get('taskTypes') or data.get('task_type') or data.get('taskType') or ()
        if isinstance(raw_types, str):
            raw_types = (raw_types,)
        return cls(
            activity_id=activity_id,
            task_types=raw_types,
            input_refs=_refs_from_io(data.get('inputs')),
            output_refs=_refs_from_io(data.get('outputs')),
            started_at=_parse_datetime(data.get('timeStarted') or data.get('startedAt')),
            finished_at=_parse_datetime(data.get('timeEnded') or data.get('finishedAt')),
            description=data.get('description'),
            properties=data.get('properties') or (),
        )

    def __repr__(self) -> str:
        return f'<BuildActivity id={self.activity_id!r} tasks={self.task_types!r}>'


def _ref_value(value: Any) -> str:
    if isinstance(value, Component):
        return value.bom_ref.value or ComponentIdentity.from_component(value).key
    if isinstance(value, ComponentIdentity):
        return value.key
    return str(value)


def _refs_from_io(values: Any) -> tuple[str, ...]:
    refs: list[str] = []
    if values is None:
        return ()
    if not isinstance(values, Iterable) or isinstance(values, (str, bytes, bytearray, Mapping)):
        values = (values,)
    for value in values:
        if not isinstance(value, Mapping):
            refs.append(_ref_value(value))
            continue
        for key in ('resource', 'source', 'target'):
            nested = value.get(key)
            if isinstance(nested, Mapping) and nested.get('ref'):
                refs.append(str(nested['ref']))
        if value.get('ref'):
            refs.append(str(value['ref']))
    return tuple(dict.fromkeys(refs))


def _coerce_activity(activity: Union[BuildActivity, Mapping[str, Any]]) -> BuildActivity:
    if isinstance(activity, BuildActivity):
        return activity
    if isinstance(activity, Mapping):
        return BuildActivity.from_dict(activity)
    raise TypeError(f'expected a BuildActivity or activity mapping, got {type(activity)!r}')


@dataclass(frozen=True)
class TransitionClaim:
    """A claimed component transition and whether it is backed by build evidence."""

    kind: TransitionKind
    input_keys: tuple[str, ...]
    output_keys: tuple[str, ...]
    input_refs: tuple[str, ...] = field(default_factory=tuple)
    output_refs: tuple[str, ...] = field(default_factory=tuple)
    source: str = 'activity'
    verified: bool = False
    activity_id: Optional[str] = None
    reason: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            'kind': self.kind.value,
            'inputs': list(self.input_keys),
            'outputs': list(self.output_keys),
            'inputRefs': list(self.input_refs),
            'outputRefs': list(self.output_refs),
            'source': self.source,
            'verified': self.verified,
            'activityId': self.activity_id,
            'reason': self.reason,
        }


LineageTransition = TransitionClaim


@dataclass(frozen=True)
class AdmissionRecord:
    """An immutable admission-ledger entry."""

    identity: ComponentIdentity
    decision: AdmissionDecision
    recorded_at: datetime = field(default_factory=_utcnow)
    sequence: int = 0
    bom_ref: Optional[str] = None
    reviewer: Optional[str] = None
    reason: Optional[str] = None
    bom_serial_number: Optional[str] = None
    bom_version: Optional[int] = None
    transition: Optional[TransitionClaim] = None
    properties: tuple[tuple[str, str], ...] = field(default_factory=tuple)

    @property
    def component(self) -> ComponentIdentity:
        return self.identity

    @property
    def key(self) -> str:
        return self.identity.key

    @property
    def component_ref(self) -> Optional[str]:
        return self.bom_ref

    @property
    def ref(self) -> Optional[str]:
        return self.bom_ref

    @property
    def is_admitted(self) -> bool:
        return self.decision is AdmissionDecision.ADMITTED

    @property
    def admitted(self) -> bool:
        return self.is_admitted

    @property
    def timestamp(self) -> datetime:
        return self.recorded_at

    @property
    def approver(self) -> Optional[str]:
        return self.reviewer

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            'sequence': self.sequence,
            'identity': self.identity.to_dict(),
            'decision': self.decision.value,
            'recordedAt': self.recorded_at.isoformat(),
        }
        for name, value in (
            ('bomRef', self.bom_ref),
            ('reviewer', self.reviewer),
            ('reason', self.reason),
            ('bomSerialNumber', self.bom_serial_number),
            ('bomVersion', self.bom_version),
        ):
            if value is not None:
                result[name] = value
        if self.transition is not None:
            result['transition'] = self.transition.to_dict()
        if self.properties:
            result['properties'] = [list(pair) for pair in self.properties]
        return result

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> 'AdmissionRecord':
        transition_data = data.get('transition')
        transition = None
        if isinstance(transition_data, Mapping):
            transition = TransitionClaim(
                kind=TransitionKind(transition_data.get('kind', TransitionKind.INVALID.value)),
                input_keys=tuple(transition_data.get('inputs', ())),
                output_keys=tuple(transition_data.get('outputs', ())),
                input_refs=tuple(transition_data.get('inputRefs', ())),
                output_refs=tuple(transition_data.get('outputRefs', ())),
                source=str(transition_data.get('source', 'activity')),
                verified=bool(transition_data.get('verified', False)),
                activity_id=transition_data.get('activityId'),
                reason=transition_data.get('reason'),
            )
        return cls(
            identity=ComponentIdentity.from_dict(data['identity']),
            decision=AdmissionDecision(data['decision']),
            recorded_at=_parse_datetime(data.get('recordedAt')) or _utcnow(),
            sequence=int(data.get('sequence', 0)),
            bom_ref=data.get('bomRef'),
            reviewer=data.get('reviewer'),
            reason=data.get('reason'),
            bom_serial_number=data.get('bomSerialNumber'),
            bom_version=data.get('bomVersion'),
            transition=transition,
            properties=tuple((str(pair[0]), str(pair[1])) for pair in data.get('properties', ())),
        )


def _record_identity(component: ComponentLike) -> tuple[ComponentIdentity, Optional[str]]:
    if isinstance(component, Component):
        return ComponentIdentity.from_component(component), _component_ref(component)
    if isinstance(component, ComponentIdentity):
        return component, None
    if isinstance(component, Mapping):
        identity = ComponentIdentity.from_dict(component)
        return identity, component.get('bomRef') or component.get('bom_ref')
    value = str(component)
    return ComponentIdentity.from_key(value), value


class AdmissionLedger:
    """Append-only, JSON-persistable ledger of component admissions."""

    FORMAT_VERSION = 1

    def __init__(
        self,
        records: Union[Iterable[AdmissionRecord], str, os.PathLike[str]] = (),
    ) -> None:
        normalized: Iterable[AdmissionRecord]
        if isinstance(records, (str, os.PathLike)):
            with open(records, encoding='utf-8') as ledger_file:
                data = json.load(ledger_file)
            if not isinstance(data, Mapping):
                raise ValueError('admission ledger must be a JSON object')
            normalized = (AdmissionRecord.from_dict(record) for record in data.get('records', ()))
        else:
            normalized = records
        self._records: list[AdmissionRecord] = sorted(normalized, key=lambda record: record.sequence)
        highest = max((record.sequence for record in self._records), default=0)
        self._next_sequence = highest + 1

    @property
    def records(self) -> tuple[AdmissionRecord, ...]:
        return tuple(self._records)

    @property
    def entries(self) -> tuple[AdmissionRecord, ...]:
        """Alias for :attr:`records`, useful for audit-oriented callers."""
        return self.records

    def __len__(self) -> int:
        return len(self._records)

    def __iter__(self) -> Iterator[AdmissionRecord]:
        return iter(self._records)

    def record(
        self,
        component: ComponentLike,
        decision: Union[AdmissionDecision, str] = AdmissionDecision.ADMITTED,
        *,
        bom_ref: Optional[str] = None,
        reviewer: Optional[str] = None,
        reason: Optional[str] = None,
        recorded_at: Optional[datetime] = None,
        bom_serial_number: Optional[str] = None,
        bom_version: Optional[int] = None,
        transition: Optional[TransitionClaim] = None,
        properties: Optional[Union[Mapping[str, Any], Iterable[tuple[str, Any]]]] = None,
        actor: Optional[str] = None,
        approver: Optional[str] = None,
        approved_by: Optional[str] = None,
        admitted_by: Optional[str] = None,
        note: Optional[str] = None,
        comment: Optional[str] = None,
        timestamp: Optional[datetime] = None,
        decided_at: Optional[datetime] = None,
        decision_at: Optional[datetime] = None,
        **extra: Any,
    ) -> AdmissionRecord:
        identity, inferred_ref = _record_identity(component)
        if properties is None:
            pairs: Iterable[tuple[str, str]] = ()
        elif isinstance(properties, Mapping):
            pairs = ((str(key), str(value)) for key, value in properties.items())
        else:
            pairs = ((str(pair[0]), str(pair[1])) for pair in properties)
        all_pairs = list(pairs)
        all_pairs.extend((str(name), str(value)) for name, value in extra.items())
        record = AdmissionRecord(
            identity=identity,
            decision=_as_decision(decision),
            recorded_at=recorded_at or timestamp or decided_at or decision_at or _utcnow(),
            sequence=self._next_sequence,
            bom_ref=bom_ref or inferred_ref,
            reviewer=reviewer or actor or approver or approved_by or admitted_by,
            reason=reason or note or comment,
            bom_serial_number=bom_serial_number,
            bom_version=bom_version,
            transition=transition,
            properties=tuple(sorted(all_pairs)),
        )
        self._records.append(record)
        self._next_sequence += 1
        return record

    def admit(self, component: ComponentLike, **kwargs: Any) -> AdmissionRecord:
        return self.record(component, AdmissionDecision.ADMITTED, **kwargs)

    def reject(self, component: ComponentLike, **kwargs: Any) -> AdmissionRecord:
        return self.record(component, AdmissionDecision.REJECTED, **kwargs)

    def mark_review(self, component: ComponentLike, **kwargs: Any) -> AdmissionRecord:
        return self.record(component, AdmissionDecision.REVIEW_REQUIRED, **kwargs)

    def record_bom(
        self,
        bom: Bom,
        decision: Union[AdmissionDecision, str] = AdmissionDecision.ADMITTED,
        **kwargs: Any,
    ) -> tuple[AdmissionRecord, ...]:
        """Append a record for every component in a BOM."""
        return tuple(self.record(component, decision, **kwargs) for component in _all_components(bom))

    def admit_bom(self, bom: Bom, **kwargs: Any) -> tuple[AdmissionRecord, ...]:
        return self.record_bom(bom, AdmissionDecision.ADMITTED, **kwargs)

    @classmethod
    def from_bom(
        cls,
        bom: Bom,
        decision: Union[AdmissionDecision, str] = AdmissionDecision.ADMITTED,
        **kwargs: Any,
    ) -> 'AdmissionLedger':
        ledger = cls()
        ledger.record_bom(bom, decision, **kwargs)
        return ledger

    def _matches(self, record: AdmissionRecord, component: ComponentLike) -> bool:
        identity, reference = _record_identity(component)
        return (
            record.identity.key == identity.key
            or (reference is not None and record.bom_ref == reference)
            or (identity.key_override is not None and record.bom_ref == identity.key_override)
        )

    def query(
        self,
        component: Optional[ComponentLike] = None,
        *,
        decision: Optional[Union[AdmissionDecision, str]] = None,
        since: Optional[datetime] = None,
        until: Optional[datetime] = None,
    ) -> tuple[AdmissionRecord, ...]:
        expected = None if decision is None else _as_decision(decision)
        records = self._records
        if component is not None:
            records = [record for record in records if self._matches(record, component)]
        if expected is not None:
            records = [record for record in records if record.decision is expected]
        if since is not None:
            records = [record for record in records if record.recorded_at >= since]
        if until is not None:
            records = [record for record in records if record.recorded_at <= until]
        return tuple(records)

    def history(self, component: ComponentLike) -> tuple[AdmissionRecord, ...]:
        return self.query(component)

    def get_history(self, component: ComponentLike) -> tuple[AdmissionRecord, ...]:
        return self.history(component)

    def find(self, component: Optional[ComponentLike] = None, **kwargs: Any) -> tuple[AdmissionRecord, ...]:
        return self.query(component, **kwargs)

    def latest(self, component: ComponentLike) -> Optional[AdmissionRecord]:
        matches = self.query(component)
        return matches[-1] if matches else None

    def get_latest(self, component: ComponentLike) -> Optional[AdmissionRecord]:
        return self.latest(component)

    def is_admitted(self, component: ComponentLike) -> bool:
        latest = self.latest(component)
        return latest is not None and latest.is_admitted

    def recompute(
        self,
        previous_bom: Bom,
        current_bom: Bom,
        *,
        activities: Iterable[BuildActivity] = (),
        commit: bool = False,
    ) -> 'LineageReport':
        """Recompute a lineage report without mutating history by default."""
        report = LineageReconciler(ledger=self, activities=activities).reconcile(previous_bom, current_bom)
        if commit:
            self.commit_report(report)
        return report

    def to_dict(self) -> dict[str, Any]:
        return {
            'formatVersion': self.FORMAT_VERSION,
            'records': [record.to_dict() for record in self._records],
        }

    def to_json(self, *, indent: Optional[int] = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> 'AdmissionLedger':
        return cls(AdmissionRecord.from_dict(record) for record in data.get('records', ()))

    @classmethod
    def from_json(cls, data: Union[str, bytes, Mapping[str, Any]]) -> 'AdmissionLedger':
        if isinstance(data, Mapping):
            return cls.from_dict(data)
        decoded = json.loads(data)
        if not isinstance(decoded, Mapping):
            raise ValueError('admission ledger must be a JSON object')
        return cls.from_dict(decoded)

    @classmethod
    def load(cls, path: Union[str, os.PathLike[str]]) -> 'AdmissionLedger':
        with open(path, encoding='utf-8') as ledger_file:
            data = json.load(ledger_file)
        if not isinstance(data, Mapping):
            raise ValueError('admission ledger must be a JSON object')
        return cls.from_dict(data)

    def save(self, path: Union[str, os.PathLike[str]]) -> None:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        handle = tempfile.NamedTemporaryFile(
            'w', encoding='utf-8', dir=str(target.parent), prefix=f'.{target.name}.',
            suffix='.tmp', delete=False,
        )
        try:
            with handle:
                json.dump(self.to_dict(), handle, indent=2, sort_keys=True)
                handle.write('\n')
            os.replace(handle.name, target)
        except BaseException:
            try:
                os.unlink(handle.name)
            except OSError:  # nosec B110 - best-effort cleanup of the temporary file
                pass
            raise

    def commit_report(
        self,
        report: 'LineageReport',
        *,
        reviewer: Optional[str] = None,
        bom_version: Optional[int] = None,
    ) -> 'AdmissionLedger':
        """Append one audit record for every inherited/reviewed component.

        The operation is idempotent for a given BOM serial number and report,
        and never removes or edits an older record.
        """
        for decision in report.inherited:
            self._append_report_record(
                report=report,
                identity=decision.identity,
                bom_ref=decision.bom_ref,
                admission=AdmissionDecision.ADMITTED,
                reason=f'lineage carry-over: {decision.reason}',
                reviewer=reviewer,
                bom_version=bom_version,
                transition=decision.transition,
            )
        for item in report.review_required:
            self._append_report_record(
                report=report,
                identity=item.identity,
                bom_ref=item.bom_ref,
                admission=AdmissionDecision.REVIEW_REQUIRED,
                reason=f'{item.reason.value}: {item.detail}',
                reviewer=reviewer,
                bom_version=bom_version,
                transition=item.transition,
            )
        return self

    def _append_report_record(
        self,
        *,
        report: 'LineageReport',
        identity: ComponentIdentity,
        bom_ref: Optional[str],
        admission: AdmissionDecision,
        reason: str,
        reviewer: Optional[str],
        bom_version: Optional[int],
        transition: Optional[TransitionClaim],
    ) -> None:
        serial = report.current_serial_number
        for record in self._records:
            if (
                record.identity.key == identity.key
                and record.bom_serial_number == serial
                and record.decision is admission
                and record.reason == reason
            ):
                return
        self.record(
            identity,
            admission,
            bom_ref=bom_ref,
            reviewer=reviewer,
            reason=reason,
            bom_serial_number=serial,
            bom_version=bom_version,
            transition=transition,
        )

    def __repr__(self) -> str:
        return f'<AdmissionLedger records={len(self._records)}>'


LineageLedger = AdmissionLedger
Admission = AdmissionRecord


@dataclass(frozen=True)
class ReviewItem:
    """A single component that must be reviewed again."""

    identity: ComponentIdentity
    bom_ref: Optional[str]
    reason: ReviewReason
    detail: str
    previous: Optional[ComponentIdentity] = None
    transition: Optional[TransitionClaim] = None

    @property
    def component_ref(self) -> Optional[str]:
        return self.bom_ref

    @property
    def ref(self) -> Optional[str]:
        return self.bom_ref

    @property
    def key(self) -> str:
        return self.identity.key

    @property
    def name(self) -> str:
        return self.identity.display_name

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            'identity': self.identity.to_dict(),
            'bomRef': self.bom_ref,
            'reason': self.reason.value,
            'detail': self.detail,
        }
        if self.previous is not None:
            result['previous'] = self.previous.to_dict()
        if self.transition is not None:
            result['transition'] = self.transition.to_dict()
        return result


@dataclass(frozen=True)
class InheritanceDecision:
    """A component that inherited a historical admission."""

    identity: ComponentIdentity
    bom_ref: Optional[str]
    reason: str
    sources: tuple[ComponentIdentity, ...] = field(default_factory=tuple)
    transition: Optional[TransitionClaim] = None
    admission: Optional[AdmissionRecord] = None

    @property
    def component_ref(self) -> Optional[str]:
        return self.bom_ref

    @property
    def ref(self) -> Optional[str]:
        return self.bom_ref

    @property
    def key(self) -> str:
        return self.identity.key

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            'identity': self.identity.to_dict(),
            'bomRef': self.bom_ref,
            'reason': self.reason,
            'sources': [source.to_dict() for source in self.sources],
        }
        if self.transition is not None:
            result['transition'] = self.transition.to_dict()
        if self.admission is not None:
            result['admission'] = self.admission.to_dict()
        return result


@dataclass(frozen=True)
class LineageReport:
    """Result of an offline lineage reconciliation."""

    previous_serial_number: Optional[str]
    current_serial_number: Optional[str]
    inherited: tuple[InheritanceDecision, ...]
    review_required: tuple[ReviewItem, ...]
    transitions: tuple[TransitionClaim, ...]
    generated_at: datetime = field(default_factory=_utcnow)
    removed: tuple[ComponentIdentity, ...] = field(default_factory=tuple)

    @property
    def needs_review(self) -> tuple[ReviewItem, ...]:
        return self.review_required

    @property
    def review(self) -> tuple[ReviewItem, ...]:
        return self.review_required

    @property
    def components_requiring_review(self) -> tuple[ReviewItem, ...]:
        return self.review_required

    @property
    def new_components(self) -> tuple[ReviewItem, ...]:
        return self.review_required

    @property
    def review_component_refs(self) -> tuple[str, ...]:
        return tuple(item.bom_ref or item.key for item in self.review_required)

    @property
    def review_refs(self) -> tuple[str, ...]:
        return self.review_component_refs

    @property
    def review_required_refs(self) -> tuple[str, ...]:
        return self.review_component_refs

    @property
    def review_keys(self) -> tuple[str, ...]:
        return tuple(item.key for item in self.review_required)

    @property
    def inherited_refs(self) -> tuple[str, ...]:
        return tuple(item.bom_ref or item.key for item in self.inherited)

    @property
    def is_clean(self) -> bool:
        return not self.review_required

    def to_dict(self) -> dict[str, Any]:
        return {
            'previousSerialNumber': self.previous_serial_number,
            'currentSerialNumber': self.current_serial_number,
            'generatedAt': self.generated_at.isoformat(),
            'inherited': [item.to_dict() for item in self.inherited],
            'reviewRequired': [item.to_dict() for item in self.review_required],
            'transitions': [item.to_dict() for item in self.transitions],
            'removed': [item.to_dict() for item in self.removed],
        }

    def to_json(self, *, indent: Optional[int] = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True)

    def format(self) -> str:
        lines = [
            f'lineage: {len(self.inherited)} inherited, '
            f'{len(self.review_required)} review required, {len(self.transitions)} transition claim(s)'
        ]
        for item in self.review_required:
            reference = item.bom_ref or item.key
            lines.append(f'REVIEW {reference} [{item.reason.value}] {item.detail}')
        return '\n'.join(lines)

    def __str__(self) -> str:
        return self.format()


LineageResult = LineageReport


class LineageReconciler:
    """Offline reconciliation of a previous BOM against a current BOM."""

    def __init__(
        self,
        ledger: Optional[AdmissionLedger] = None,
        activities: Iterable[Union[BuildActivity, Mapping[str, Any]]] = (),
        *,
        allow_pedigree_claims: bool = True,
    ) -> None:
        self.ledger = ledger or AdmissionLedger()
        self.activities = tuple(_coerce_activity(activity) for activity in activities)
        self.allow_pedigree_claims = allow_pedigree_claims

    def reconcile(  # noqa: C901
        self,
        previous_bom: Union[Bom, Mapping[str, Any], str, os.PathLike[str]],
        current_bom: Union[Bom, Mapping[str, Any], str, os.PathLike[str]],
        *,
        activities: Optional[Iterable[Union[BuildActivity, Mapping[str, Any]]]] = None,
        ledger: Optional[AdmissionLedger] = None,
    ) -> LineageReport:
        active_ledger = ledger or self.ledger
        document_activities: tuple[BuildActivity, ...] = ()
        if not isinstance(current_bom, Bom) and isinstance(current_bom, Mapping):
            document_activities = BuildActivity.from_document(current_bom)
        elif isinstance(current_bom, (str, os.PathLike)) and Path(current_bom).suffix.lower() == '.json':
            with open(current_bom, encoding='utf-8') as current_file:
                document_activities = BuildActivity.from_document(json.load(current_file))
        previous_model = _coerce_bom(previous_bom)
        current_model = _coerce_bom(current_bom)
        active_activities = tuple(dict.fromkeys(
            tuple(_coerce_activity(activity)
                  for activity in (self.activities if activities is None else activities))
            + document_activities
        ))

        previous_components = {ComponentIdentity.from_component(component).key: component
                               for component in _all_components(previous_model)}
        current_components = {ComponentIdentity.from_component(component).key: component
                              for component in _all_components(current_model)}
        if len(previous_components) != sum(1 for _ in _all_components(previous_model)):
            # Duplicate identities are not safe to reconcile implicitly.
            duplicate_keys = self._duplicate_keys(previous_model)
            report = self._reconcile_with_ambiguous_previous(
                previous_model, current_model, active_ledger, active_activities, duplicate_keys)
            return report

        previous_by_ref: dict[str, Component] = {
            ref: component
            for component in previous_components.values()
            if (ref := _component_ref(component)) is not None
        }
        current_by_ref: dict[str, Component] = {
            ref: component
            for component in current_components.values()
            if (ref := _component_ref(component)) is not None
        }

        activity_claims: tuple[TransitionClaim, ...] = tuple(
            claim for activity in active_activities
            if (claim := self._claim_from_activity(activity, previous_by_ref, previous_components,
                                                   current_by_ref, current_components)) is not None
        )
        pedigree_claims = tuple(
            self._pedigree_claims(previous_by_ref, previous_components, current_by_ref, current_components)
        ) if self.allow_pedigree_claims else ()
        claims = self._merge_claims(activity_claims, pedigree_claims)

        claims_by_output: dict[str, list[TransitionClaim]] = defaultdict(list)
        for claim in claims:
            for key in claim.output_keys:
                claims_by_output[key].append(claim)

        inherited: list[InheritanceDecision] = []
        review: list[ReviewItem] = []

        for key, component in current_components.items():
            identity = ComponentIdentity.from_component(component)
            bom_ref = _component_ref(component)
            previous = previous_components.get(key)
            if previous is not None:
                latest = active_ledger.latest(identity)
                if latest is None:
                    review.append(ReviewItem(
                        identity, bom_ref, ReviewReason.PREVIOUS_NOT_ADMITTED,
                        'component existed before but has no admission record',
                        previous=ComponentIdentity.from_component(previous),
                    ))
                elif latest.decision is AdmissionDecision.ADMITTED:
                    inherited.append(InheritanceDecision(
                        identity, bom_ref, 'same identity', admission=latest,
                    ))
                elif latest.decision is AdmissionDecision.REJECTED:
                    review.append(ReviewItem(
                        identity, bom_ref, ReviewReason.PREVIOUSLY_REJECTED,
                        f'previous admission record rejected the component ({latest.reason or "no reason"})',
                        previous=ComponentIdentity.from_component(previous),
                    ))
                else:
                    review.append(ReviewItem(
                        identity, bom_ref, ReviewReason.PREVIOUS_NOT_ADMITTED,
                        f'previous admission record requires review ({latest.reason or "no reason"})',
                        previous=ComponentIdentity.from_component(previous),
                    ))
                continue

            component_claims = claims_by_output.get(key, [])
            verified_claim = next((claim for claim in component_claims if claim.verified), None)
            if verified_claim is not None:
                missing = self._unadmitted_inputs(verified_claim, previous_components, active_ledger)
                sources = tuple(ComponentIdentity.from_component(previous_components[input_key])
                                for input_key in verified_claim.input_keys if input_key in previous_components)
                if not missing:
                    inherited.append(InheritanceDecision(
                        identity, bom_ref, f'{verified_claim.kind.value} backed by build activity',
                        sources=sources, transition=verified_claim,
                        admission=active_ledger.latest(identity),
                    ))
                else:
                    review.append(ReviewItem(
                        identity, bom_ref, ReviewReason.PREVIOUS_NOT_ADMITTED,
                        f'{verified_claim.kind.value} input(s) without admission: {", ".join(missing)}',
                        transition=verified_claim,
                    ))
                continue

            unverified_claim = next((claim for claim in component_claims if not claim.verified), None)
            if unverified_claim is not None:
                detail = unverified_claim.reason or 'transition has no explicit build activity'
                reason = (
                    ReviewReason.REPLACEMENT_NOT_ALLOWED
                    if unverified_claim.kind is TransitionKind.REPLACE
                    else ReviewReason.UNVERIFIED_TRANSITION
                )
                review.append(ReviewItem(identity, bom_ref, reason, detail, transition=unverified_claim))
                continue

            same_coordinate = self._same_coordinate_previous(identity, previous_components)
            if same_coordinate is not None:
                review.append(ReviewItem(
                    identity, bom_ref, ReviewReason.SOURCE_CHANGED,
                    'same name/version coordinates but a different source identity',
                    previous=same_coordinate,
                ))
                continue

            review.append(ReviewItem(
                identity, bom_ref, ReviewReason.NEW_COMPONENT,
                'component did not exist in the previously admitted BOM',
            ))

        claimed_inputs = {key for claim in claims for key in claim.input_keys}
        removed = tuple(
            identity for key, identity in self._identities(previous_components).items()
            if key not in current_components and key not in claimed_inputs
        )
        return LineageReport(
            previous_serial_number=str(previous_model.serial_number),
            current_serial_number=str(current_model.serial_number),
            inherited=tuple(inherited),
            review_required=tuple(review),
            transitions=claims,
            removed=removed,
        )

    def verify(self, previous_bom: Bom, current_bom: Bom, **kwargs: Any) -> LineageReport:
        return self.reconcile(previous_bom, current_bom, **kwargs)

    def check(self, previous_bom: Bom, current_bom: Bom, **kwargs: Any) -> LineageReport:
        return self.reconcile(previous_bom, current_bom, **kwargs)

    def _reconcile_with_ambiguous_previous(
        self,
        previous_bom: Bom,
        current_bom: Bom,
        ledger: AdmissionLedger,
        activities: Iterable[BuildActivity],
        duplicate_keys: set[str],
    ) -> LineageReport:
        inherited: list[InheritanceDecision] = []
        review: list[ReviewItem] = []
        previous_identities = self._identities(previous_bom)
        for component in _all_components(current_bom):
            identity = ComponentIdentity.from_component(component)
            bom_ref = _component_ref(component)
            if identity.key in duplicate_keys:
                review.append(ReviewItem(
                    identity, bom_ref, ReviewReason.AMBIGUOUS_COMPONENT,
                    'multiple previous components share this identity; refusing implicit inheritance',
                ))
            else:
                latest = ledger.latest(identity)
                if latest is not None and latest.decision is AdmissionDecision.ADMITTED:
                    inherited.append(InheritanceDecision(identity, bom_ref, 'same identity', admission=latest))
                else:
                    review.append(ReviewItem(
                        identity, bom_ref, ReviewReason.NEW_COMPONENT,
                        'component could not be matched safely against an ambiguous previous BOM',
                    ))
        return LineageReport(
            previous_serial_number=str(previous_bom.serial_number),
            current_serial_number=str(current_bom.serial_number),
            inherited=tuple(inherited),
            review_required=tuple(review),
            transitions=(),
            removed=tuple(previous_identities.values()),
        )

    @staticmethod
    def _identities(components: Mapping[str, Component]) -> dict[str, ComponentIdentity]:
        return {key: ComponentIdentity.from_component(component) for key, component in components.items()}

    @staticmethod
    def _duplicate_keys(bom: Bom) -> set[str]:
        seen: set[str] = set()
        duplicates: set[str] = set()
        for component in _all_components(bom):
            key = ComponentIdentity.from_component(component).key
            if key in seen:
                duplicates.add(key)
            seen.add(key)
        return duplicates

    @staticmethod
    def _same_coordinate_previous(
        identity: ComponentIdentity,
        previous_components: Mapping[str, Component],
    ) -> Optional[ComponentIdentity]:
        for previous in previous_components.values():
            previous_identity = ComponentIdentity.from_component(previous)
            if identity.same_name(previous_identity):
                return previous_identity
        return None

    def _claim_from_activity(  # noqa: C901
        self,
        activity: BuildActivity,
        previous_by_ref: Mapping[str, Component],
        previous_by_key: Mapping[str, Component],
        current_by_ref: Mapping[str, Component],
        current_by_key: Mapping[str, Component],
    ) -> Optional[TransitionClaim]:
        unresolved: list[str] = []
        input_components: list[Component] = [
            component for ref in activity.input_refs
            if (component := self._resolve(ref, previous_by_ref, previous_by_key)) is not None
        ]
        output_components: list[Component] = [
            component for ref in activity.output_refs
            if (component := self._resolve(ref, current_by_ref, current_by_key)) is not None
        ]
        for ref in activity.input_refs:
            if self._resolve(ref, previous_by_ref, previous_by_key) is None:
                unresolved.append(f'input:{ref}')
        for ref in activity.output_refs:
            if self._resolve(ref, current_by_ref, current_by_key) is None:
                unresolved.append(f'output:{ref}')
        if not output_components:
            return None

        input_keys = tuple(dict.fromkeys(
            ComponentIdentity.from_component(component).key for component in input_components
        ))
        output_keys = tuple(dict.fromkeys(
            ComponentIdentity.from_component(component).key for component in output_components
        ))
        if len(input_keys) == 1 and len(output_keys) > 1:
            kind = TransitionKind.SPLIT
        elif len(input_keys) > 1 and len(output_keys) == 1:
            kind = TransitionKind.MERGE
        elif len(input_keys) == 1 and len(output_keys) == 1:
            kind = TransitionKind.REPLACE
        else:
            kind = TransitionKind.INVALID

        reasons: list[str] = []
        if not activity.is_build:
            reasons.append(
                'explicit build task type required '
                f'(got: {", ".join(activity.task_types) or "none"})'
            )
        if unresolved:
            reasons.append('unresolved activity references: ' + ', '.join(unresolved))
        if kind is TransitionKind.INVALID:
            reasons.append('only one-to-many splits and many-to-one merges may transfer admissions')
        verified = activity.is_explicit and not unresolved and kind in (TransitionKind.SPLIT, TransitionKind.MERGE)
        if kind is TransitionKind.SPLIT or kind is TransitionKind.MERGE:
            reason = None if verified else (
                '; '.join(reasons) or 'transition is not backed by an explicit build activity'
            )
        else:
            reason = '; '.join(reasons) or 'one-to-one replacements cannot transfer an admission'
        return TransitionClaim(
            kind=kind,
            input_keys=input_keys,
            output_keys=output_keys,
            input_refs=activity.input_refs,
            output_refs=activity.output_refs,
            source='activity',
            verified=verified,
            activity_id=activity.activity_id,
            reason=reason,
        )

    @staticmethod
    def _resolve(
        reference: str,
        by_ref: Mapping[str, Component],
        by_key: Mapping[str, Component],
    ) -> Optional[Component]:
        if reference in by_ref:
            return by_ref[reference]
        if reference in by_key:
            return by_key[reference]
        identity = ComponentIdentity.from_key(reference)
        return by_key.get(identity.key)

    @staticmethod
    def _pedigree_claims(  # noqa: C901
        previous_by_ref: Mapping[str, Component],
        previous_by_key: Mapping[str, Component],
        current_by_ref: Mapping[str, Component],
        current_by_key: Mapping[str, Component],
    ) -> Iterator[TransitionClaim]:
        edges: dict[str, set[str]] = defaultdict(set)
        refs: dict[tuple[str, str], str] = {}
        for current_key, current in current_by_key.items():
            pedigree = current.pedigree
            if pedigree is None:
                continue
            for ancestor in pedigree.ancestors:
                previous = LineageReconciler._resolve(
                    _component_ref(ancestor) or ComponentIdentity.from_component(ancestor).key,
                    previous_by_ref, previous_by_key,
                )
                if previous is None:
                    continue
                previous_key = ComponentIdentity.from_component(previous).key
                edges[previous_key].add(current_key)
                refs[(previous_key, current_key)] = _component_ref(current) or current_key
        for previous_key, outputs in edges.items():
            if len(outputs) > 1:
                output_keys = tuple(sorted(outputs))
                yield TransitionClaim(
                    kind=TransitionKind.SPLIT,
                    input_keys=(previous_key,),
                    output_keys=output_keys,
                    output_refs=tuple(refs.get((previous_key, key), key) for key in output_keys),
                    source='pedigree',
                    verified=False,
                    reason='split claimed by pedigree but no explicit build activity was supplied',
                )
        inputs_by_output: dict[str, set[str]] = defaultdict(set)
        for previous_key, outputs in edges.items():
            for output_key in outputs:
                inputs_by_output[output_key].add(previous_key)
        for output_key, inputs in inputs_by_output.items():
            if len(inputs) > 1:
                input_keys = tuple(sorted(inputs))
                output_ref = next(
                    (_component_ref(component) for component in current_by_key.values()
                     if ComponentIdentity.from_component(component).key == output_key),
                    output_key,
                )
                yield TransitionClaim(
                    kind=TransitionKind.MERGE,
                    input_keys=input_keys,
                    output_keys=(output_key,),
                    output_refs=(output_ref,),
                    source='pedigree',
                    verified=False,
                    reason='merge claimed by pedigree but no explicit build activity was supplied',
                )

    @staticmethod
    def _merge_claims(
        activity_claims: tuple[TransitionClaim, ...],
        pedigree_claims: tuple[TransitionClaim, ...],
    ) -> tuple[TransitionClaim, ...]:
        claims: list[TransitionClaim] = list(activity_claims)
        for pedigree_claim in pedigree_claims:
            covered = any(
                claim.verified
                and claim.kind is pedigree_claim.kind
                and claim.input_keys == pedigree_claim.input_keys
                and set(pedigree_claim.output_keys).issubset(claim.output_keys)
                for claim in activity_claims
            )
            if not covered:
                claims.append(pedigree_claim)
        # Keep the first claim per (kind, inputs, outputs); verified claims win.
        deduped: dict[tuple[str, tuple[str, ...], tuple[str, ...]], TransitionClaim] = {}
        for claim in claims:
            key = (claim.kind.value, claim.input_keys, claim.output_keys)
            current = deduped.get(key)
            if current is None or (claim.verified and not current.verified):
                deduped[key] = claim
        return tuple(deduped.values())

    @staticmethod
    def _unadmitted_inputs(
        claim: TransitionClaim,
        previous_components: Mapping[str, Component],
        ledger: AdmissionLedger,
    ) -> list[str]:
        missing: list[str] = []
        for input_key in claim.input_keys:
            previous = previous_components.get(input_key)
            if previous is None:
                missing.append(input_key)
                continue
            latest = ledger.latest(ComponentIdentity.from_component(previous))
            if latest is None or latest.decision is not AdmissionDecision.ADMITTED:
                missing.append(input_key)
        return missing


LineageVerifier = LineageReconciler
OfflineLineageChecker = LineageReconciler
OfflineLineageVerifier = LineageReconciler
LineageChecker = LineageReconciler


def reconcile(
    previous_bom: Union[Bom, Mapping[str, Any], str, os.PathLike[str]],
    current_bom: Union[Bom, Mapping[str, Any], str, os.PathLike[str]],
    *,
    ledger: Optional[AdmissionLedger] = None,
    activities: Iterable[BuildActivity] = (),
) -> LineageReport:
    """Convenience wrapper around :class:`LineageReconciler`."""
    return LineageReconciler(ledger=ledger, activities=activities).reconcile(previous_bom, current_bom)


def reconcile_lineage(
    previous_bom: Union[Bom, Mapping[str, Any], str, os.PathLike[str]],
    current_bom: Union[Bom, Mapping[str, Any], str, os.PathLike[str]],
    *,
    ledger: Optional[AdmissionLedger] = None,
    activities: Iterable[BuildActivity] = (),
) -> LineageReport:
    return reconcile(previous_bom, current_bom, ledger=ledger, activities=activities)


def reconcile_documents(
    previous_document: Mapping[str, Any],
    current_document: Mapping[str, Any],
    *,
    ledger: Optional[AdmissionLedger] = None,
    activities: Optional[Iterable[BuildActivity]] = None,
) -> LineageReport:
    """Reconcile decoded BOM documents, reading formulation from the current one."""
    return LineageReconciler(ledger=ledger, activities=activities or ()).reconcile(
        previous_document, current_document)


def verify_lineage(
    previous_bom: Union[Bom, Mapping[str, Any], str, os.PathLike[str]],
    current_bom: Union[Bom, Mapping[str, Any], str, os.PathLike[str]],
    *,
    ledger: Optional[AdmissionLedger] = None,
    activities: Iterable[BuildActivity] = (),
) -> LineageReport:
    return reconcile(previous_bom, current_bom, ledger=ledger, activities=activities)


def recompute_lineage(
    ledger: AdmissionLedger,
    previous_bom: Union[Bom, Mapping[str, Any], str, os.PathLike[str]],
    current_bom: Union[Bom, Mapping[str, Any], str, os.PathLike[str]],
    *,
    activities: Iterable[BuildActivity] = (),
    commit: bool = False,
) -> LineageReport:
    """Recompute a report without touching historical records by default."""
    report = LineageReconciler(ledger=ledger, activities=activities).reconcile(previous_bom, current_bom)
    if commit:
        ledger.commit_report(report)
    return report


def load_bom(path: Union[str, os.PathLike[str]]) -> Bom:
    """Load a JSON or XML BOM from disk without any network access."""
    source = Path(path)
    if source.suffix.lower() == '.xml':
        with source.open(encoding='utf-8') as bom_file:
            bom = Bom.from_xml(bom_file)
    else:
        with source.open(encoding='utf-8') as bom_file:
            bom = Bom.from_json(json.load(bom_file))
    if bom is None:
        raise ValueError(f'could not deserialize BOM: {path}')
    return bom


def reconcile_files(
    previous_path: Union[str, os.PathLike[str]],
    current_path: Union[str, os.PathLike[str]],
    *,
    ledger_path: Optional[Union[str, os.PathLike[str]]] = None,
    activities_path: Optional[Union[str, os.PathLike[str]]] = None,
    commit: bool = False,
) -> LineageReport:
    """Reconcile two BOM files, optionally loading/saving the admission ledger.

    If no activities file is provided, explicit build activities embedded in
    the current BOM's ``formulation`` section are used.
    """
    ledger = AdmissionLedger.load(ledger_path) if ledger_path and Path(ledger_path).exists() \
        else AdmissionLedger()
    activities: list[BuildActivity] = []
    if activities_path is not None:
        with open(activities_path, encoding='utf-8') as activities_file:
            activities.extend(BuildActivity.from_document(json.load(activities_file)))
    else:
        with open(current_path, encoding='utf-8') as current_file:
            if Path(current_path).suffix.lower() == '.json':
                activities.extend(BuildActivity.from_document(json.load(current_file)))
    report = LineageReconciler(ledger=ledger, activities=activities).reconcile(
        load_bom(previous_path), load_bom(current_path))
    if commit:
        ledger.commit_report(report)
        if ledger_path is not None:
            ledger.save(ledger_path)
    return report


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Small offline CLI: ``python -m cyclonedx.contrib.bom.lineage``."""
    import argparse

    parser = argparse.ArgumentParser(description='Offline CycloneDX lineage and admission check')
    parser.add_argument('previous', help='previously admitted BOM (JSON or XML)')
    parser.add_argument('current', help='candidate BOM (JSON or XML)')
    parser.add_argument('--ledger', help='append-only admission ledger JSON')
    parser.add_argument('--activities', help='explicit build activities JSON')
    parser.add_argument('--output', help='write the full report as JSON')
    parser.add_argument('--commit', action='store_true', help='append this report to the ledger')
    parser.add_argument('--reviewer', help='reviewer recorded with committed decisions')
    args = parser.parse_args(argv)

    report = reconcile_files(
        args.previous, args.current,
        ledger_path=args.ledger, activities_path=args.activities,
        commit=False,
    )
    if args.commit:
        ledger = AdmissionLedger.load(args.ledger) if args.ledger and Path(args.ledger).exists() \
            else AdmissionLedger()
        ledger.commit_report(report, reviewer=args.reviewer)
        if args.ledger:
            ledger.save(args.ledger)
    if args.output:
        with open(args.output, 'w', encoding='utf-8') as output_file:
            json.dump(report.to_dict(), output_file, indent=2, sort_keys=True)
            output_file.write('\n')
    print(report.format())
    return 1 if report.review_required else 0


if __name__ == '__main__':  # pragma: no cover
    raise SystemExit(main())
