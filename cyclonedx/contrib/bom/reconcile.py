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
Offline component-identity reconciliation.

This module compares an authority inventory (for example, a complete HQ
CycloneDX BOM) with a legacy inventory whose export lost fields.  It answers a
deliberately narrow question: *which legacy records may be reused as-is?*

The comparator never treats a display name as proof of identity.  Evidence is
kept exactly as it appeared in the source document, including its JSON pointer
or XML path.  A legacy record is only ``equivalent`` when a content identity
clue (purl, CPE, hash, SWHID, OmniBOR ID or SWID) agrees.  Records with only
names or versions are ``insufficient``; contradictory content identities are
``conflict``.
"""

__all__ = [
    'CandidateMatch',
    'ClaimStrength',
    'ComponentReconciler',
    'IdentityClaim',
    'Inventory',
    'InventoryComponent',
    'MatchEvidence',
    'MatchVerdict',
    'ReconciliationEntry',
    'ReconciliationReport',
    'SourceLocation',
    'Withdrawal',
    'WithdrawalMatch',
    'load_inventory',
    'load_withdrawals',
    'main',
    'reconcile',
    'reconcile_boms',
]

import argparse
import json
import re
import sys
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, replace
from enum import Enum
from pathlib import Path
from typing import Any, Optional, TextIO, Union
from xml.etree.ElementTree import Element, ParseError
from xml.etree.ElementTree import fromstring as xml_fromstring

from packageurl import PackageURL

from ...model.bom import Bom
from ...model.component import Component


class MatchVerdict(str, Enum):
    """The three audit outcomes."""

    EQUIVALENT = 'equivalent'
    """Content identity agrees; the legacy entry may be reused as-is."""

    INSUFFICIENT = 'insufficient'
    """No contradiction, but the source lacks a strong identity clue."""

    CONFLICT = 'conflict'
    """Strong identities disagree, or the identity is withdrawn."""


VERDICT_LABELS = {
    MatchVerdict.EQUIVALENT: '确定等价',
    MatchVerdict.INSUFFICIENT: '信息不足',
    MatchVerdict.CONFLICT: '确认冲突',
}


class ClaimStrength(str, Enum):
    """How much weight an identity clue carries."""

    CONTENT = 'content'
    COORDINATE = 'coordinate'
    CONTEXT = 'context'


REL_MATCH = 'match'
REL_MISMATCH = 'mismatch'
REL_LEFT_ONLY = 'left-only'
REL_RIGHT_ONLY = 'right-only'
REL_INCOMPARABLE = 'incomparable'


_CONTENT_FIELDS = frozenset({'purl', 'cpe', 'hash', 'swhid', 'omniborId', 'swid'})
_COORDINATE_FIELDS = frozenset({'group', 'name', 'version'})
_SINGULAR_FIELDS = frozenset({'purl', 'cpe', 'swhid', 'omniborId', 'swid', 'group', 'name', 'version'})
_COMPARE_FIELDS = ('purl', 'cpe', 'hash', 'swhid', 'omniborId', 'swid', 'group', 'name', 'version', 'type')
_WITHDRAWAL_STATES = frozenset({'false_positive', 'resolved', 'resolved_with_pedigree'})


@dataclass(frozen=True)
class SourceLocation:
    """A physical source file plus the exact location of a claim inside it."""

    path: str
    locator: str = ''
    format: str = 'memory'
    schema_version: Optional[str] = None
    kind: str = 'component'

    @property
    def id(self) -> str:
        return f'{self.path}#{self.locator}' if self.locator else self.path

    def at(self, locator: str) -> 'SourceLocation':
        if not locator:
            return self
        if not self.locator:
            return replace(self, locator=locator)
        return replace(self, locator=f'{self.locator}{locator}')

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            'path': self.path,
            'locator': self.locator,
            'format': self.format,
            'kind': self.kind,
        }
        if self.schema_version is not None:
            result['schemaVersion'] = self.schema_version
        return result


@dataclass(frozen=True)
class IdentityClaim:
    """One identity clue, exactly as found in the source document."""

    field: str
    value: str
    source: SourceLocation
    strength: ClaimStrength
    origin: str = 'component'
    algorithm: Optional[str] = None
    confidence: Optional[str] = None
    methods: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            'field': self.field,
            'value': self.value,
            'strength': self.strength.value,
            'origin': self.origin,
            'source': self.source.to_dict(),
        }
        if self.algorithm is not None:
            result['algorithm'] = self.algorithm
        if self.confidence is not None:
            result['confidence'] = self.confidence
        if self.methods:
            result['methods'] = list(self.methods)
        return result


@dataclass
class InventoryComponent:
    """A component plus every claim that was actually present in its source."""

    entry_id: str
    source: SourceLocation
    component: Component
    claims: tuple[IdentityClaim, ...]

    @property
    def display_name(self) -> str:
        if self.component.group:
            return f'{self.component.group}/{self.component.name}'
        return self.component.name or '<unnamed>'

    @property
    def bom_ref(self) -> Optional[str]:
        return self.component.bom_ref.value

    def claims_for(self, field_name: str) -> tuple[IdentityClaim, ...]:
        return tuple(claim for claim in self.claims if claim.field == field_name)

    def values_for(self, field_name: str) -> tuple[str, ...]:
        return _unique(claim.value for claim in self.claims_for(field_name))

    def to_dict(self) -> dict[str, Any]:
        return {
            'entryId': self.entry_id,
            'source': self.source.to_dict(),
            'displayName': self.display_name,
            'name': self.component.name,
            'group': self.component.group,
            'version': self.component.version,
            'type': self.component.type.value,
            'bomRef': self.bom_ref,
            'identity': {
                field_name: list(self.values_for(field_name))
                for field_name in ('purl', 'cpe', 'hash', 'swhid', 'omniborId', 'swid')
                if self.values_for(field_name)
            },
            'sourceClaims': [claim.to_dict() for claim in self.claims],
        }


@dataclass
class Inventory:
    path: str
    format: str
    schema_version: Optional[str]
    components: tuple[InventoryComponent, ...]
    serial_number: Optional[str] = None

    @classmethod
    def from_bom(cls, bom: 'Bom', source: str = '<memory>', *,
                 include_metadata_component: bool = False) -> 'Inventory':
        components: list[InventoryComponent] = []
        if include_metadata_component and bom.metadata.component is not None:
            _append_component_objects(components, [bom.metadata.component], source, 'metadata.component', 'metadata')
        _append_component_objects(components, bom.components, source, 'components', 'component')
        return cls(
            path=source,
            format='memory',
            schema_version=None,
            components=tuple(components),
            serial_number=str(bom.serial_number) if bom.serial_number else None,
        )

    def to_dict(self, *, include_components: bool = True) -> dict[str, Any]:
        result: dict[str, Any] = {
            'path': self.path,
            'format': self.format,
            'schemaVersion': self.schema_version,
            'serialNumber': self.serial_number,
            'componentCount': len(self.components),
        }
        if include_components:
            result['components'] = [component.to_dict() for component in self.components]
        return result


@dataclass(frozen=True)
class Withdrawal:
    """A withdrawal/retraction proof entry."""

    record_id: str
    source: SourceLocation
    claims: tuple[IdentityClaim, ...]
    reason: Optional[str] = None
    reference: Optional[str] = None
    issued_at: Optional[str] = None

    @property
    def display_name(self) -> str:
        names = _unique(claim.value for claim in self.claims if claim.field == 'name')
        versions = _unique(claim.value for claim in self.claims if claim.field == 'version')
        purls = _unique(claim.value for claim in self.claims if claim.field == 'purl')
        if purls:
            return purls[0]
        if names:
            return f'{names[0]}@{versions[0]}' if versions else names[0]
        return self.record_id

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            'recordId': self.record_id,
            'source': self.source.to_dict(),
            'displayName': self.display_name,
            'claims': [claim.to_dict() for claim in self.claims],
        }
        if self.reason is not None:
            result['reason'] = self.reason
        if self.reference is not None:
            result['reference'] = self.reference
        if self.issued_at is not None:
            result['issuedAt'] = self.issued_at
        return result


@dataclass(frozen=True)
class MatchEvidence:
    """One field-level comparison, with both sides' original sources."""

    field_name: str
    relation: str
    strength: ClaimStrength
    left_values: tuple[str, ...]
    right_values: tuple[str, ...]
    left_sources: tuple[str, ...]
    right_sources: tuple[str, ...]
    left_label: str
    right_label: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            'field': self.field_name,
            'relation': self.relation,
            'strength': self.strength.value,
            self.left_label: {'values': list(self.left_values), 'sources': list(self.left_sources)},
            self.right_label: {'values': list(self.right_values), 'sources': list(self.right_sources)},
            'detail': self.detail,
        }


@dataclass(frozen=True)
class WithdrawalMatch:
    withdrawal: Withdrawal
    confidence: str
    matched_against: str
    evidence: tuple[MatchEvidence, ...]
    detail: str

    @property
    def confirmed(self) -> bool:
        return self.confidence == 'confirmed'

    def to_dict(self) -> dict[str, Any]:
        return {
            'withdrawalId': self.withdrawal.record_id,
            'confidence': self.confidence,
            'matchedAgainst': self.matched_against,
            'displayName': self.withdrawal.display_name,
            'reason': self.withdrawal.reason,
            'reference': self.withdrawal.reference,
            'source': self.withdrawal.source.to_dict(),
            'detail': self.detail,
            'evidence': [entry.to_dict() for entry in self.evidence],
        }


@dataclass
class CandidateMatch:
    authority: InventoryComponent
    legacy: InventoryComponent
    verdict: MatchVerdict
    evidence: tuple[MatchEvidence, ...]
    withdrawal_matches: tuple[WithdrawalMatch, ...]
    reason: str
    warnings: tuple[str, ...] = ()

    @property
    def supports(self) -> tuple[MatchEvidence, ...]:
        return tuple(entry for entry in self.evidence
                     if entry.relation == REL_MATCH and entry.strength == ClaimStrength.CONTENT)

    @property
    def conflicts(self) -> tuple[MatchEvidence, ...]:
        return tuple(entry for entry in self.evidence if entry.relation == REL_MISMATCH)

    def to_dict(self) -> dict[str, Any]:
        return {
            'candidateEntryId': self.authority.entry_id,
            'candidateDisplayName': self.authority.display_name,
            'candidateBomRef': self.authority.bom_ref,
            'verdict': self.verdict.value,
            'verdictLabel': VERDICT_LABELS[self.verdict],
            'reason': self.reason,
            'evidence': [entry.to_dict() for entry in self.evidence],
            'withdrawals': [entry.to_dict() for entry in self.withdrawal_matches],
            'warnings': list(self.warnings),
        }


@dataclass
class ReconciliationEntry:
    legacy: InventoryComponent
    matches: tuple[CandidateMatch, ...]
    verdict: MatchVerdict
    reason: str
    shared_candidate_ids: tuple[str, ...] = ()

    @property
    def selected_match(self) -> Optional[CandidateMatch]:
        equivalent = tuple(match for match in self.matches if match.verdict == MatchVerdict.EQUIVALENT)
        return equivalent[0] if len(equivalent) == 1 else None

    @property
    def reusable(self) -> bool:
        return self.verdict == MatchVerdict.EQUIVALENT and self.selected_match is not None

    def to_dict(self) -> dict[str, Any]:
        selected = self.selected_match
        return {
            'entryId': self.legacy.entry_id,
            'source': self.legacy.source.to_dict(),
            'displayName': self.legacy.display_name,
            'bomRef': self.legacy.bom_ref,
            'verdict': self.verdict.value,
            'verdictLabel': VERDICT_LABELS[self.verdict],
            'reusable': self.reusable,
            'reason': self.reason,
            'selectedCandidateEntryId': selected.authority.entry_id if selected else None,
            'sharedCandidateEntryIds': list(self.shared_candidate_ids),
            'sourceClaims': [claim.to_dict() for claim in self.legacy.claims],
            'matches': [match.to_dict() for match in self.matches],
        }


@dataclass
class ReconciliationReport:
    authority: Inventory
    legacy: Inventory
    withdrawals: tuple[Withdrawal, ...]
    entries: tuple[ReconciliationEntry, ...]

    @property
    def summary(self) -> dict[str, int]:
        counts = {verdict.value: 0 for verdict in MatchVerdict}
        for entry in self.entries:
            counts[entry.verdict.value] += 1
        counts['directlyReusable'] = sum(1 for entry in self.entries if entry.reusable)
        return counts

    @property
    def directly_reusable(self) -> tuple[ReconciliationEntry, ...]:
        return tuple(entry for entry in self.entries if entry.reusable)

    @property
    def candidate_groups(self) -> tuple[dict[str, Any], ...]:
        grouped: dict[str, list[ReconciliationEntry]] = defaultdict(list)
        authority_by_id = {component.entry_id: component for component in self.authority.components}
        for entry in self.entries:
            seen: set[str] = set()
            for match in entry.matches:
                candidate_id = match.authority.entry_id
                if candidate_id not in seen:
                    grouped[candidate_id].append(entry)
                    seen.add(candidate_id)
        result: list[dict[str, Any]] = []
        for candidate_id, entries in grouped.items():
            if len(entries) < 2:
                continue
            candidate = authority_by_id[candidate_id]
            result.append({
                'candidateEntryId': candidate_id,
                'candidateDisplayName': candidate.display_name,
                'candidateBomRef': candidate.bom_ref,
                'shared': True,
                'legacyEntryIds': [entry.legacy.entry_id for entry in entries],
                'legacyEntries': [
                    {
                        'entryId': entry.legacy.entry_id,
                        'displayName': entry.legacy.display_name,
                        'bomRef': entry.legacy.bom_ref,
                        'verdict': entry.verdict.value,
                        'verdictLabel': VERDICT_LABELS[entry.verdict],
                        'sourceClaims': [claim.to_dict() for claim in entry.legacy.claims],
                        'evidence': [match.to_dict() for match in entry.matches
                                     if match.authority.entry_id == candidate_id],
                    }
                    for entry in entries
                ],
            })
        return tuple(result)

    def to_dict(self) -> dict[str, Any]:
        return {
            'reportFormat': 'cyclonedx-component-reconciliation',
            'reportVersion': '1.0',
            'authority': self.authority.to_dict(include_components=False),
            'legacy': self.legacy.to_dict(include_components=False),
            'withdrawals': [withdrawal.to_dict() for withdrawal in self.withdrawals],
            'summary': self.summary,
            'directlyReusable': [
                {
                    'entryId': entry.legacy.entry_id,
                    'displayName': entry.legacy.display_name,
                    'bomRef': entry.legacy.bom_ref,
                    'candidateEntryId': entry.selected_match.authority.entry_id
                    if entry.selected_match else None,
                    'candidateDisplayName': entry.selected_match.authority.display_name
                    if entry.selected_match else None,
                    'verdict': MatchVerdict.EQUIVALENT.value,
                    'verdictLabel': VERDICT_LABELS[MatchVerdict.EQUIVALENT],
                    'evidence': [
                        evidence.to_dict()
                        for evidence in (entry.selected_match.supports if entry.selected_match else ())
                    ],
                }
                for entry in self.directly_reusable
            ],
            'entries': [entry.to_dict() for entry in self.entries],
            'candidateGroups': list(self.candidate_groups),
        }

    def to_json(self, *, indent: Optional[int] = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)

    def to_text(self) -> str:
        lines = [
            'CycloneDX offline component reconciliation',
            '=' * 44,
            f'authority : {self.authority.path} '
            f'(schema {self.authority.schema_version or "?"}, {len(self.authority.components)} components)',
            f'legacy    : {self.legacy.path} '
            f'(schema {self.legacy.schema_version or "?"}, {len(self.legacy.components)} components)',
            'withdrawals: ' + (', '.join(w.source.path for w in self.withdrawals) if self.withdrawals else '<none>'),
            '',
            'SUMMARY',
        ]
        for verdict in (MatchVerdict.EQUIVALENT, MatchVerdict.INSUFFICIENT, MatchVerdict.CONFLICT):
            lines.append(f'  {verdict.value:<12} {VERDICT_LABELS[verdict]:<8} {self.summary[verdict.value]}')
        lines.append(f'  directly reusable: {self.summary["directlyReusable"]}')
        lines.append('')
        sections = (
            ('DIRECTLY REUSABLE', MatchVerdict.EQUIVALENT),
            ('REVIEW REQUIRED', MatchVerdict.INSUFFICIENT),
            ('CONFIRMED CONFLICTS', MatchVerdict.CONFLICT),
        )
        for title, verdict in sections:
            entries = tuple(entry for entry in self.entries if entry.verdict == verdict)
            lines.append(f'{title} ({len(entries)})')
            lines.append('-' * len(f'{title} ({len(entries)})'))
            if not entries:
                lines.append('  <none>')
            for entry in entries:
                lines.extend(_text_entry(entry, verdict))
            lines.append('')
        groups = self.candidate_groups
        lines.append(f'SHARED CANDIDATES — NOT MERGED ({len(groups)})')
        lines.append('-' * 39)
        if not groups:
            lines.append('  <none>')
        for group in groups:
            lines.append(f'candidate {group["candidateDisplayName"]} [{group["candidateEntryId"]}]')
            lines.append(f'  {len(group["legacyEntryIds"])} legacy entries point here:')
            for legacy in group['legacyEntries']:
                lines.append(f'  * {legacy["displayName"]} [bom-ref={legacy["bomRef"]}; {legacy["entryId"]}] '
                             f'-> {legacy["verdict"]} ({legacy["verdictLabel"]})')
                for match in legacy['evidence']:
                    for evidence in match['evidence']:
                        lines.extend(_text_evidence(evidence, indent='      '))
        return '\n'.join(lines) + '\n'


def _text_entry(entry: ReconciliationEntry, verdict: MatchVerdict) -> list[str]:
    lines = [
        f'- {entry.legacy.display_name} [bom-ref={entry.legacy.bom_ref}; {entry.legacy.entry_id}]',
        f'  verdict: {verdict.value} ({VERDICT_LABELS[verdict]}) — {entry.reason}',
    ]
    for match in entry.matches:
        lines.append(f'  candidate: {match.authority.display_name} [{match.authority.entry_id}] '
                     f'-> {match.verdict.value} ({VERDICT_LABELS[match.verdict]})')
        for evidence in match.evidence:
            lines.extend(_text_evidence(evidence.to_dict(), indent='    '))
        for withdrawal in match.withdrawal_matches:
            lines.append(f'    withdrawal: {withdrawal.withdrawal.display_name} '
                         f'[{withdrawal.withdrawal.record_id}] confidence={withdrawal.confidence} '
                         f'({withdrawal.detail})')
            if withdrawal.withdrawal.reason:
                lines.append(f'      reason: {withdrawal.withdrawal.reason}')
            for evidence in withdrawal.evidence:
                lines.extend(_text_evidence(evidence.to_dict(), indent='      '))
        for warning in match.warnings:
            lines.append(f'    warning: {warning}')
    if entry.shared_candidate_ids:
        lines.append(f'  shared candidate(s): {", ".join(entry.shared_candidate_ids)}')
    return lines


def _text_evidence(evidence: dict[str, Any], indent: str) -> list[str]:
    lines = [f'{indent}{evidence["field"]}: {evidence["relation"].upper()} ({evidence["strength"]}) '
             f'— {evidence["detail"]}']
    for label in ('authority', 'legacy', 'withdrawal', 'candidate'):
        side = evidence.get(label)
        if not side:
            continue
        if side['values']:
            lines.append(f'{indent}  {label}: {", ".join(side["values"])}')
        if side['sources']:
            lines.append(f'{indent}  {label} source: {", ".join(side["sources"])}')
    return lines


class ComponentReconciler:
    """Reconcile a legacy inventory against an authority inventory."""

    def __init__(self, authority: Any, legacy: Any, withdrawals: Any = ()) -> None:
        self.authority = _coerce_inventory(authority, 'authority')
        self.legacy = _coerce_inventory(legacy, 'legacy')
        self.withdrawals = _coerce_withdrawals(withdrawals)

    def reconcile(self) -> ReconciliationReport:
        index = _build_inventory_index(self.authority)
        entries: list[ReconciliationEntry] = []
        for legacy in self.legacy.components:
            candidates = index.candidates(legacy)
            matches = tuple(
                _evaluate_candidate(self.authority.components[index_no], legacy, self.withdrawals)
                for index_no in candidates
            )
            verdict, reason = _decide_entry(legacy, matches)
            entries.append(ReconciliationEntry(legacy=legacy, matches=matches, verdict=verdict, reason=reason))
        shared = _shared_candidates(entries)
        if shared:
            entries = [replace(entry, shared_candidate_ids=tuple(
                candidate_id for candidate_id in shared if any(
                    match.authority.entry_id == candidate_id for match in entry.matches
                )
            )) for entry in entries]
        return ReconciliationReport(
            authority=self.authority,
            legacy=self.legacy,
            withdrawals=self.withdrawals,
            entries=tuple(entries),
        )


def reconcile(authority: Any, legacy: Any, withdrawals: Any = ()) -> ReconciliationReport:
    """Convenience wrapper around :class:`ComponentReconciler`."""

    return ComponentReconciler(authority, legacy, withdrawals).reconcile()


def reconcile_boms(authority: 'Bom', legacy: 'Bom', withdrawals: Any = ()) -> ReconciliationReport:
    """Reconcile two already-deserialized :class:`Bom` objects."""

    return reconcile(authority, legacy, withdrawals)


# region source loading


def load_inventory(path: Union[str, Path], *,
                   include_metadata_component: bool = False) -> Inventory:
    """Load a CycloneDX JSON or XML inventory without losing source provenance."""

    source_path = str(path)
    text = Path(path).read_text(encoding='utf-8')
    if _looks_like_json(source_path, text):
        data = json.loads(text)
        if not isinstance(data, dict):
            raise ValueError(f'{source_path}: expected a JSON object')
        return _inventory_from_json(data, source_path, include_metadata_component=include_metadata_component)
    return _inventory_from_xml(text, source_path, include_metadata_component=include_metadata_component)


def load_withdrawals(path: Union[str, Path]) -> tuple[Withdrawal, ...]:
    """Load a withdrawal proof in JSON, CycloneDX JSON/XML or line-oriented text form."""

    source_path = str(path)
    text = Path(path).read_text(encoding='utf-8')
    if _looks_like_json(source_path, text):
        data = json.loads(text)
        return _withdrawals_from_json(data, source_path)
    if text.lstrip().startswith('<'):
        return _withdrawals_from_xml(text, source_path)
    return _withdrawals_from_text(text, source_path)


def _looks_like_json(path: str, text: str) -> bool:
    stripped = text.lstrip()
    return path.lower().endswith('.json') or stripped.startswith('{') or stripped.startswith('[')


def _inventory_from_json(data: dict[str, Any], path: str, *,
                         include_metadata_component: bool) -> Inventory:
    schema_version = _optional_str(data.get('specVersion'))
    serial_number = _optional_str(data.get('serialNumber'))
    components: list[InventoryComponent] = []
    if include_metadata_component:
        metadata_component = _dig(data, 'metadata', 'component')
        if isinstance(metadata_component, dict):
            _append_json_component(components, metadata_component, path, '/metadata/component', schema_version,
                                   'metadata')
    raw_components = data.get('components')
    if raw_components is None:
        raw_components = []
    if not isinstance(raw_components, list):
        raise ValueError(f'{path}: "components" must be an array')
    _append_json_components(components, raw_components, path, '/components', schema_version, 'component')
    return Inventory(path, 'json', schema_version, tuple(components), serial_number)


def _append_json_components(target: list[InventoryComponent], raw_components: list[Any], path: str,
                            pointer: str, schema_version: Optional[str], kind: str) -> None:
    for index, raw in enumerate(raw_components):
        item_pointer = f'{pointer}/{index}'
        if not isinstance(raw, dict):
            raise ValueError(f'{path}#{item_pointer}: component must be an object')
        _append_json_component(target, raw, path, item_pointer, schema_version, kind)
        nested = raw.get('components')
        if isinstance(nested, list):
            _append_json_components(target, nested, path, f'{item_pointer}/components', schema_version,
                                    'nested-component')


def _append_json_component(target: list[InventoryComponent], raw: dict[str, Any], path: str, pointer: str,
                           schema_version: Optional[str], kind: str) -> None:
    source = SourceLocation(path, pointer, 'json', schema_version, kind)
    component = _component_from_json(raw, source)
    claims = _claims_from_json(raw, source)
    target.append(InventoryComponent(_entry_id(path, pointer), source, component, claims))


def _component_from_json(raw: dict[str, Any], source: SourceLocation) -> Component:
    prepared = dict(raw)
    prepared.setdefault('type', 'library')
    try:
        component = Component.from_json(prepared)
    except Exception as error:  # pragma: no cover - exact library exception varies by version
        raise ValueError(f'{source.id}: cannot deserialize component: {error}') from error
    if component is None:
        raise ValueError(f'{source.id}: cannot deserialize component')
    return component


def _inventory_from_xml(text: str, path: str, *,
                        include_metadata_component: bool) -> Inventory:
    root = _parse_xml(text, path)
    schema_version = _schema_version_from_xml(root)
    serial_number = root.get('serialNumber')
    components: list[InventoryComponent] = []
    root_name = _local_name(root.tag)
    if root_name == 'component':
        _append_xml_component(components, root, path, '/component', schema_version, 'component')
    else:
        if include_metadata_component:
            metadata = _first_child(root, 'metadata')
            metadata_component = _first_child(metadata, 'component') if metadata is not None else None
            if metadata_component is not None:
                _append_xml_component(components, metadata_component, path, '/bom/metadata/component',
                                      schema_version, 'metadata')
        components_element = _first_child(root, 'components')
        if components_element is not None:
            _append_xml_components(components, components_element, path, '/bom/components', schema_version)
    return Inventory(path, 'xml', schema_version, tuple(components), serial_number)


def _append_xml_components(target: list[InventoryComponent], components_element: Element, path: str,
                           pointer: str, schema_version: Optional[str]) -> None:
    index = 0
    for child in list(components_element):
        if _local_name(child.tag) != 'component':
            continue
        index += 1
        item_pointer = f'{pointer}/component[{index}]'
        _append_xml_component(target, child, path, item_pointer, schema_version, 'component')
        nested = _first_child(child, 'components')
        if nested is not None:
            _append_xml_components(target, nested, path, f'{item_pointer}/components', schema_version)


def _append_xml_component(target: list[InventoryComponent], element: Element, path: str, pointer: str,
                          schema_version: Optional[str], kind: str) -> None:
    source = SourceLocation(path, pointer, 'xml', schema_version, kind)
    component = _component_from_xml(element, source)
    claims = _claims_from_xml(element, source)
    target.append(InventoryComponent(_entry_id(path, pointer), source, component, claims))


def _component_from_xml(element: Element, source: SourceLocation) -> Component:
    try:
        component = Component.from_xml(element)
    except Exception as error:  # pragma: no cover - exact library exception varies by version
        raise ValueError(f'{source.id}: cannot deserialize component: {error}') from error
    if component is None:
        raise ValueError(f'{source.id}: cannot deserialize component')
    return component


def _claims_from_json(  # noqa: C901 - one linear extraction pass over optional source fields
        raw: dict[str, Any], source: SourceLocation) -> tuple[IdentityClaim, ...]:
    claims: list[IdentityClaim] = []

    def add(field_name: str, value: Any, pointer: str, *, origin: str = 'component', algorithm: Optional[str] = None,
            confidence: Optional[str] = None, methods: Sequence[str] = ()) -> None:
        text = _optional_str(value)
        if text is None or not text.strip():
            return
        claims.append(IdentityClaim(
            field_name, text, source.at(pointer), _strength_for_field(field_name), origin, algorithm,
            confidence, tuple(methods),
        ))

    add('bom-ref', raw.get('bom-ref'), '/bom-ref')
    for field_name in ('group', 'name', 'version', 'purl', 'cpe'):
        add(field_name, raw.get(field_name), f'/{field_name}')
    add('type', raw.get('type'), '/type')
    supplier = raw.get('supplier')
    if isinstance(supplier, dict):
        add('supplier', supplier.get('name'), '/supplier/name')
    add('publisher', raw.get('publisher'), '/publisher')
    add('author', raw.get('author'), '/author')

    hashes = raw.get('hashes')
    if isinstance(hashes, list):
        for index, item in enumerate(hashes):
            if isinstance(item, dict):
                add('hash', item.get('content'), f'/hashes/{index}/content',
                    algorithm=_optional_str(item.get('alg')))
    for field_name in ('omniborId', 'swhid'):
        value = raw.get(field_name)
        if isinstance(value, list):
            for index, item in enumerate(value):
                add(field_name, item, f'/{field_name}/{index}')
        else:
            add(field_name, value, f'/{field_name}')
    swid = raw.get('swid')
    if isinstance(swid, dict):
        add('swid', swid.get('tagId'), '/swid/tagId')

    evidence = raw.get('evidence')
    if isinstance(evidence, dict):
        identity = evidence.get('identity')
        identity_items = identity if isinstance(identity, list) else [identity]
        for index, item in enumerate(identity_items):
            if not isinstance(item, dict):
                continue
            field_name = _optional_str(item.get('field'))
            if field_name is None:
                continue
            pointer = f'/evidence/identity/{index}/concludedValue' if isinstance(identity, list) \
                else '/evidence/identity/concludedValue'
            methods = tuple(_method_text(method) for method in _as_list(item.get('methods')))
            add(field_name, item.get('concludedValue'), pointer, origin='evidence',
                confidence=_optional_str(item.get('confidence')), methods=methods)
        for index, occurrence in enumerate(_as_list(evidence.get('occurrences'))):
            if isinstance(occurrence, dict):
                add('occurrence', _occurrence_text(occurrence), f'/evidence/occurrences/{index}',
                    origin='evidence')

    properties = raw.get('properties')
    if isinstance(properties, list):
        for index, item in enumerate(properties):
            if isinstance(item, dict) and _optional_str(item.get('name')):
                add(f'property:{item["name"]}', item.get('value'), f'/properties/{index}/value')
    for index, item in enumerate(_as_list(raw.get('externalReferences'))):
        if isinstance(item, dict):
            ref_type = _optional_str(item.get('type')) or 'unknown'
            add(f'externalReference:{ref_type}', item.get('url'), f'/externalReferences/{index}/url')
    return tuple(claims)


def _claims_from_xml(  # noqa: C901 - one linear extraction pass over optional source elements
        element: Element, source: SourceLocation) -> tuple[IdentityClaim, ...]:
    claims: list[IdentityClaim] = []

    def add(field_name: str, value: Any, pointer: str, *, origin: str = 'component', algorithm: Optional[str] = None,
            confidence: Optional[str] = None, methods: Sequence[str] = ()) -> None:
        text = _optional_str(value)
        if text is None or not text.strip():
            return
        claims.append(IdentityClaim(
            field_name, text, source.at(pointer), _strength_for_field(field_name), origin, algorithm,
            confidence, tuple(methods),
        ))

    add('bom-ref', element.get('bom-ref'), '/@bom-ref')
    add('type', element.get('type'), '/@type')
    for field_name in ('group', 'name', 'version', 'purl', 'cpe'):
        add(field_name, _child_text(element, field_name), f'/{field_name}')
    supplier = _first_child(element, 'supplier')
    if supplier is not None:
        add('supplier', _child_text(supplier, 'name'), '/supplier/name')
    add('publisher', _child_text(element, 'publisher'), '/publisher')
    add('author', _child_text(element, 'author'), '/author')

    hashes = _first_child(element, 'hashes')
    if hashes is not None:
        for index, item in enumerate(_children(hashes, 'hash'), start=1):
            add('hash', item.text, f'/hashes/hash[{index}]', algorithm=item.get('alg'))
    for field_name in ('omniborId', 'swhid'):
        for index, item in enumerate(_children(element, field_name), start=1):
            add(field_name, item.text, f'/{field_name}[{index}]')
    swid = _first_child(element, 'swid')
    if swid is not None:
        add('swid', swid.get('tagId'), '/swid/@tagId')

    evidence = _first_child(element, 'evidence')
    if evidence is not None:
        identity_elements = _children(evidence, 'identity')
        for index, identity in enumerate(identity_elements, start=1):
            field_name = _child_text(identity, 'field')
            if not field_name:
                continue
            methods = tuple(_method_text_from_xml(method)
                            for container in _children(identity, 'methods')
                            for method in _children(container, 'method'))
            add(field_name, _child_text(identity, 'concludedValue'),
                f'/evidence/identity[{index}]/concludedValue', origin='evidence',
                confidence=_child_text(identity, 'confidence'), methods=methods)
        occurrences = _first_child(evidence, 'occurrences')
        if occurrences is not None:
            for index, occurrence in enumerate(_children(occurrences, 'occurrence'), start=1):
                add('occurrence', _occurrence_text_from_xml(occurrence),
                    f'/evidence/occurrences/occurrence[{index}]', origin='evidence')

    properties = _first_child(element, 'properties')
    if properties is not None:
        for index, item in enumerate(_children(properties, 'property'), start=1):
            if item.get('name'):
                add(f'property:{item.get("name")}', item.text, f'/properties/property[{index}]')
    references = _first_child(element, 'externalReferences')
    if references is not None:
        for index, reference in enumerate(_children(references, 'reference'), start=1):
            ref_type = reference.get('type') or 'unknown'
            add(f'externalReference:{ref_type}', _child_text(reference, 'url'),
                f'/externalReferences/reference[{index}]/url')
    return tuple(claims)


# endregion source loading


# region withdrawal loading


def _withdrawals_from_json(data: Any, path: str) -> tuple[Withdrawal, ...]:
    if isinstance(data, list):
        items = data
        issued_at = None
    elif isinstance(data, dict):
        issued_at = _optional_str(data.get('issuedAt') or data.get('issued_at'))
        items = _first_list(data, ('withdrawals', 'withdrawn', 'withdrawnComponents', 'revocations', 'retractions',
                                   'items'))
        if items is None:
            if data.get('bomFormat') == 'CycloneDX' or 'components' in data or 'vulnerabilities' in data:
                return _withdrawals_from_cyclonedx_json(data, path)
            raise ValueError(f'{path}: no withdrawal list found')
    else:
        raise ValueError(f'{path}: unsupported withdrawal document')

    result: list[Withdrawal] = []
    for index, item in enumerate(items):
        pointer = f'/withdrawals/{index}'
        source = SourceLocation(path, pointer, 'json', None, 'withdrawal')
        if isinstance(item, str):
            claims = _claims_from_text_fragment(item, source)
            reason, reference = item, None
            record_id = f'{path}#{pointer}'
        elif isinstance(item, dict):
            nested = item.get('component')
            claim_source = nested if isinstance(nested, dict) else item
            claim_source_location = source.at('/component') if isinstance(nested, dict) else source
            claims = _claims_from_json(claim_source, claim_source_location)
            reason = _optional_str(item.get('reason') or item.get('detail') or item.get('message'))
            reference = _optional_str(item.get('reference') or item.get('evidence') or item.get('url'))
            record_id = _optional_str(item.get('id') or item.get('recordId')) or f'{path}#{pointer}'
        else:
            continue
        result.append(Withdrawal(record_id, source, claims, reason, reference, issued_at))
    return tuple(result)


def _withdrawals_from_cyclonedx_json(data: dict[str, Any], path: str) -> tuple[Withdrawal, ...]:
    raw_components: list[tuple[dict[str, Any], str]] = []
    _collect_json_components(data.get('components'), '/components', raw_components)
    by_ref = {component.get('bom-ref'): (component, pointer) for component, pointer in raw_components
              if _optional_str(component.get('bom-ref'))}
    vulnerabilities = data.get('vulnerabilities')
    if isinstance(vulnerabilities, list) and vulnerabilities:
        result: list[Withdrawal] = []
        for index, vulnerability in enumerate(vulnerabilities):
            if not isinstance(vulnerability, dict):
                continue
            analysis = vulnerability.get('analysis')
            state = _optional_str(analysis.get('state')) if isinstance(analysis, dict) else None
            if state not in _WITHDRAWAL_STATES:
                continue
            reason = None
            if isinstance(analysis, dict):
                reason = _optional_str(analysis.get('detail') or analysis.get('justification')) or state
            for target_index, target in enumerate(_as_list(vulnerability.get('affects'))):
                ref = _optional_str(target.get('ref')) if isinstance(target, dict) else None
                pointer = f'/vulnerabilities/{index}/affects/{target_index}'
                source = SourceLocation(path, pointer, 'json', _optional_str(data.get('specVersion')), 'withdrawal')
                component_hit = by_ref.get(ref) if ref else None
                if component_hit is not None:
                    raw, component_pointer = component_hit
                    claims = _claims_from_json(raw, SourceLocation(
                        path, component_pointer, 'json', _optional_str(data.get('specVersion')), 'withdrawal'))
                elif ref is not None:
                    claims = (IdentityClaim('bom-ref', ref, source.at('/ref'), ClaimStrength.CONTEXT),)
                else:
                    continue
                record_id = _optional_str(vulnerability.get('id')) or f'{path}#{pointer}'
                reference = _optional_str(vulnerability.get('source', {}).get('url')) \
                    if isinstance(vulnerability.get('source'), dict) else None
                result.append(Withdrawal(record_id, source, claims, reason, reference))
        return tuple(result)
    return tuple(
        Withdrawal(f'{path}#{pointer}', SourceLocation(path, pointer, 'json',
                                                       _optional_str(data.get('specVersion')), 'withdrawal'),
                   _claims_from_json(raw, SourceLocation(path, pointer, 'json',
                                                          _optional_str(data.get('specVersion')), 'withdrawal')))
        for raw, pointer in raw_components
    )


def _collect_json_components(items: Any, pointer: str, target: list[tuple[dict[str, Any], str]]) -> None:
    if not isinstance(items, list):
        return
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            continue
        item_pointer = f'{pointer}/{index}'
        target.append((item, item_pointer))
        _collect_json_components(item.get('components'), f'{item_pointer}/components', target)


def _withdrawals_from_xml(text: str, path: str) -> tuple[Withdrawal, ...]:
    root = _parse_xml(text, path)
    schema_version = _schema_version_from_xml(root)
    result: list[Withdrawal] = []
    vulnerabilities = _first_child(root, 'vulnerabilities')
    components = _first_child(root, 'components')
    if vulnerabilities is not None:
        by_ref: dict[str, tuple[Element, str]] = {}
        if components is not None:
            _index_xml_components(components, by_ref, '/bom/components')
        return _withdrawals_from_xml_vex(vulnerabilities, by_ref, path, schema_version)
    if components is not None:
        for index, element in enumerate(_children(components, 'component'), start=1):
            pointer = f'/bom/components/component[{index}]'
            source = SourceLocation(path, pointer, 'xml', schema_version, 'withdrawal')
            result.append(Withdrawal(f'{path}#{pointer}', source, _claims_from_xml(element, source)))
    return tuple(result)


def _withdrawals_from_xml_vex(vulnerabilities: Element, by_ref: dict[str, tuple[Element, str]], path: str,
                              schema_version: Optional[str]) -> tuple[Withdrawal, ...]:
    result: list[Withdrawal] = []
    for vuln_index, vulnerability in enumerate(_children(vulnerabilities, 'vulnerability'), start=1):
        analysis = _first_child(vulnerability, 'analysis')
        state = _child_text(analysis, 'state') if analysis is not None else None
        if state not in _WITHDRAWAL_STATES:
            continue
        reason = (_child_text(analysis, 'detail') or _child_text(analysis, 'justification') or state) \
            if analysis is not None else state
        affects = _first_child(vulnerability, 'affects')
        targets = _children(affects, 'target') if affects is not None else ()
        for target_index, target in enumerate(targets, start=1):
            ref = _child_text(target, 'ref') or target.get('ref') if target is not None else None
            pointer = f'/bom/vulnerabilities/vulnerability[{vuln_index}]/affects/target[{target_index}]'
            source = SourceLocation(path, pointer, 'xml', schema_version, 'withdrawal')
            component_hit = by_ref.get(ref) if ref else None
            if component_hit is not None:
                element, component_pointer = component_hit
                claims = _claims_from_xml(element, SourceLocation(
                    path, component_pointer, 'xml', schema_version, 'withdrawal'))
            elif ref:
                claims = (IdentityClaim('bom-ref', ref, source.at('/ref'), ClaimStrength.CONTEXT),)
            else:
                claims = ()
            if claims:
                record_id = _child_text(vulnerability, 'id') or f'{path}#{pointer}'
                result.append(Withdrawal(record_id, source, claims, reason))
    return tuple(result)


def _index_xml_components(components: Element, target: dict[str, tuple[Element, str]], pointer: str) -> None:
    for index, element in enumerate(_children(components, 'component'), start=1):
        item_pointer = f'{pointer}/component[{index}]'
        ref = element.get('bom-ref')
        if ref:
            target[ref] = (element, item_pointer)
        nested = _first_child(element, 'components')
        if nested is not None:
            _index_xml_components(nested, target, f'{item_pointer}/components')


def _withdrawals_from_text(text: str, path: str) -> tuple[Withdrawal, ...]:
    result: list[Withdrawal] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        source = SourceLocation(path, f'/lines/{line_number}', 'text', None, 'withdrawal')
        claims = _claims_from_text_fragment(line, source)
        if not claims:
            continue
        result.append(Withdrawal(f'{path}#/lines/{line_number}', source, claims, reason=line.strip() or None))
    return tuple(result)


def _claims_from_text_fragment(text: str, source: SourceLocation) -> tuple[IdentityClaim, ...]:  # noqa: C901
    claims: list[IdentityClaim] = []

    def add(field_name: str, value: Optional[str], pointer: str, *, algorithm: Optional[str] = None) -> None:
        if value:
            claims.append(IdentityClaim(field_name, value, source.at(pointer),
                                        _strength_for_field(field_name), 'withdrawal', algorithm))

    for match in re.finditer(r'pkg:[A-Za-z0-9._~%+\-]+(?:/[^\s,;\]\[<>"\']*)?', text):
        add('purl', match.group(0).rstrip('.'), f'/purl/{len(claims)}')
    for match in re.finditer(r'cpe:2\.3:[^\s,;\]\[<>"\']+', text):
        add('cpe', match.group(0).rstrip('.'), f'/cpe/{len(claims)}')
    for match in re.finditer(r'swh:1:[a-z]{3}:[0-9a-f]{40}', text):
        add('swhid', match.group(0), f'/swhid/{len(claims)}')
    for match in re.finditer(r'gitoid:[a-z0-9]+:sha256:[0-9a-f]{64}', text):
        add('omniborId', match.group(0), f'/omniborId/{len(claims)}')
    for match in re.finditer(r'\b(sha256|sha1|sha512|md5)\s*[:=]\s*([0-9a-fA-F]{32,128})\b', text):
        add('hash', match.group(2), f'/hash/{len(claims)}', algorithm=match.group(1))
    bom_ref_match = re.search(r'\bbom-ref\s*[:=]\s*["\']?([^"\'\s]+)', text)
    if bom_ref_match:
        add('bom-ref', bom_ref_match.group(1), '/bom-ref')
    coordinate = re.search(r'\b([A-Za-z0-9_.\-]+)/([A-Za-z0-9_.\-]+)@([^\s,;]+)', text)
    if coordinate:
        add('group', coordinate.group(1), '/group')
        add('name', coordinate.group(2), '/name')
        add('version', coordinate.group(3).rstrip('.'), '/version')
    else:
        name_version = re.search(r'\b([A-Za-z0-9_.\-]+)@([A-Za-z0-9_.+\-]+)', text)
        if name_version:
            add('name', name_version.group(1), '/name')
            add('version', name_version.group(2), '/version')
    return tuple(claims)


# endregion withdrawal loading


# region matching


class _InventoryIndex:
    def __init__(self, inventory: Inventory) -> None:
        self._by_key: dict[tuple[str, str], list[int]] = defaultdict(list)
        for index, component in enumerate(inventory.components):
            for key in _lookup_keys(component.claims):
                self._by_key[key].append(index)

    def candidates(self, component: InventoryComponent) -> tuple[int, ...]:
        found: set[int] = set()
        for key in _lookup_keys(component.claims):
            found.update(self._by_key.get(key, ()))
        return tuple(sorted(found))


def _build_inventory_index(inventory: Inventory) -> _InventoryIndex:
    return _InventoryIndex(inventory)


def _lookup_keys(claims: tuple[IdentityClaim, ...]) -> tuple[tuple[str, str], ...]:
    keys: set[tuple[str, str]] = set()
    for claim in claims:
        if claim.field == 'hash':
            keys.add(('hash', _norm_hash(claim.algorithm, claim.value)))
        elif claim.field == 'purl':
            keys.add(('purl', _norm_purl(claim.value)))
        elif claim.field == 'cpe':
            keys.add(('cpe', _norm_text(claim.value)))
        elif claim.field in ('swhid', 'omniborId', 'swid'):
            keys.add((claim.field, _norm_text(claim.value)))
        elif claim.field == 'name':
            keys.add((claim.field, _norm_text(claim.value)))
    group_values = {_norm_text(claim.value) for claim in claims if claim.field == 'group'}
    name_values = {_norm_text(claim.value) for claim in claims if claim.field == 'name'}
    for group in group_values:
        for name in name_values:
            keys.add(('coordinate', f'{group}/{name}'))
    return tuple(keys)


def _evaluate_candidate(authority: InventoryComponent, legacy: InventoryComponent,
                        withdrawals: tuple[Withdrawal, ...]) -> CandidateMatch:
    evidence = tuple(
        comparison for field_name in _COMPARE_FIELDS
        if (comparison := _compare_claims(field_name, authority.claims, legacy.claims,
                                          'authority', 'legacy')) is not None
    )
    withdrawal_matches = tuple(
        match for withdrawal in withdrawals
        if (match := _match_withdrawal(withdrawal, authority, legacy, evidence)) is not None
    )
    internal_conflicts = _internal_conflicts(authority.claims) + _internal_conflicts(legacy.claims)
    strong_supports = tuple(item for item in evidence
                            if item.relation == REL_MATCH and item.strength == ClaimStrength.CONTENT)
    strong_conflicts = tuple(item for item in evidence
                             if item.relation == REL_MISMATCH and item.strength == ClaimStrength.CONTENT)
    coordinate_conflicts = tuple(item for item in evidence
                                 if item.relation == REL_MISMATCH and item.strength == ClaimStrength.COORDINATE)
    confirmed_withdrawals = tuple(match for match in withdrawal_matches if match.confirmed)
    unconfirmed_withdrawals = tuple(match for match in withdrawal_matches if not match.confirmed)
    warnings = tuple(
        f'{item.field_name} metadata differs ({item.detail})'
        for item in coordinate_conflicts if strong_supports
    )
    if confirmed_withdrawals:
        return CandidateMatch(authority, legacy, MatchVerdict.CONFLICT, evidence, withdrawal_matches,
                              'identity is covered by a withdrawal proof', warnings)
    if strong_conflicts:
        fields = ', '.join(item.field_name for item in strong_conflicts)
        return CandidateMatch(authority, legacy, MatchVerdict.CONFLICT, evidence, withdrawal_matches,
                              f'content identity contradicts on {fields}', warnings)
    if internal_conflicts:
        return CandidateMatch(authority, legacy, MatchVerdict.INSUFFICIENT, evidence, withdrawal_matches,
                              'source contains contradictory identity clues: ' + ', '.join(internal_conflicts),
                              warnings)
    if coordinate_conflicts and not strong_supports:
        fields = ', '.join(item.field_name for item in coordinate_conflicts)
        return CandidateMatch(authority, legacy, MatchVerdict.CONFLICT, evidence, withdrawal_matches,
                              f'identity coordinates contradict on {fields}', warnings)
    if unconfirmed_withdrawals:
        return CandidateMatch(authority, legacy, MatchVerdict.INSUFFICIENT, evidence, withdrawal_matches,
                              'a withdrawal proof mentions this identity but is not strong enough to confirm', warnings)
    if strong_supports:
        fields = ', '.join(item.field_name for item in strong_supports)
        return CandidateMatch(authority, legacy, MatchVerdict.EQUIVALENT, evidence, withdrawal_matches,
                              f'content identity matches on {fields}', warnings)
    return CandidateMatch(authority, legacy, MatchVerdict.INSUFFICIENT, evidence, withdrawal_matches,
                          'only display or coordinate clues are available', warnings)


def _decide_entry(legacy: InventoryComponent,
                  matches: tuple[CandidateMatch, ...]) -> tuple[MatchVerdict, str]:
    if not matches:
        if any(claim.field in _CONTENT_FIELDS for claim in legacy.claims):
            return MatchVerdict.CONFLICT, 'content identity does not match any authority component'
        return MatchVerdict.INSUFFICIENT, 'no plausible authority candidate was found'
    equivalent = tuple(match for match in matches if match.verdict == MatchVerdict.EQUIVALENT)
    if len(equivalent) == 1:
        return MatchVerdict.EQUIVALENT, equivalent[0].reason
    if len(equivalent) > 1:
        return MatchVerdict.INSUFFICIENT, 'multiple authority candidates match with content identity'
    if any(match.verdict == MatchVerdict.CONFLICT for match in matches):
        conflicting = next(match for match in matches if match.verdict == MatchVerdict.CONFLICT)
        return MatchVerdict.CONFLICT, conflicting.reason
    return MatchVerdict.INSUFFICIENT, 'no match has a content identity clue'


def _shared_candidates(entries: list[ReconciliationEntry]) -> dict[str, tuple[str, ...]]:
    users: dict[str, list[str]] = defaultdict(list)
    for entry in entries:
        seen: set[str] = set()
        for match in entry.matches:
            candidate_id = match.authority.entry_id
            if candidate_id not in seen:
                users[candidate_id].append(entry.legacy.entry_id)
                seen.add(candidate_id)
    return {candidate_id: tuple(entry_ids) for candidate_id, entry_ids in users.items() if len(entry_ids) > 1}


def _compare_claims(field_name: str, left_claims: tuple[IdentityClaim, ...],
                    right_claims: tuple[IdentityClaim, ...], left_label: str,
                    right_label: str) -> Optional[MatchEvidence]:
    left = tuple(claim for claim in left_claims if claim.field == field_name)
    right = tuple(claim for claim in right_claims if claim.field == field_name)
    if not left and not right:
        return None
    strength = _strength_for_field(field_name)
    if field_name == 'hash':
        return _compare_hashes(left, right, left_label, right_label, strength)
    left_values = _unique(claim.value for claim in left)
    right_values = _unique(claim.value for claim in right)
    left_norm = {_norm_claim(claim) for claim in left}
    right_norm = {_norm_claim(claim) for claim in right}
    if left_norm and right_norm:
        if left_norm & right_norm:
            relation = REL_MATCH
            detail = 'values agree'
        else:
            relation = REL_MISMATCH
            detail = 'values differ'
    elif left_norm:
        relation = REL_LEFT_ONLY
        detail = f'only {left_label} supplies this clue'
    else:
        relation = REL_RIGHT_ONLY
        detail = f'only {right_label} supplies this clue'
    return MatchEvidence(field_name, relation, strength, left_values, right_values,
                         _unique(claim.source.id for claim in left),
                         _unique(claim.source.id for claim in right), left_label, right_label, detail)


def _compare_hashes(left: tuple[IdentityClaim, ...], right: tuple[IdentityClaim, ...], left_label: str,
                    right_label: str, strength: ClaimStrength) -> MatchEvidence:
    left_by_alg: dict[str, set[str]] = defaultdict(set)
    right_by_alg: dict[str, set[str]] = defaultdict(set)
    for claim in left:
        left_by_alg[_norm_algorithm(claim.algorithm)].add(_norm_text(claim.value).lower())
    for claim in right:
        right_by_alg[_norm_algorithm(claim.algorithm)].add(_norm_text(claim.value).lower())
    shared_algorithms = set(left_by_alg) & set(right_by_alg)
    matched = sorted(algorithm for algorithm in shared_algorithms
                     if left_by_alg[algorithm] & right_by_alg[algorithm])
    mismatched = sorted(algorithm for algorithm in shared_algorithms
                        if not (left_by_alg[algorithm] & right_by_alg[algorithm]))
    if mismatched:
        relation = REL_MISMATCH
        detail = 'same algorithm yields different digests: ' + ', '.join(mismatched)
    elif matched:
        relation = REL_MATCH
        detail = 'digests agree for: ' + ', '.join(matched)
    elif left_by_alg and right_by_alg:
        relation = REL_INCOMPARABLE
        detail = 'no shared hash algorithm'
    elif left_by_alg:
        relation = REL_LEFT_ONLY
        detail = f'only {left_label} supplies hashes'
    else:
        relation = REL_RIGHT_ONLY
        detail = f'only {right_label} supplies hashes'
    left_values = tuple(f'{claim.algorithm or "?"}:{claim.value}' for claim in left)
    right_values = tuple(f'{claim.algorithm or "?"}:{claim.value}' for claim in right)
    return MatchEvidence('hash', relation, strength, left_values, right_values,
                         _unique(claim.source.id for claim in left),
                         _unique(claim.source.id for claim in right), left_label, right_label, detail)


def _match_withdrawal(withdrawal: Withdrawal, authority: InventoryComponent,
                      legacy: InventoryComponent,
                      comparison_evidence: tuple[MatchEvidence, ...]) -> Optional[WithdrawalMatch]:
    strong_support = any(
        evidence.relation == REL_MATCH and evidence.strength == ClaimStrength.CONTENT
        for evidence in comparison_evidence
    )
    strong_conflict = any(
        evidence.relation == REL_MISMATCH and evidence.strength == ClaimStrength.CONTENT
        for evidence in comparison_evidence
    )
    evidence: list[MatchEvidence] = []
    confirmed_sides: list[str] = []
    matched_fields: list[str] = []
    for field_name in _COMPARE_FIELDS:
        against_authority = _compare_claims(field_name, withdrawal.claims, authority.claims,
                                            'withdrawal', 'candidate')
        against_legacy = _compare_claims(field_name, withdrawal.claims, legacy.claims,
                                         'withdrawal', 'legacy')
        if against_authority is not None and against_authority.relation in (
                REL_MATCH, REL_MISMATCH, REL_INCOMPARABLE):
            evidence.append(against_authority)
        if against_legacy is not None and against_legacy.relation in (REL_MATCH, REL_MISMATCH, REL_INCOMPARABLE):
            evidence.append(against_legacy)
        if _is_withdrawal_content_match(against_authority) and not strong_conflict:
            confirmed_sides.append('candidate')
            matched_fields.append(field_name)
        if _is_withdrawal_content_match(against_legacy):
            confirmed_sides.append('legacy entry')
            matched_fields.append(field_name)
    if confirmed_sides:
        return WithdrawalMatch(
            withdrawal, 'confirmed', '+'.join(_unique(confirmed_sides)), tuple(evidence),
            f'withdrawal shares content identity on {", ".join(_unique(matched_fields))}',
        )
    candidate_is_plausible = strong_support or not strong_conflict
    if _coordinate_withdrawal_match(withdrawal, legacy) or (
            candidate_is_plausible and _coordinate_withdrawal_match(withdrawal, authority)):
        return WithdrawalMatch(
            withdrawal, 'probable', 'candidate or legacy entry', tuple(evidence),
            'withdrawal matches group/name/version but has no content identity',
        )
    if any(claim.field == 'name' and claim.value == component.component.name
           for claim in withdrawal.claims for component in (authority, legacy)):
        return WithdrawalMatch(
            withdrawal, 'possible', 'candidate or legacy entry', tuple(evidence),
            'withdrawal mentions the display name only',
        )
    return None


def _is_withdrawal_content_match(evidence: Optional[MatchEvidence]) -> bool:
    return evidence is not None and evidence.relation == REL_MATCH and evidence.strength == ClaimStrength.CONTENT


def _coordinate_withdrawal_match(withdrawal: Withdrawal, component: InventoryComponent) -> bool:
    def values(field_name: str) -> set[str]:
        return {_norm_text(claim.value) for claim in component.claims if claim.field == field_name}

    withdrawal_values = {field_name: {_norm_text(claim.value) for claim in withdrawal.claims
                                      if claim.field == field_name}
                         for field_name in ('group', 'name', 'version')}
    return bool(withdrawal_values['name'] and withdrawal_values['version']
                and withdrawal_values['name'] & values('name')
                and withdrawal_values['version'] & values('version')
                and (not withdrawal_values['group'] or not values('group')
                     or withdrawal_values['group'] & values('group')))


def _internal_conflicts(claims: tuple[IdentityClaim, ...]) -> tuple[str, ...]:
    conflicts: list[str] = []
    for field_name in _SINGULAR_FIELDS:
        values = {_norm_claim(claim) for claim in claims if claim.field == field_name}
        if len(values) > 1:
            conflicts.append(field_name)
    for algorithm in {_norm_algorithm(claim.algorithm) for claim in claims if claim.field == 'hash'}:
        values = {_norm_text(claim.value).lower() for claim in claims
                  if claim.field == 'hash' and _norm_algorithm(claim.algorithm) == algorithm}
        if len(values) > 1:
            conflicts.append(f'hash:{algorithm}')
    return tuple(conflicts)


def _norm_claim(claim: IdentityClaim) -> str:
    if claim.field == 'purl':
        return _norm_purl(claim.value)
    if claim.field == 'cpe':
        return _norm_text(claim.value).lower()
    return _norm_text(claim.value).casefold()


def _norm_purl(value: str) -> str:
    try:
        return PackageURL.from_string(value).to_string()
    except ValueError:
        return _norm_text(value).casefold()


def _norm_algorithm(value: Optional[str]) -> str:
    return re.sub(r'[^A-Z0-9]', '', (value or 'unknown').upper())


def _norm_hash(algorithm: Optional[str], value: str) -> str:
    return f'{_norm_algorithm(algorithm)}:{_norm_text(value).lower()}'


def _norm_text(value: str) -> str:
    return ' '.join(value.strip().split())


def _strength_for_field(field_name: str) -> ClaimStrength:
    if field_name in _CONTENT_FIELDS:
        return ClaimStrength.CONTENT
    if field_name in _COORDINATE_FIELDS:
        return ClaimStrength.COORDINATE
    return ClaimStrength.CONTEXT


# endregion matching


# region helpers


def _coerce_inventory(value: Any, name: str) -> Inventory:
    if isinstance(value, Inventory):
        return value
    if isinstance(value, Bom):
        return Inventory.from_bom(value, f'<{name}-bom>')
    if isinstance(value, (str, Path)):
        return load_inventory(value)
    if isinstance(value, Iterable):
        components = list(value)
        if all(isinstance(component, Component) for component in components):
            result: list[InventoryComponent] = []
            _append_component_objects(result, components, f'<{name}-components>', 'components', 'component')
            return Inventory(f'<{name}-components>', 'memory', None, tuple(result))
    raise TypeError(f'cannot use {value!r} as an inventory')


def _append_component_objects(target: list[InventoryComponent], components: Iterable[Component], path: str,
                              pointer: str, kind: str) -> None:
    flat: list[Component] = []
    for component in components:
        flat.extend(component.iter_all_nested_components(include_self=True))
    for index, component in enumerate(flat, start=1):
        source = SourceLocation(path, f'{pointer}[{index}]', 'memory', None, kind)
        target.append(InventoryComponent(_entry_id(path, f'{pointer}[{index}]'), source, component,
                                         _claims_from_component(component, source)))


def _claims_from_component(component: Component,  # noqa: C901 - mirrors all optional component fields
                           source: SourceLocation) -> tuple[IdentityClaim, ...]:
    claims: list[IdentityClaim] = []

    def add(field_name: str, value: Any, pointer: str, *, algorithm: Optional[str] = None) -> None:
        text = _optional_str(value)
        if text is not None and text.strip():
            claims.append(IdentityClaim(field_name, text, source.at(pointer), _strength_for_field(field_name),
                                        algorithm=algorithm))

    add('bom-ref', component.bom_ref.value, '/bom-ref')
    add('type', component.type.value, '/type')
    add('group', component.group, '/group')
    add('name', component.name, '/name')
    add('version', component.version, '/version')
    add('purl', component.purl.to_string() if component.purl is not None else None, '/purl')
    add('cpe', component.cpe, '/cpe')
    for index, hash_type in enumerate(component.hashes, start=1):
        add('hash', hash_type.content, f'/hashes[{index}]', algorithm=hash_type.alg.value)
    for index, omnibor_id in enumerate(component.omnibor_ids, start=1):
        add('omniborId', str(omnibor_id), f'/omniborId[{index}]')
    for index, swhid in enumerate(component.swhids, start=1):
        add('swhid', str(swhid), f'/swhid[{index}]')
    if component.swid is not None:
        add('swid', component.swid.tag_id, '/swid/tagId')
    if component.supplier is not None:
        add('supplier', component.supplier.name, '/supplier/name')
    if component.publisher:
        add('publisher', component.publisher, '/publisher')
    if component.evidence is not None:
        for index, identity in enumerate(component.evidence.identity, start=1):
            if identity.concluded_value:
                methods = tuple(f'{method.technique.value}:{method.confidence}:{method.value or ""}'
                                for method in identity.methods)
                claims.append(IdentityClaim(
                    identity.field.value, identity.concluded_value, source.at(f'/evidence/identity[{index}]'),
                    _strength_for_field(identity.field.value), 'evidence', None,
                    None if identity.confidence is None else str(identity.confidence), methods,
                ))
    return tuple(claims)


def _coerce_withdrawals(value: Any) -> tuple[Withdrawal, ...]:
    if value is None:
        return ()
    if isinstance(value, Withdrawal):
        return (value,)
    if isinstance(value, (str, Path)):
        return load_withdrawals(value)
    if isinstance(value, Iterable):
        result: list[Withdrawal] = []
        for item in value:
            result.extend(_coerce_withdrawals(item))
        return tuple(result)
    raise TypeError(f'cannot use {value!r} as a withdrawal proof')


def _entry_id(path: str, pointer: str) -> str:
    return f'{path}#{pointer}'


def _optional_str(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    return str(value)


def _unique(values: Iterable[str]) -> tuple[str, ...]:
    result: list[str] = []
    seen: set[str] = set()
    for value in values:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return tuple(result)


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _first_list(data: dict[str, Any], keys: Sequence[str]) -> Optional[list[Any]]:
    for key in keys:
        value = data.get(key)
        if isinstance(value, list):
            return value
    return None


def _dig(data: dict[str, Any], *keys: str) -> Any:
    current: Any = data
    for key in keys:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def _method_text(method: Any) -> str:
    if not isinstance(method, dict):
        return str(method)
    return f'{method.get("technique", "?")}:{method.get("confidence", "?")}:{method.get("value", "")}'


def _method_text_from_xml(method: Element) -> str:
    if _local_name(method.tag) == 'methods':
        method = _first_child(method, 'method') or method
    return f'{_child_text(method, "technique") or "?"}:{_child_text(method, "confidence") or "?"}:' \
           f'{_child_text(method, "value") or ""}'


def _occurrence_text(occurrence: dict[str, Any]) -> str:
    parts = [str(occurrence.get('location', '?'))]
    if occurrence.get('line') is not None:
        parts.append(f'line={occurrence.get("line")}')
    if occurrence.get('symbol'):
        parts.append(f'symbol={occurrence.get("symbol")}')
    return ' '.join(parts)


def _occurrence_text_from_xml(occurrence: Element) -> str:
    parts = [_child_text(occurrence, 'location') or occurrence.get('location') or '?']
    line = _child_text(occurrence, 'line')
    if line:
        parts.append(f'line={line}')
    symbol = _child_text(occurrence, 'symbol')
    if symbol:
        parts.append(f'symbol={symbol}')
    return ' '.join(parts)


def _parse_xml(text: str, path: str) -> Element:
    if re.search(r'<!DOCTYPE|<!ENTITY', text, flags=re.IGNORECASE):
        raise ValueError(f'{path}: DTD and entity declarations are not accepted')
    try:
        return xml_fromstring(text)
    except ParseError as error:
        raise ValueError(f'{path}: invalid XML: {error}') from error


def _local_name(tag: str) -> str:
    return tag.rsplit('}', 1)[-1]


def _children(element: Optional[Element], name: str) -> list[Element]:
    if element is None:
        return []
    return [child for child in list(element) if _local_name(child.tag) == name]


def _first_child(element: Optional[Element], name: str) -> Optional[Element]:
    children = _children(element, name)
    return children[0] if children else None


def _child_text(element: Optional[Element], name: str) -> Optional[str]:
    child = _first_child(element, name)
    if child is None or child.text is None:
        return None
    text = child.text.strip()
    return text or None


def _schema_version_from_xml(root: Element) -> Optional[str]:
    tag = root.tag
    if tag.startswith('{'):
        namespace = tag[1:].split('}', 1)[0]
        match = re.search(r'/bom/(\d+\.\d+)$', namespace)
        if match:
            return match.group(1)
    return None


# endregion helpers


# region CLI


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog='python -m cyclonedx.contrib.bom.reconcile',
        description='Offline CycloneDX component identity reconciliation.',
    )
    parser.add_argument('inventory_positional', nargs='*', metavar='INVENTORY',
                        help='authority then legacy inventory (JSON or XML)')
    parser.add_argument('-a', '--authority', help='authority/HQ inventory')
    parser.add_argument('-l', '--legacy', help='legacy/branch inventory')
    parser.add_argument('-w', '--withdrawn', action='append', default=[],
                        help='withdrawal proof (repeatable)')
    parser.add_argument('-f', '--format', choices=('json', 'text'), default='text')
    parser.add_argument('-o', '--output', help='write the report to this file instead of stdout')
    parser.add_argument('--indent', type=int, default=2, help='JSON indentation (default: 2)')
    parser.add_argument('--include-metadata-component', action='store_true',
                        help='also include metadata.component from both inventories')
    parser.add_argument('--fail-on', choices=('none', 'conflict', 'not-equivalent'), default='none',
                        help='exit 2 when the selected condition occurs')
    args = parser.parse_args(argv)

    positional = list(args.inventory_positional)
    authority_path = args.authority or (positional.pop(0) if positional else None)
    legacy_path = args.legacy or (positional.pop(0) if positional else None)
    if positional:
        parser.error('too many inventory positional arguments')
    if not authority_path or not legacy_path:
        parser.error('authority and legacy inventories are required')

    authority = load_inventory(authority_path, include_metadata_component=args.include_metadata_component)
    legacy = load_inventory(legacy_path, include_metadata_component=args.include_metadata_component)
    withdrawals = tuple(
        withdrawal for path in args.withdrawn for withdrawal in load_withdrawals(path)
    )
    report = reconcile(authority, legacy, withdrawals)
    rendered = report.to_json(indent=args.indent) if args.format == 'json' else report.to_text()
    if args.output:
        Path(args.output).write_text(rendered, encoding='utf-8')
    else:
        _write(sys.stdout, rendered)

    if args.fail_on == 'conflict' and report.summary[MatchVerdict.CONFLICT.value]:
        return 2
    if args.fail_on == 'not-equivalent' and report.summary['directlyReusable'] != len(report.entries):
        return 2
    return 0


def _write(stream: TextIO, text: str) -> None:
    stream.write(text)
    if not text.endswith('\n'):
        stream.write('\n')


if __name__ == '__main__':  # pragma: no cover
    raise SystemExit(main())


# endregion CLI
