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

"""Independent write-off reconciliation for resold CycloneDX materials.

The module keeps every CycloneDX material reference as a separate ledger
line.  Materials are grouped only to identify the same physical/component
identity; duplicate references are never collapsed merely because their name
and version match.  Source-chain hops and batch-scoped license evidence
determine the responsible party while all supplier and reseller declarations
remain available in the report.
"""

from __future__ import annotations

import io
import json
import re
from dataclasses import dataclass, field, replace
from decimal import Decimal, InvalidOperation
from enum import Enum
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from ...model.bom import Bom
from ...model.component import Component
from ...model.contact import OrganizationalEntity

__all__ = [
    'AccountBalance',
    'AccountingStatus',
    'ComplianceWriteOffEntry',
    'CoverageAssessment',
    'CoverageStatus',
    'ChainHop',
    'Declaration',
    'LicenseCoverageEvidence',
    'ManifestInput',
    'MaterialIdentity',
    'Party',
    'PartyRole',
    'ProofKind',
    'ReconciliationIssue',
    'ResaleProof',
    'SourceChain',
    'WriteOffEntry',
    'WriteOffError',
    'WriteOffInputError',
    'WriteOffLine',
    'WriteOffReport',
    'WriteOffStatus',
    'reconcile_cyclonedx_manifests',
    'write_off_cyclonedx_manifests',
    'reconcile_manifests',
    'write_off',
    'write_off_manifests',
    'write_off_manifest_records',
]


class WriteOffError(ValueError):
    """Base class for compliance write-off errors."""


class WriteOffInputError(WriteOffError):
    """A supplied manifest, chain, proof, or evidence record is invalid."""


class PartyRole(str, Enum):
    """Role of a party in a material source chain."""

    UNKNOWN = 'unknown'
    ORIGINAL_SUPPLIER = 'original-supplier'
    MANUFACTURER = 'manufacturer'
    SUPPLIER = 'supplier'
    DISTRIBUTOR = 'distributor'
    RESELLER = 'reseller'
    RETAILER = 'retailer'
    PUBLISHER = 'publisher'


class ProofKind(str, Enum):
    """Kind of proof attached to a source-chain transfer."""

    RESALE = 'resale'
    PURCHASE = 'purchase'
    INVOICE = 'invoice'
    LICENSE = 'license'
    BATCH_CERTIFICATE = 'batch-certificate'
    ATTESTATION = 'attestation'
    CHAIN = 'chain'
    OTHER = 'other'


class CoverageStatus(str, Enum):
    """License-evidence coverage state for one confirmed reference."""

    COVERED = 'covered'
    PARTIALLY_COVERED = 'partially-covered'
    BATCH_NOT_COVERED = 'batch-not-covered'
    MATERIAL_NOT_EVIDENCED = 'material-not-evidenced'
    EVIDENCE_INVALID = 'evidence-invalid'
    QUANTITY_UNCONFIRMED = 'quantity-unconfirmed'
    UNKNOWN = 'unknown'


class AccountingStatus(str, Enum):
    """Ledger posting state for one material reference."""

    POSTED = 'posted'
    PENDING = 'pending'
    HELD = 'held'


WriteOffStatus = AccountingStatus


_ROLE_ALIASES = {
    'original': PartyRole.ORIGINAL_SUPPLIER,
    'original supplier': PartyRole.ORIGINAL_SUPPLIER,
    'original-supplier': PartyRole.ORIGINAL_SUPPLIER,
    'originalsupplier': PartyRole.ORIGINAL_SUPPLIER,
    'manufacturer': PartyRole.MANUFACTURER,
    'maker': PartyRole.MANUFACTURER,
    'supplier': PartyRole.SUPPLIER,
    'vendor': PartyRole.SUPPLIER,
    'distributor': PartyRole.DISTRIBUTOR,
    'distribution': PartyRole.DISTRIBUTOR,
    'reseller': PartyRole.RESELLER,
    'resale': PartyRole.RESELLER,
    'resell': PartyRole.RESELLER,
    'retailer': PartyRole.RETAILER,
    'retail': PartyRole.RETAILER,
    'publisher': PartyRole.PUBLISHER,
}

_PROOF_ALIASES = {
    'resale': ProofKind.RESALE,
    'resell': ProofKind.RESALE,
    'resale-proof': ProofKind.RESALE,
    'purchase': ProofKind.PURCHASE,
    'purchase-order': ProofKind.PURCHASE,
    'invoice': ProofKind.INVOICE,
    'license': ProofKind.LICENSE,
    'batch': ProofKind.BATCH_CERTIFICATE,
    'batch-certificate': ProofKind.BATCH_CERTIFICATE,
    'lot-certificate': ProofKind.BATCH_CERTIFICATE,
    'attestation': ProofKind.ATTESTATION,
    'chain': ProofKind.CHAIN,
}

_INVALID_EVIDENCE_STATUS = {
    'revoked', 'invalid', 'expired', 'inactive', 'unverified', 'false', '0', 'no',
}


def _text(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _norm_token(value: Any) -> str:
    return re.sub(r'\s+', ' ', str(value).strip().casefold())


def _slug(value: Any) -> str:
    slug = re.sub(r'[^\w.-]+', '-', str(value).strip().casefold(), flags=re.UNICODE)
    return slug.strip('-') or 'unknown'


def _as_bool(value: Any, default: bool = True) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    return str(value).strip().lower() in {'1', 'true', 'yes', 'y', 'verified', 'confirmed', 'active', 'valid'}


def _as_int(value: Any, default: int) -> int:
    if value is None or value == '':
        return default
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise WriteOffInputError(f'Expected an integer sequence, got {value!r}') from exc


def _decimal(value: Any, field_name: str) -> Optional[Decimal]:
    if value is None or value == '':
        return None
    if isinstance(value, bool):
        raise WriteOffInputError(f'{field_name} must be a number, got boolean')
    if isinstance(value, Decimal):
        result = value
    elif isinstance(value, (int, float)):
        result = Decimal(str(value))
    else:
        try:
            result = Decimal(str(value).strip().replace(',', ''))
        except InvalidOperation as exc:
            raise WriteOffInputError(f'{field_name} is not a valid quantity: {value!r}') from exc
    if result < 0:
        raise WriteOffInputError(f'{field_name} must be non-negative: {value!r}')
    return result


def _coerce_role(value: Any, default: PartyRole = PartyRole.UNKNOWN) -> PartyRole:
    if isinstance(value, PartyRole):
        return value
    text = _text(value)
    if text is None:
        return default
    normalized = re.sub(r'[\s_]+', '-', text.casefold())
    if normalized in PartyRole._value2member_map_:
        return PartyRole(normalized)
    alias = _ROLE_ALIASES.get(text.casefold()) or _ROLE_ALIASES.get(normalized)
    return alias or default


def _coerce_proof_kind(value: Any, default: ProofKind = ProofKind.OTHER) -> ProofKind:
    if isinstance(value, ProofKind):
        return value
    text = _text(value)
    if text is None:
        return default
    normalized = re.sub(r'[\s_]+', '-', text.casefold())
    if normalized in ProofKind._value2member_map_:
        return ProofKind(normalized)
    return _PROOF_ALIASES.get(text.casefold()) or _PROOF_ALIASES.get(normalized) or default


def _first_mapping(mapping: Mapping[str, Any], keys: Iterable[str]) -> Any:
    for key in keys:
        if key in mapping and mapping[key] is not None and mapping[key] != '':
            return mapping[key]
    return None


def _property_map(obj: Any) -> Dict[str, List[str]]:
    result: Dict[str, List[str]] = {}
    properties = getattr(obj, 'properties', None) or []
    for prop in properties:
        name = _text(getattr(prop, 'name', None))
        if name is None:
            continue
        key = re.sub(r'[\s_]+', '-', name.casefold())
        value = _text(getattr(prop, 'value', None)) or ''
        result.setdefault(key, []).append(value)
        short_key = key.split(':', 1)[-1]
        if short_key != key:
            result.setdefault(short_key, []).append(value)
    return result


def _property_first(properties: Mapping[str, List[str]], *names: str) -> Optional[str]:
    for name in names:
        key = re.sub(r'[\s_]+', '-', name.casefold())
        for value in properties.get(key, []):
            if value and str(value).strip():
                return str(value).strip()
    return None


@dataclass(frozen=True)
class Party:
    """A responsible organization or other legal/supply-chain party."""

    id: str
    name: str
    role: PartyRole = PartyRole.UNKNOWN
    bom_ref: Optional[str] = None
    source: Optional[str] = None

    @classmethod
    def coerce(
        cls,
        value: Union['Party', OrganizationalEntity, Mapping[str, Any], str, None],
        *,
        role: Optional[PartyRole] = None,
        source: Optional[str] = None,
    ) -> Optional['Party']:
        if value is None:
            return None
        if isinstance(value, Party):
            if role is not None and value.role == PartyRole.UNKNOWN:
                return replace(value, role=role)
            return value
        if isinstance(value, OrganizationalEntity):
            bom_ref = _text(getattr(getattr(value, 'bom_ref', None), 'value', None))
            name = _text(value.name) or bom_ref or 'organization'
            return cls(
                id=bom_ref or f'party:{_slug(name)}',
                name=name,
                role=role or PartyRole.UNKNOWN,
                bom_ref=bom_ref,
                source=source,
            )
        if isinstance(value, Mapping):
            party_id = _text(_first_mapping(value, ('id', 'party_id', 'partyId', 'identifier', 'bom_ref', 'bomRef')))
            name = _text(_first_mapping(
                value, ('name', 'party_name', 'partyName', 'organization', 'organization_name')
            ))
            bom_ref = _text(_first_mapping(value, ('bom_ref', 'bomRef')))
            resolved_name = name or party_id or 'unknown'
            resolved_id = party_id or bom_ref or f'party:{_slug(resolved_name)}'
            resolved_role = _coerce_role(
                _first_mapping(value, ('role', 'party_role', 'partyRole', 'responsibility_role')),
                role or PartyRole.UNKNOWN,
            )
            return cls(
                id=resolved_id,
                name=resolved_name,
                role=resolved_role,
                bom_ref=bom_ref,
                source=_text(_first_mapping(value, ('source', 'location'))) or source,
            )
        text = _text(value)
        if text is None:
            return None
        return cls(id=f'party:{_slug(text)}', name=text, role=role or PartyRole.UNKNOWN, source=source)

    def to_dict(self) -> Dict[str, Any]:
        return {
            'id': self.id,
            'name': self.name,
            'role': self.role.value,
            'bom_ref': self.bom_ref,
            'source': self.source,
        }


@dataclass(frozen=True)
class ResaleProof:
    """Evidence that one material reference moved through a resale chain."""

    proof_id: str
    kind: ProofKind = ProofKind.RESALE
    verified: bool = True
    reference_id: Optional[str] = None
    manifest_id: Optional[str] = None
    material_id: Optional[str] = None
    batch: Optional[str] = None
    quantity: Optional[Decimal] = None
    document_ref: Optional[str] = None
    note: Optional[str] = None

    @classmethod
    def coerce(cls, value: Union['ResaleProof', Mapping[str, Any], str, None]) -> Optional['ResaleProof']:
        if value is None:
            return None
        if isinstance(value, ResaleProof):
            return value
        if isinstance(value, str):
            text = _text(value)
            if text is None:
                return None
            return cls(proof_id=f'proof:{_slug(text)}', document_ref=text, note=text)
        if not isinstance(value, Mapping):
            raise WriteOffInputError(f'Unsupported proof record: {value!r}')
        document_ref = _text(_first_mapping(value, ('document_ref', 'documentRef', 'url', 'reference', 'file')))
        proof_id = _text(_first_mapping(value, ('proof_id', 'proofId', 'id', 'evidence_id', 'certificate_id')))
        if proof_id is None:
            proof_id = f'proof:{_slug(document_ref or _first_mapping(value, ("batch", "batch_id")) or "record")}'
        status_value = _first_mapping(value, ('status', 'verification_status'))
        verified = _as_bool(
            _first_mapping(value, ('verified', 'is_verified', 'valid', 'confirmed')),
            default=_as_bool(status_value, default=True),
        )
        return cls(
            proof_id=proof_id,
            kind=_coerce_proof_kind(
                _first_mapping(value, ('kind', 'type', 'proof_type', 'proofType')),
                ProofKind.RESALE,
            ),
            verified=verified,
            reference_id=_text(_first_mapping(value, ('reference_id', 'referenceId', 'bom_ref', 'bomRef'))),
            manifest_id=_text(_first_mapping(value, ('manifest_id', 'manifestId', 'source_id', 'sourceId'))),
            material_id=_text(_first_mapping(value, ('material_id', 'materialId', 'material'))),
            batch=_text(_first_mapping(value, ('batch', 'batch_id', 'batchId', 'lot', 'lot_id'))),
            quantity=_decimal(_first_mapping(value, ('quantity', 'confirmed_quantity', 'amount')), 'proof.quantity'),
            document_ref=document_ref,
            note=_text(_first_mapping(value, ('note', 'comment', 'description', 'statement'))),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            'proof_id': self.proof_id,
            'kind': self.kind.value,
            'verified': self.verified,
            'reference_id': self.reference_id,
            'manifest_id': self.manifest_id,
            'material_id': self.material_id,
            'batch': self.batch,
            'quantity': str(self.quantity) if self.quantity is not None else None,
            'document_ref': self.document_ref,
            'note': self.note,
        }


@dataclass(frozen=True)
class ChainHop:
    """One ordered stage or transfer in a source chain."""

    sequence: int
    target_party: Party
    source_party: Optional[Party] = None
    chain_id: str = 'source-chain'
    hop_id: Optional[str] = None
    manifest_id: Optional[str] = None
    reference_id: Optional[str] = None
    material_id: Optional[str] = None
    batch: Optional[str] = None
    quantity: Optional[Decimal] = None
    proof: Optional[ResaleProof] = None
    statement: Optional[str] = None
    note: Optional[str] = None

    @classmethod
    def coerce(cls, value: Union['ChainHop', Mapping[str, Any]], *, index: int = 1,
               default_chain_id: str = 'source-chain') -> 'ChainHop':
        if isinstance(value, ChainHop):
            return value
        if not isinstance(value, Mapping):
            raise WriteOffInputError(f'Unsupported source-chain hop: {value!r}')
        target_raw = _first_mapping(
            value, ('target_party', 'target', 'to_party', 'to', 'recipient', 'party', 'declarant')
        )
        target_party = Party.coerce(target_raw)
        if target_party is None:
            raise WriteOffInputError(f'Chain hop {index} requires a target/to party')
        source_raw = _first_mapping(
            value, ('source_party', 'source', 'from_party', 'from', 'upstream_party', 'upstream')
        )
        source_party = Party.coerce(source_raw)
        proof = ResaleProof.coerce(_first_mapping(value, ('proof', 'resale_proof', 'resaleProof', 'certificate')))
        return cls(
            sequence=_as_int(_first_mapping(value, ('sequence', 'order', 'index', 'step')), index),
            target_party=target_party,
            source_party=source_party,
            chain_id=_text(_first_mapping(value, ('chain_id', 'chainId'))) or default_chain_id,
            hop_id=_text(_first_mapping(value, ('hop_id', 'hopId', 'id'))),
            manifest_id=_text(_first_mapping(value, ('manifest_id', 'manifestId', 'source_id', 'sourceId'))),
            reference_id=_text(_first_mapping(value, ('reference_id', 'referenceId', 'bom_ref', 'bomRef'))),
            material_id=_text(_first_mapping(value, ('material_id', 'materialId', 'material'))),
            batch=_text(_first_mapping(value, ('batch', 'batch_id', 'batchId', 'lot', 'lot_id'))),
            quantity=_decimal(
                _first_mapping(value, ('quantity', 'confirmed_quantity', 'amount')),
                'chain hop.quantity',
            ),
            proof=proof,
            statement=_text(_first_mapping(value, ('statement', 'declaration', 'claim'))),
            note=_text(_first_mapping(value, ('note', 'comment', 'description'))),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            'sequence': self.sequence,
            'chain_id': self.chain_id,
            'hop_id': self.hop_id,
            'source_party': self.source_party.to_dict() if self.source_party else None,
            'target_party': self.target_party.to_dict(),
            'manifest_id': self.manifest_id,
            'reference_id': self.reference_id,
            'material_id': self.material_id,
            'batch': self.batch,
            'quantity': str(self.quantity) if self.quantity is not None else None,
            'proof': self.proof.to_dict() if self.proof else None,
            'statement': self.statement,
            'note': self.note,
        }


@dataclass(frozen=True)
class SourceChain:
    """An ordered source chain associated with one material reference."""

    chain_id: str
    hops: Tuple[ChainHop, ...]
    material_id: Optional[str] = None
    reference_id: Optional[str] = None
    manifest_id: Optional[str] = None

    @classmethod
    def coerce(cls, value: Union['SourceChain', ChainHop, Mapping[str, Any], Iterable[Mapping[str, Any]]],
               *, index: int = 0) -> 'SourceChain':
        if isinstance(value, SourceChain):
            return value
        if isinstance(value, ChainHop):
            return cls(chain_id=value.chain_id, hops=(value,), reference_id=value.reference_id,
                       manifest_id=value.manifest_id, material_id=value.material_id)
        if isinstance(value, Mapping):
            chain_id = _text(_first_mapping(value, ('chain_id', 'chainId', 'id'))) or f'chain-{index + 1:03d}'
            raw_hops = _first_mapping(value, ('hops', 'links', 'stages'))
            if raw_hops is None:
                raw_hops = [value]
            elif isinstance(raw_hops, Mapping):
                raw_hops = [raw_hops]
            elif isinstance(raw_hops, str):
                raise WriteOffInputError(f'Source chain {chain_id} has an invalid hops list')
            hops = tuple(
                ChainHop.coerce(hop, index=hop_index + 1, default_chain_id=chain_id)
                for hop_index, hop in enumerate(raw_hops)
            )
            return cls(
                chain_id=chain_id,
                hops=hops,
                material_id=_text(_first_mapping(value, ('material_id', 'materialId', 'material'))),
                reference_id=_text(_first_mapping(value, ('reference_id', 'referenceId', 'bom_ref', 'bomRef'))),
                manifest_id=_text(_first_mapping(value, ('manifest_id', 'manifestId', 'source_id', 'sourceId'))),
            )
        if isinstance(value, Iterable):
            hops = tuple(ChainHop.coerce(hop, index=hop_index + 1) for hop_index, hop in enumerate(value))
            return cls(chain_id=f'chain-{index + 1:03d}', hops=hops)
        raise WriteOffInputError(f'Unsupported source-chain record: {value!r}')

    def to_dict(self) -> Dict[str, Any]:
        return {
            'chain_id': self.chain_id,
            'material_id': self.material_id,
            'reference_id': self.reference_id,
            'manifest_id': self.manifest_id,
            'hops': [hop.to_dict() for hop in self.hops],
        }


@dataclass(frozen=True)
class LicenseCoverageEvidence:
    """Batch-scoped license evidence covering material quantities."""

    evidence_id: str
    material_ids: Tuple[str, ...] = ()
    batches: Tuple[str, ...] = ()
    license: Optional[str] = None
    party: Optional[Party] = None
    covered_quantity: Optional[Decimal] = None
    valid_from: Optional[str] = None
    valid_to: Optional[str] = None
    status: str = 'verified'
    verified: bool = True
    source_ref: Optional[str] = None
    statement: Optional[str] = None

    @classmethod
    def coerce(cls, value: Union['LicenseCoverageEvidence', Mapping[str, Any]]) -> 'LicenseCoverageEvidence':
        if isinstance(value, LicenseCoverageEvidence):
            return value
        if not isinstance(value, Mapping):
            raise WriteOffInputError(f'Unsupported license evidence record: {value!r}')
        evidence_id = _text(_first_mapping(value, ('evidence_id', 'evidenceId', 'id', 'license_evidence_id')))
        if evidence_id is None:
            raise WriteOffInputError('License coverage evidence requires an evidence_id')

        def _tuple(value_key: str) -> Tuple[str, ...]:
            raw = _first_mapping(value, (value_key, value_key.replace('_', ''), value_key.replace('_', 'camel')))
            if raw is None:
                return ()
            if isinstance(raw, (list, tuple, set, frozenset)):
                return tuple(_text(item) for item in raw if _text(item))  # type: ignore[return-value]
            return tuple(part.strip() for part in re.split(r'[,;|]', str(raw)) if part.strip())

        status = _text(_first_mapping(value, ('status', 'verification_status'))) or 'verified'
        verified = _as_bool(
            _first_mapping(value, ('verified', 'is_verified', 'valid', 'confirmed')),
            default=status.strip().lower() not in _INVALID_EVIDENCE_STATUS,
        )
        return cls(
            evidence_id=evidence_id,
            material_ids=_tuple('material_ids') or _tuple('material_id'),
            batches=_tuple('batches') or _tuple('batch'),
            license=_text(_first_mapping(value, ('license', 'license_id', 'license_expression', 'licenseName'))),
            party=Party.coerce(_first_mapping(value, ('party', 'supplier', 'provider', 'issuer'))),
            covered_quantity=_decimal(
                _first_mapping(value, ('covered_quantity', 'coveredQuantity', 'quantity', 'capacity')),
                'license evidence.covered_quantity',
            ),
            valid_from=_text(_first_mapping(value, ('valid_from', 'validFrom', 'start_date', 'issued_at'))),
            valid_to=_text(_first_mapping(value, ('valid_to', 'validTo', 'end_date', 'expires_at', 'expires'))),
            status=status,
            verified=verified,
            source_ref=_text(_first_mapping(value, ('source_ref', 'sourceRef', 'document_ref', 'url'))),
            statement=_text(_first_mapping(value, ('statement', 'claim', 'description', 'note'))),
        )

    def is_valid(self) -> bool:
        return self.verified and self.status.strip().casefold() not in _INVALID_EVIDENCE_STATUS

    def matches_batch(self, batch: Optional[str]) -> bool:
        if not self.batches:
            return True
        if batch is None:
            return False
        normalized_batch = _norm_token(batch)
        return any(_norm_token(item) == normalized_batch for item in self.batches)

    def matches_material(self, material: 'MaterialIdentity') -> bool:
        if not self.material_ids:
            return True
        candidates = {
            _norm_token(item)
            for item in material.aliases
            if _text(item)
        }
        candidates.update(_norm_token(item) for item in (
            material.material_id, material.group, material.name, material.version, material.purl, material.cpe
        ) if _text(item))
        return any(_norm_token(alias) in candidates for alias in self.material_ids)

    def to_dict(self) -> Dict[str, Any]:
        return {
            'evidence_id': self.evidence_id,
            'material_ids': list(self.material_ids),
            'batches': list(self.batches),
            'license': self.license,
            'party': self.party.to_dict() if self.party else None,
            'covered_quantity': str(self.covered_quantity) if self.covered_quantity is not None else None,
            'valid_from': self.valid_from,
            'valid_to': self.valid_to,
            'status': self.status,
            'verified': self.verified,
            'source_ref': self.source_ref,
            'statement': self.statement,
        }


@dataclass(frozen=True)
class MaterialKey:
    """Identity extracted from one CycloneDX component reference."""

    material_id: Optional[str] = None
    group: str = ''
    name: str = ''
    version: Optional[str] = None
    purl: Optional[str] = None
    cpe: Optional[str] = None

    @classmethod
    def from_component(cls, component: Component, material_id: Optional[str]) -> 'MaterialKey':
        purl = str(component.purl) if component.purl is not None else None
        return cls(
            material_id=material_id,
            group=component.group or '',
            name=component.name,
            version=component.version,
            purl=purl,
            cpe=component.cpe,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            'material_id': self.material_id,
            'group': self.group,
            'name': self.name,
            'version': self.version,
            'purl': self.purl,
            'cpe': self.cpe,
        }


@dataclass(frozen=True)
class MaterialIdentity:
    """Canonical identity for a group of duplicate material references."""

    group_id: str
    material_id: Optional[str]
    group: str
    name: str
    version: Optional[str]
    purl: Optional[str]
    cpe: Optional[str]
    aliases: Tuple[str, ...] = ()

    def display_name(self) -> str:
        group_prefix = f'{self.group}/' if self.group else ''
        version_suffix = f'@{self.version}' if self.version else ''
        return f'{group_prefix}{self.name}{version_suffix}'

    def to_dict(self) -> Dict[str, Any]:
        return {
            'group_id': self.group_id,
            'material_id': self.material_id,
            'group': self.group,
            'name': self.name,
            'version': self.version,
            'purl': self.purl,
            'cpe': self.cpe,
            'aliases': list(self.aliases),
            'display_name': self.display_name(),
        }


@dataclass(frozen=True)
class Declaration:
    """A supplier, reseller, license, chain, or proof statement."""

    declaration_id: str
    manifest_id: str
    location: str
    kind: str
    statement: str
    reference_id: Optional[str] = None
    party: Optional[Party] = None
    evidence_id: Optional[str] = None
    url: Optional[str] = None
    verified: Optional[bool] = None
    details: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            'declaration_id': self.declaration_id,
            'manifest_id': self.manifest_id,
            'reference_id': self.reference_id,
            'location': self.location,
            'kind': self.kind,
            'statement': self.statement,
            'party': self.party.to_dict() if self.party else None,
            'evidence_id': self.evidence_id,
            'url': self.url,
            'verified': self.verified,
            'details': dict(self.details),
        }


@dataclass(frozen=True)
class ReconciliationIssue:
    """A non-fatal reconciliation gap or consistency warning."""

    code: str
    message: str
    severity: str = 'warning'
    manifest_id: Optional[str] = None
    reference_id: Optional[str] = None
    material_group_id: Optional[str] = None
    details: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            'code': self.code,
            'severity': self.severity,
            'message': self.message,
            'manifest_id': self.manifest_id,
            'reference_id': self.reference_id,
            'material_group_id': self.material_group_id,
            'details': dict(self.details),
        }


@dataclass(frozen=True)
class CoverageAssessment:
    """Batch/quantity coverage result for one ledger line."""

    status: CoverageStatus
    evidence_ids: Tuple[str, ...]
    requested_quantity: Optional[Decimal]
    covered_quantity: Decimal
    message: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            'status': self.status.value,
            'evidence_ids': list(self.evidence_ids),
            'requested_quantity': str(self.requested_quantity) if self.requested_quantity is not None else None,
            'covered_quantity': str(self.covered_quantity),
            'message': self.message,
        }


@dataclass(frozen=True)
class WriteOffLine:
    """One final account line for one CycloneDX material reference."""

    line_id: str
    material: MaterialIdentity
    reference_id: str
    manifest_id: str
    manifest_label: str
    batch: Optional[str]
    quantity: Optional[Decimal]
    responsible_party: Party
    responsibility_basis: str
    accounting_status: AccountingStatus
    coverage: CoverageAssessment
    chain: Tuple[ChainHop, ...]
    declaration_ids: Tuple[str, ...]
    reasons: Tuple[str, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            'line_id': self.line_id,
            'material': self.material.to_dict(),
            'reference_id': self.reference_id,
            'manifest_id': self.manifest_id,
            'manifest_label': self.manifest_label,
            'batch': self.batch,
            'quantity': str(self.quantity) if self.quantity is not None else None,
            'responsible_party': self.responsible_party.to_dict(),
            'responsibility_basis': self.responsibility_basis,
            'accounting_status': self.accounting_status.value,
            'coverage': self.coverage.to_dict(),
            'chain': [hop.to_dict() for hop in self.chain],
            'declaration_ids': list(self.declaration_ids),
            'reasons': list(self.reasons),
        }


@dataclass(frozen=True)
class AccountBalance:
    """Aggregated final account for one material, batch, and responsible party."""

    account_id: str
    material: MaterialIdentity
    responsible_party: Party
    batch: Optional[str]
    quantity: Decimal
    line_ids: Tuple[str, ...]
    reference_ids: Tuple[str, ...]
    declaration_ids: Tuple[str, ...]
    line_count: int
    confirmed_quantity_line_count: int
    coverage_statuses: Tuple[str, ...]
    accounting_statuses: Tuple[str, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            'account_id': self.account_id,
            'material': self.material.to_dict(),
            'responsible_party': self.responsible_party.to_dict(),
            'batch': self.batch,
            'quantity': str(self.quantity),
            'line_ids': list(self.line_ids),
            'reference_ids': list(self.reference_ids),
            'declaration_ids': list(self.declaration_ids),
            'line_count': self.line_count,
            'confirmed_quantity_line_count': self.confirmed_quantity_line_count,
            'coverage_statuses': list(self.coverage_statuses),
            'accounting_statuses': list(self.accounting_statuses),
        }


@dataclass(frozen=True)
class ManifestSummary:
    """Summary of one processed CycloneDX manifest."""

    manifest_id: str
    label: str
    component_count: int
    input_kind: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            'manifest_id': self.manifest_id,
            'label': self.label,
            'component_count': self.component_count,
            'input_kind': self.input_kind,
        }


@dataclass(frozen=True)
class WriteOffReport:
    """Complete auditable result of an independent write-off run."""

    lines: Tuple[WriteOffLine, ...]
    accounts: Tuple[AccountBalance, ...]
    declarations: Tuple[Declaration, ...]
    parties: Tuple[Party, ...]
    chains: Tuple[SourceChain, ...]
    evidence: Tuple[LicenseCoverageEvidence, ...]
    issues: Tuple[ReconciliationIssue, ...]
    manifests: Tuple[ManifestSummary, ...]
    summary: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            'summary': dict(self.summary),
            'manifests': [manifest.to_dict() for manifest in self.manifests],
            'parties': [party.to_dict() for party in self.parties],
            'chains': [chain.to_dict() for chain in self.chains],
            'evidence': [item.to_dict() for item in self.evidence],
            'declarations': [declaration.to_dict() for declaration in self.declarations],
            'lines': [line.to_dict() for line in self.lines],
            'accounts': [account.to_dict() for account in self.accounts],
            'issues': [issue.to_dict() for issue in self.issues],
        }

    def to_json(self, *, indent: Optional[int] = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent, default=str)

    def lines_for_material(self, material_id_or_name: str) -> List[WriteOffLine]:
        needle = _norm_token(material_id_or_name)
        return [
            line for line in self.lines
            if needle in {
                _norm_token(line.material.group_id),
                _norm_token(line.material.material_id),
                _norm_token(line.material.name),
                _norm_token(line.material.display_name()),
                *(_norm_token(alias) for alias in line.material.aliases),
            }
        ]

    def accounts_for_material(self, material_id_or_name: str) -> List[AccountBalance]:
        line_groups = {line.material.group_id for line in self.lines_for_material(material_id_or_name)}
        return [account for account in self.accounts if account.material.group_id in line_groups]

    def accounts_by_responsible_party(self, party_id: str) -> List[AccountBalance]:
        return [account for account in self.accounts if account.responsible_party.id == party_id]


@dataclass
class ManifestInput:
    """A manifest plus optional sidecar chain, evidence, and quantities."""

    manifest: Any
    source_id: Optional[str] = None
    label: Optional[str] = None
    chain: Optional[SourceChain] = None
    evidence: Tuple[LicenseCoverageEvidence, ...] = ()
    confirmed_quantities: Mapping[str, Any] = field(default_factory=dict)


@dataclass
class _LoadedManifest:
    source_id: str
    label: str
    input_kind: str
    bom: Optional[Bom]
    raw: Mapping[str, Any]
    chain: Optional[SourceChain] = None
    evidence: Tuple[LicenseCoverageEvidence, ...] = ()
    quantities: Mapping[str, Any] = field(default_factory=dict)


@dataclass
class _Reference:
    manifest_id: str
    manifest_label: str
    reference_id: str
    material: MaterialKey
    batch: Optional[str]
    quantity: Optional[Decimal]
    component: Optional[Component]
    supplier_party: Optional[Party] = None
    manifest_party: Optional[Party] = None
    chain_id: Optional[str] = None
    declaration_ids: List[str] = field(default_factory=list)
    chains: List[SourceChain] = field(default_factory=list)
    embedded_chains: List[SourceChain] = field(default_factory=list)
    proofs: List[ResaleProof] = field(default_factory=list)


class _PartyRegistry:
    def __init__(self) -> None:
        self._by_id: Dict[str, Party] = {}
        self._by_name: Dict[str, str] = {}

    def register(self, party: Optional[Party]) -> Optional[Party]:
        if party is None:
            return None
        existing = self._by_id.get(party.id)
        if existing is not None:
            merged = replace(
                existing,
                name=existing.name or party.name,
                role=_merge_roles(existing.role, party.role),
                bom_ref=existing.bom_ref or party.bom_ref,
                source=existing.source or party.source,
            )
            self._by_id[party.id] = merged
            if merged.name:
                self._by_name[_norm_token(merged.name)] = merged.id
            return merged
        name_key = _norm_token(party.name)
        if name_key and name_key in self._by_name:
            party = replace(party, id=self._by_name[name_key])
        self._by_id[party.id] = party
        if party.name:
            self._by_name[name_key] = party.id
        return party

    def parties(self) -> Tuple[Party, ...]:
        return tuple(sorted(self._by_id.values(), key=lambda party: party.id))


_ROLE_RANK = {
    PartyRole.UNKNOWN: 0,
    PartyRole.PUBLISHER: 1,
    PartyRole.SUPPLIER: 1,
    PartyRole.MANUFACTURER: 2,
    PartyRole.DISTRIBUTOR: 2,
    PartyRole.RETAILER: 3,
    PartyRole.ORIGINAL_SUPPLIER: 3,
    PartyRole.RESELLER: 3,
}


def _merge_roles(current: PartyRole, incoming: PartyRole) -> PartyRole:
    if _ROLE_RANK.get(incoming, 0) > _ROLE_RANK.get(current, 0):
        return incoming
    return current


def _license_statement(license_choice: Any) -> Optional[str]:
    value = getattr(license_choice, 'value', None)
    if value:
        return f'License expression: {value}'
    license_id = getattr(license_choice, 'id', None)
    if license_id:
        return f'License ID: {license_id}'
    name = getattr(license_choice, 'name', None)
    if name:
        return f'License name: {name}'
    return _text(license_choice)


def _load_manifest(item: Any, index: int) -> _LoadedManifest:  # noqa: C901
    if isinstance(item, ManifestInput):
        loaded = _load_manifest(item.manifest, index)
        return replace(
            loaded,
            source_id=item.source_id or loaded.source_id,
            label=item.label or loaded.label,
            chain=item.chain,
            evidence=tuple(item.evidence),
            quantities=dict(item.confirmed_quantities),
        )
    if isinstance(item, Bom):
        source_id = (
            _manifest_property(item, 'compliance:manifest-id', 'manifest-id')
            or f'cyclonedx-manifest-{index + 1:03d}'
        )
        return _LoadedManifest(
            source_id=source_id,
            label=source_id,
            input_kind='bom-model',
            bom=item,
            raw={},
        )
    if isinstance(item, Mapping):
        try:
            bom = Bom.from_json(dict(item))
        except Exception as exc:  # py_serializable raises several exception types
            raise WriteOffInputError(f'Invalid CycloneDX JSON manifest {index + 1}: {exc}') from exc
        source_id = _mapping_manifest_id(item) or f'cyclonedx-manifest-{index + 1:03d}'
        return _LoadedManifest(
            source_id=source_id,
            label=source_id,
            input_kind='json-mapping',
            bom=bom,
            raw=dict(item),
        )
    if isinstance(item, Path):
        path = item
        text = None
    elif isinstance(item, str):
        stripped = item.lstrip()
        if stripped.startswith(('{', '[', '<')):
            path = None
            text = item
        else:
            path = Path(item)
            text = None
    else:
        raise WriteOffInputError(f'Unsupported manifest input type: {type(item).__name__}')

    if path is not None:
        if not path.exists():
            raise WriteOffInputError(f'Manifest file does not exist: {path}')
        try:
            text = path.read_text(encoding='utf-8')
        except OSError as exc:
            raise WriteOffInputError(f'Unable to read manifest {path}: {exc}') from exc
        source_id = path.stem
        label = str(path)
    else:
        source_id = f'cyclonedx-manifest-{index + 1:03d}'
        label = f'manifest-{index + 1:03d}'

    assert text is not None
    stripped = text.lstrip()
    if stripped.startswith('<') or (path is not None and path.suffix.lower() in {'.xml', '.xsd'}):
        try:
            bom = Bom.from_xml(io.StringIO(text))
        except Exception as exc:
            raise WriteOffInputError(f'Invalid CycloneDX XML manifest {label}: {exc}') from exc
        return _LoadedManifest(source_id=source_id, label=label, input_kind='xml-text', bom=bom, raw={})
    try:
        raw = json.loads(text)
    except json.JSONDecodeError as exc:
        if stripped.startswith('<'):
            try:
                bom = Bom.from_xml(io.StringIO(text))
            except Exception as xml_exc:
                raise WriteOffInputError(f'Invalid CycloneDX manifest {label}: {xml_exc}') from xml_exc
            return _LoadedManifest(source_id=source_id, label=label, input_kind='xml-text', bom=bom, raw={})
        raise WriteOffInputError(f'Invalid CycloneDX JSON manifest {label}: {exc}') from exc
    if not isinstance(raw, Mapping):
        raise WriteOffInputError(f'CycloneDX manifest root must be an object: {label}')
    try:
        bom = Bom.from_json(dict(raw))
    except Exception as exc:
        raise WriteOffInputError(f'Invalid CycloneDX JSON manifest {label}: {exc}') from exc
    return _LoadedManifest(
        source_id=_mapping_manifest_id(raw) or source_id,
        label=label,
        input_kind='json-file' if path is not None else 'json-text',
        bom=bom,
        raw=raw,
    )


def _manifest_property(bom: Bom, *names: str) -> Optional[str]:
    return _property_first(_property_map(bom.metadata), *names)


def _mapping_manifest_id(raw: Mapping[str, Any]) -> Optional[str]:
    metadata = raw.get('metadata')
    if isinstance(metadata, Mapping):
        properties = metadata.get('properties')
        if isinstance(properties, list):
            for prop in properties:
                if isinstance(prop, Mapping) and _norm_token(prop.get('name')) in {
                    'compliance:manifest-id', 'manifest-id', 'manifestid'
                }:
                    return _text(prop.get('value'))
    return _text(raw.get('$id') or raw.get('manifestId') or raw.get('manifest_id'))


def _identity_score(material: MaterialKey) -> int:
    return sum(bool(value) for value in (
        material.material_id, material.purl, material.cpe, material.version, material.group, material.name
    ))


def _group_material_references(refs: Sequence[_Reference]) -> List[MaterialIdentity]:  # noqa: C901
    parent = list(range(len(refs)))

    def find(node: int) -> int:
        while parent[node] != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    def union(left: int, right: int) -> None:
        left_root = find(left)
        right_root = find(right)
        if left_root != right_root:
            parent[right_root] = left_root

    buckets: Dict[str, int] = {}

    def add_to_bucket(key: str, index: int) -> None:
        if key in buckets:
            union(index, buckets[key])
        else:
            buckets[key] = index

    for index, ref in enumerate(refs):
        material = ref.material
        if material.material_id:
            add_to_bucket(f'material-id:{_norm_token(material.material_id)}', index)
        if material.purl:
            add_to_bucket(f'purl:{_norm_token(material.purl)}', index)
        if material.cpe:
            add_to_bucket(f'cpe:{_norm_token(material.cpe)}', index)
        if material.name:
            coordinate = '|'.join((
                _norm_token(material.group), _norm_token(material.name), _norm_token(material.version or '')
            ))
            add_to_bucket(f'coordinates:{coordinate}', index)

    groups: Dict[int, List[int]] = {}
    for index in range(len(refs)):
        groups.setdefault(find(index), []).append(index)

    identities: Dict[int, MaterialIdentity] = {}
    for group_number, indices in enumerate(sorted(groups.values(), key=lambda items: min(items)), start=1):
        group_id = f'material-group-{group_number:03d}'
        representative_index = max(indices, key=lambda index: _identity_score(refs[index].material))
        representative = refs[representative_index].material
        aliases = set()
        for index in indices:
            material = refs[index].material
            aliases.update(value for value in (
                material.material_id, material.purl, material.cpe,
                f'{material.group}/{material.name}' if material.group else material.name,
            ) if value)
        identities[representative_index] = MaterialIdentity(
            group_id=group_id,
            material_id=representative.material_id,
            group=representative.group,
            name=representative.name,
            version=representative.version,
            purl=representative.purl,
            cpe=representative.cpe,
            aliases=tuple(sorted(aliases)),
        )

    result: List[MaterialIdentity] = []
    for index in range(len(refs)):
        root = find(index)
        representative_index = max(groups[root], key=lambda item: _identity_score(refs[item].material))
        result.append(identities[representative_index])
    return result


class ComplianceWriteOffEntry:
    """Independent entry point for reconciling multiple CycloneDX manifests."""

    def process(
        self,
        manifests: Iterable[Any],
        *,
        evidence: Iterable[Union[LicenseCoverageEvidence, Mapping[str, Any]]] = (),
        chains: Iterable[Union[SourceChain, ChainHop, Mapping[str, Any], Iterable[Mapping[str, Any]]]] = (),
        confirmed_quantities: Optional[Mapping[str, Any]] = None,
    ) -> WriteOffReport:
        manifest_items = tuple(manifests)
        registry = _PartyRegistry()
        evidence_records = self._coerce_evidence(evidence, registry)
        chain_records = self._coerce_chains(chains, registry)
        global_quantities = dict(confirmed_quantities or {})

        declarations: List[Declaration] = []
        issues: List[ReconciliationIssue] = []
        refs: List[_Reference] = []
        summaries: List[ManifestSummary] = []
        seen_manifest_ids: Dict[str, int] = {}

        for manifest_index, item in enumerate(manifest_items):
            loaded = _load_manifest(item, manifest_index)
            summaries.append(ManifestSummary(
                manifest_id=loaded.source_id,
                label=loaded.label,
                component_count=len(list(loaded.bom._get_all_components())) if loaded.bom is not None else 0,
                input_kind=loaded.input_kind,
            ))
            if loaded.source_id in seen_manifest_ids:
                issues.append(ReconciliationIssue(
                    code='duplicate-manifest-id',
                    severity='warning',
                    message=(
                        f'Manifest ID {loaded.source_id!r} is used more than once; '
                        'chain matching may be ambiguous.'
                    ),
                    manifest_id=loaded.source_id,
                ))
            seen_manifest_ids[loaded.source_id] = manifest_index

            evidence_records.extend(self._coerce_evidence(loaded.evidence, registry))
            if loaded.chain is not None:
                chain_records.append(loaded.chain)
                self._register_chain(loaded.chain, registry)
            quantities = dict(global_quantities)
            quantities.update(loaded.quantities)
            refs.extend(self._extract_manifest(
                loaded=loaded,
                manifest_index=manifest_index,
                quantities=quantities,
                declarations=declarations,
                issues=issues,
                registry=registry,
            ))

        self._attach_chains(refs, chain_records, declarations, issues, registry)
        material_groups = _group_material_references(refs)
        responsibilities = [
            self._resolve_responsibility(ref, registry, issues)
            for ref in refs
        ]

        remaining_capacity: Dict[str, Optional[Decimal]] = {
            item.evidence_id: item.covered_quantity for item in evidence_records
        }
        lines: List[WriteOffLine] = []
        line_refs: List[_Reference] = []
        for line_index, ref in enumerate(refs):
            group = material_groups[line_index]
            responsible_party, basis, accounting_status, reasons = responsibilities[line_index]
            coverage = self._assess_coverage(ref, group, evidence_records, remaining_capacity, issues)
            if coverage.status == CoverageStatus.PARTIALLY_COVERED:
                reasons = (*reasons, 'License evidence covers only part of the confirmed quantity.')
            line = WriteOffLine(
                line_id=f'L{line_index + 1:04d}',
                material=group,
                reference_id=ref.reference_id,
                manifest_id=ref.manifest_id,
                manifest_label=ref.manifest_label,
                batch=ref.batch,
                quantity=ref.quantity,
                responsible_party=responsible_party,
                responsibility_basis=basis,
                accounting_status=accounting_status,
                coverage=coverage,
                chain=tuple(hop for chain in ref.chains for hop in sorted(chain.hops, key=lambda hop: hop.sequence)),
                declaration_ids=tuple(ref.declaration_ids),
                reasons=tuple(reasons),
            )
            lines.append(line)
            line_refs.append(ref)

        accounts = self._build_accounts(lines, line_refs)
        report_chains = self._report_chains(refs)
        total_quantity = sum((line.quantity or Decimal(0) for line in lines), Decimal(0))
        coverage_counts: Dict[str, int] = {}
        status_counts: Dict[str, int] = {}
        for line in lines:
            coverage_counts[line.coverage.status.value] = coverage_counts.get(line.coverage.status.value, 0) + 1
            status_counts[line.accounting_status.value] = status_counts.get(line.accounting_status.value, 0) + 1

        summary = {
            'manifest_count': len(summaries),
            'reference_count': len(lines),
            'account_count': len(accounts),
            'declaration_count': len(declarations),
            'party_count': len(registry.parties()),
            'chain_count': len(report_chains),
            'evidence_count': len(evidence_records),
            'issue_count': len(issues),
            'total_confirmed_quantity': str(total_quantity),
            'accounting_status_counts': status_counts,
            'coverage_status_counts': coverage_counts,
        }
        return WriteOffReport(
            lines=tuple(lines),
            accounts=tuple(accounts),
            declarations=tuple(declarations),
            parties=registry.parties(),
            chains=report_chains,
            evidence=tuple(evidence_records),
            issues=tuple(issues),
            manifests=tuple(summaries),
            summary=summary,
        )

    def write_off(self, manifests: Iterable[Any], **kwargs: Any) -> WriteOffReport:
        """Alias for :meth:`process` using accounting terminology."""
        return self.process(manifests, **kwargs)

    def reconcile(self, manifests: Iterable[Any], **kwargs: Any) -> WriteOffReport:
        """Alias for :meth:`process` using reconciliation terminology."""
        return self.process(manifests, **kwargs)

    @staticmethod
    def _coerce_evidence(
        records: Iterable[Union[LicenseCoverageEvidence, Mapping[str, Any]]],
        registry: _PartyRegistry,
    ) -> List[LicenseCoverageEvidence]:
        result: List[LicenseCoverageEvidence] = []
        for record in records:
            evidence = LicenseCoverageEvidence.coerce(record)
            registry.register(evidence.party)
            result.append(evidence)
        return result

    @staticmethod
    def _coerce_chains(
        records: Iterable[Union[SourceChain, ChainHop, Mapping[str, Any], Iterable[Mapping[str, Any]]]],
        registry: _PartyRegistry,
    ) -> List[SourceChain]:
        result: List[SourceChain] = []
        for index, record in enumerate(records):
            chain = SourceChain.coerce(record, index=index)
            ComplianceWriteOffEntry._register_chain(chain, registry)
            result.append(chain)
        return result

    @staticmethod
    def _register_chain(chain: SourceChain, registry: _PartyRegistry) -> None:
        for hop in chain.hops:
            registry.register(hop.source_party)
            registry.register(hop.target_party)

    def _add_declaration(
        self,
        declarations: List[Declaration],
        *,
        manifest_id: str,
        location: str,
        kind: str,
        statement: str,
        reference_id: Optional[str] = None,
        party: Optional[Party] = None,
        evidence_id: Optional[str] = None,
        url: Optional[str] = None,
        verified: Optional[bool] = None,
        details: Optional[Mapping[str, Any]] = None,
    ) -> str:
        declaration_id = f'D{len(declarations) + 1:04d}'
        declarations.append(Declaration(
            declaration_id=declaration_id,
            manifest_id=manifest_id,
            reference_id=reference_id,
            location=location,
            kind=kind,
            statement=statement,
            party=party,
            evidence_id=evidence_id,
            url=url,
            verified=verified,
            details=dict(details or {}),
        ))
        return declaration_id

    def _extract_manifest(  # noqa: C901
        self,
        *,
        loaded: _LoadedManifest,
        manifest_index: int,
        quantities: Mapping[str, Any],
        declarations: List[Declaration],
        issues: List[ReconciliationIssue],
        registry: _PartyRegistry,
    ) -> List[_Reference]:
        bom = loaded.bom
        if bom is None:
            return []
        manifest_party: Optional[Party] = None
        if bom.metadata.supplier is not None:
            manifest_party = registry.register(Party.coerce(
                bom.metadata.supplier, role=PartyRole.SUPPLIER,
                source=f'{loaded.source_id}:metadata.supplier',
            ))
            self._add_declaration(
                declarations,
                manifest_id=loaded.source_id,
                location='metadata.supplier',
                kind='manifest-supplier',
                statement=f'CycloneDX manifest supplier declaration: {manifest_party.name}',
                party=manifest_party,
            )
        if bom.metadata.manufacturer is not None:
            manufacturer_party = registry.register(Party.coerce(
                bom.metadata.manufacturer, role=PartyRole.MANUFACTURER,
                source=f'{loaded.source_id}:metadata.manufacturer',
            ))
            if manifest_party is None:
                manifest_party = manufacturer_party
            self._add_declaration(
                declarations,
                manifest_id=loaded.source_id,
                location='metadata.manufacturer',
                kind='manifest-manufacturer',
                statement=f'CycloneDX manifest manufacturer declaration: {manufacturer_party.name}',
                party=manufacturer_party,
            )

        refs: List[_Reference] = []
        components = list(dict.fromkeys(bom._get_all_components()))
        for component_index, component in enumerate(components, start=1):
            properties = _property_map(component)
            material_id = _property_first(
                properties, 'compliance:material-id', 'compliance:materialId', 'material-id', 'materialId'
            )
            batch = _property_first(
                properties,
                'compliance:batch', 'compliance:batch-id', 'batch-id', 'batch', 'lot-id', 'lot',
            )
            reference_id = _text(getattr(component.bom_ref, 'value', None)) or (
                f'{loaded.source_id}:component:{component_index}'
            )
            quantity = self._resolve_quantity(
                ref_id=reference_id,
                manifest_id=loaded.source_id,
                properties=properties,
                quantities=quantities,
                issues=issues,
            )
            ref = _Reference(
                manifest_id=loaded.source_id,
                manifest_label=loaded.label,
                reference_id=reference_id,
                material=MaterialKey.from_component(component, material_id),
                batch=batch,
                quantity=quantity,
                component=component,
                manifest_party=manifest_party,
                chain_id=_property_first(properties, 'compliance:chain-id', 'chain-id', 'source-chain-id'),
            )

            if component.supplier is not None:
                supplier_party = registry.register(Party.coerce(
                    component.supplier, role=PartyRole.SUPPLIER,
                    source=f'{loaded.source_id}:{reference_id}:supplier',
                ))
                ref.supplier_party = supplier_party
                declaration_id = self._add_declaration(
                    declarations,
                    manifest_id=loaded.source_id,
                    reference_id=reference_id,
                    location='components[].supplier',
                    kind='supplier-declaration',
                    statement=f'Component supplier declaration: {supplier_party.name}',
                    party=supplier_party,
                    details={'supplier_bom_ref': supplier_party.bom_ref},
                )
                ref.declaration_ids.append(declaration_id)

            if component.manufacturer is not None:
                manufacturer_party = registry.register(Party.coerce(
                    component.manufacturer, role=PartyRole.MANUFACTURER,
                    source=f'{loaded.source_id}:{reference_id}:manufacturer',
                ))
                declaration_id = self._add_declaration(
                    declarations,
                    manifest_id=loaded.source_id,
                    reference_id=reference_id,
                    location='components[].manufacturer',
                    kind='manufacturer-declaration',
                    statement=f'Component manufacturer declaration: {manufacturer_party.name}',
                    party=manufacturer_party,
                )
                ref.declaration_ids.append(declaration_id)

            if component.publisher:
                publisher_party = registry.register(Party(
                    id=f'party:{_slug(component.publisher)}',
                    name=component.publisher,
                    role=PartyRole.PUBLISHER,
                    source=f'{loaded.source_id}:{reference_id}:publisher',
                ))
                declaration_id = self._add_declaration(
                    declarations,
                    manifest_id=loaded.source_id,
                    reference_id=reference_id,
                    location='components[].publisher',
                    kind='publisher-declaration',
                    statement=f'Component publisher declaration: {component.publisher}',
                    party=publisher_party,
                )
                ref.declaration_ids.append(declaration_id)

            for license_choice in component.licenses:
                statement = _license_statement(license_choice)
                if not statement:
                    continue
                declaration_id = self._add_declaration(
                    declarations,
                    manifest_id=loaded.source_id,
                    reference_id=reference_id,
                    location='components[].licenses',
                    kind='license-declaration',
                    statement=statement,
                    party=ref.supplier_party or manifest_party,
                    details={
                        'license_id': getattr(license_choice, 'id', None),
                        'license_name': getattr(license_choice, 'name', None),
                        'expression': getattr(license_choice, 'value', None),
                    },
                )
                ref.declaration_ids.append(declaration_id)

            for external_reference in component.external_references:
                external_properties = _property_map(external_reference)
                url = _text(getattr(getattr(external_reference, 'url', None), '__str__', lambda: None)()) or _text(
                    getattr(external_reference, 'url', None)
                )
                comment = _text(getattr(external_reference, 'comment', None))
                reference_type = _text(getattr(getattr(external_reference, 'type', None), 'value', None)) or 'other'
                statement = comment or url or f'External reference of type {reference_type}'
                declaration_id = self._add_declaration(
                    declarations,
                    manifest_id=loaded.source_id,
                    reference_id=reference_id,
                    location='components[].externalReferences[]',
                    kind=f'external-reference:{reference_type}',
                    statement=statement,
                    party=ref.supplier_party or manifest_party,
                    url=url,
                    details={'external_reference_type': reference_type},
                )
                ref.declaration_ids.append(declaration_id)
                proof = self._proof_from_external_reference(
                    external_reference=external_reference,
                    properties=external_properties,
                    reference_id=reference_id,
                    manifest_id=loaded.source_id,
                    material_id=material_id,
                    batch=batch,
                )
                if proof is not None:
                    ref.proofs.append(proof)

            property_proof = self._proof_from_properties(
                properties=properties,
                reference_id=reference_id,
                manifest_id=loaded.source_id,
                material_id=material_id,
                batch=batch,
            )
            if property_proof is not None:
                ref.proofs.append(property_proof)

            chain_json = _property_first(properties, 'compliance:source-chain', 'source-chain')
            if chain_json:
                try:
                    chain_data = json.loads(chain_json)
                    embedded_chain = SourceChain.coerce(chain_data, index=component_index)
                    self._register_chain(embedded_chain, registry)
                    ref.embedded_chains.append(embedded_chain)
                except (json.JSONDecodeError, WriteOffInputError) as exc:
                    issues.append(ReconciliationIssue(
                        code='invalid-embedded-source-chain',
                        severity='warning',
                        message=f'Embedded source chain for {reference_id} could not be parsed: {exc}',
                        manifest_id=loaded.source_id,
                        reference_id=reference_id,
                    ))
            refs.append(ref)
        return refs

    @staticmethod
    def _resolve_quantity(
        *,
        ref_id: str,
        manifest_id: str,
        properties: Mapping[str, List[str]],
        quantities: Mapping[str, Any],
        issues: List[ReconciliationIssue],
    ) -> Optional[Decimal]:
        override_keys = (f'{manifest_id}:{ref_id}', ref_id)
        for key in override_keys:
            if key in quantities and quantities[key] is not None:
                try:
                    return _decimal(quantities[key], 'confirmed quantity')
                except WriteOffInputError as exc:
                    issues.append(ReconciliationIssue(
                        code='invalid-confirmed-quantity',
                        severity='error',
                        message=str(exc),
                        manifest_id=manifest_id,
                        reference_id=ref_id,
                    ))
                    return None
        raw_quantity = _property_first(
            properties,
            'compliance:confirmed-quantity', 'compliance:quantity', 'confirmed-quantity', 'quantity', 'qty',
        )
        if raw_quantity is None:
            return None
        try:
            return _decimal(raw_quantity, 'confirmed quantity')
        except WriteOffInputError as exc:
            issues.append(ReconciliationIssue(
                code='invalid-confirmed-quantity',
                severity='error',
                message=str(exc),
                manifest_id=manifest_id,
                reference_id=ref_id,
            ))
            return None

    @staticmethod
    def _proof_from_properties(
        *,
        properties: Mapping[str, List[str]],
        reference_id: str,
        manifest_id: str,
        material_id: Optional[str],
        batch: Optional[str],
    ) -> Optional[ResaleProof]:
        proof_id = _property_first(properties, 'compliance:proof-id', 'proof-id')
        proof_type_raw = _property_first(properties, 'compliance:proof-type', 'proof-type')
        resale_flag = _property_first(properties, 'compliance:resale-proof', 'resale-proof')
        if not any((proof_id, proof_type_raw, resale_flag)):
            return None
        if proof_type_raw:
            kind = _coerce_proof_kind(proof_type_raw, ProofKind.OTHER)
        elif resale_flag is not None and _as_bool(resale_flag, default=False):
            kind = ProofKind.RESALE
        else:
            kind = ProofKind.OTHER
        verified_raw = _property_first(properties, 'compliance:proof-verified', 'proof-verified', 'verified')
        return ResaleProof(
            proof_id=proof_id or f'proof:{reference_id}:property',
            kind=kind,
            verified=_as_bool(verified_raw, default=True) if verified_raw is not None else True,
            reference_id=reference_id,
            manifest_id=manifest_id,
            material_id=material_id,
            batch=_property_first(properties, 'compliance:proof-batch', 'proof-batch') or batch,
            quantity=_decimal(
                _property_first(properties, 'compliance:proof-quantity', 'proof-quantity'),
                'proof quantity',
            ),
            document_ref=_property_first(properties, 'compliance:proof-document', 'proof-document', 'proof-url'),
            note=resale_flag or proof_type_raw,
        )

    @staticmethod
    def _proof_from_external_reference(
        *,
        external_reference: Any,
        properties: Mapping[str, List[str]],
        reference_id: str,
        manifest_id: str,
        material_id: Optional[str],
        batch: Optional[str],
    ) -> Optional[ResaleProof]:
        reference_type = _text(getattr(getattr(external_reference, 'type', None), 'value', None)) or 'other'
        url = _text(getattr(external_reference.url, 'value', None)) if hasattr(external_reference, 'url') else None
        if url is None:
            url = _text(external_reference.url) if getattr(external_reference, 'url', None) is not None else None
        comment = _text(getattr(external_reference, 'comment', None))
        combined = f'{reference_type} {comment or ""} {url or ""}'.casefold()
        proof_type_raw = _property_first(properties, 'compliance:proof-type', 'proof-type')
        proof_id = _property_first(properties, 'compliance:proof-id', 'proof-id')
        is_evidence_type = reference_type in {
            'evidence', 'attestation', 'distribution', 'distribution-intake', 'certification-report',
        }
        is_resale_text = any(token in combined for token in ('resale', 'resell', '转售'))
        if not any((proof_type_raw, proof_id, is_evidence_type, is_resale_text)):
            return None
        if proof_type_raw:
            kind = _coerce_proof_kind(proof_type_raw, ProofKind.OTHER)
        elif is_resale_text:
            kind = ProofKind.RESALE
        elif reference_type in {'attestation', 'certification-report'}:
            kind = ProofKind.ATTESTATION
        elif reference_type in {'distribution', 'distribution-intake'}:
            kind = ProofKind.CHAIN
        else:
            kind = ProofKind.OTHER
        verified_raw = _property_first(properties, 'compliance:proof-verified', 'proof-verified', 'verified')
        return ResaleProof(
            proof_id=proof_id or f'proof:{reference_id}:{reference_type}:{_slug(url or comment or reference_type)}',
            kind=kind,
            verified=_as_bool(verified_raw, default=True) if verified_raw is not None else True,
            reference_id=reference_id,
            manifest_id=manifest_id,
            material_id=material_id,
            batch=_property_first(properties, 'compliance:proof-batch', 'proof-batch') or batch,
            document_ref=url,
            note=comment,
        )

    def _attach_chains(  # noqa: C901
        self,
        refs: List[_Reference],
        chain_records: List[SourceChain],
        declarations: List[Declaration],
        issues: List[ReconciliationIssue],
        registry: _PartyRegistry,
    ) -> None:
        chain_declaration_ids: Dict[str, str] = {}
        for ref in refs:
            matched: List[SourceChain] = []
            seen_chain_ids = set()
            for chain in chain_records:
                if not self._chain_matches_reference(chain, ref):
                    continue
                marker = id(chain)
                if marker in seen_chain_ids:
                    continue
                seen_chain_ids.add(marker)
                matched.append(chain)
            for chain in ref.embedded_chains:
                marker = id(chain)
                if marker not in seen_chain_ids:
                    seen_chain_ids.add(marker)
                    matched.append(chain)
            if not matched:
                target = ref.supplier_party or ref.manifest_party or Party(
                    id='party:unidentified', name='Unidentified party', role=PartyRole.UNKNOWN,
                )
                target = registry.register(target) or target
                implicit_hop = ChainHop(
                    sequence=1,
                    target_party=target,
                    chain_id=f'implicit:{ref.reference_id}',
                    manifest_id=ref.manifest_id,
                    reference_id=ref.reference_id,
                    material_id=ref.material.material_id,
                    batch=ref.batch,
                    quantity=ref.quantity,
                    statement='CycloneDX supplier/manifest declaration',
                )
                matched.append(SourceChain(
                    chain_id=f'implicit:{ref.reference_id}',
                    hops=(implicit_hop,),
                    material_id=ref.material.material_id,
                    reference_id=ref.reference_id,
                    manifest_id=ref.manifest_id,
                ))
            ref.chains = matched
            for chain in matched:
                self._register_chain(chain, registry)
                for hop in sorted(chain.hops, key=lambda item: item.sequence):
                    self._add_chain_declarations(
                        ref=ref,
                        chain=chain,
                        hop=hop,
                        declarations=declarations,
                        chain_declaration_ids=chain_declaration_ids,
                    )
            for proof in self._iter_chain_proofs(ref):
                self._check_proof_consistency(ref, proof, issues)

    @staticmethod
    def _chain_matches_reference(chain: SourceChain, ref: _Reference) -> bool:
        if ref.chain_id and chain.chain_id == ref.chain_id:
            return True
        if chain.reference_id:
            if chain.reference_id != ref.reference_id:
                return False
            return not chain.manifest_id or chain.manifest_id == ref.manifest_id
        if chain.material_id and ref.material.material_id == chain.material_id:
            return True
        return False

    def _add_chain_declarations(
        self,
        *,
        ref: _Reference,
        chain: SourceChain,
        hop: ChainHop,
        declarations: List[Declaration],
        chain_declaration_ids: Dict[str, str],
    ) -> None:
        party = hop.target_party or hop.source_party
        statements = []
        if hop.statement:
            statements.append(('source-chain-statement', hop.statement, None, None))
        if hop.note and hop.note != hop.statement:
            statements.append(('source-chain-note', hop.note, None, None))
        if hop.proof is not None:
            proof = hop.proof
            proof_statement = proof.note or f'{proof.kind.value} proof {proof.proof_id}'
            statements.append((
                f'proof:{proof.kind.value}', proof_statement, proof.proof_id, proof.document_ref
            ))
        for kind, statement, evidence_id, url in statements:
            key = '|'.join((chain.chain_id, str(hop.sequence), kind, statement, evidence_id or '', url or ''))
            declaration_id = chain_declaration_ids.get(key)
            if declaration_id is None:
                declaration_id = self._add_declaration(
                    declarations,
                    manifest_id=hop.manifest_id or ref.manifest_id,
                    reference_id=hop.reference_id or ref.reference_id,
                    location=f'sourceChain:{chain.chain_id}.hops[{hop.sequence}]',
                    kind=kind,
                    statement=statement,
                    party=party,
                    evidence_id=evidence_id,
                    url=url,
                    verified=hop.proof.verified if hop.proof is not None else None,
                    details={'chain_id': chain.chain_id, 'hop_sequence': hop.sequence},
                )
                chain_declaration_ids[key] = declaration_id
            if declaration_id not in ref.declaration_ids:
                ref.declaration_ids.append(declaration_id)

    @staticmethod
    def _iter_chain_proofs(ref: _Reference) -> Iterable[ResaleProof]:
        for chain in ref.chains:
            for hop in chain.hops:
                if hop.proof is not None:
                    yield hop.proof
        yield from ref.proofs

    @staticmethod
    def _check_proof_consistency(ref: _Reference, proof: ResaleProof, issues: List[ReconciliationIssue]) -> None:
        if not proof.verified:
            issues.append(ReconciliationIssue(
                code='resale-proof-unverified',
                severity='warning',
                message=f'Resale proof {proof.proof_id} is not verified and cannot establish reseller responsibility.',
                manifest_id=ref.manifest_id,
                reference_id=ref.reference_id,
                details={'proof_id': proof.proof_id},
            ))
        if proof.batch and ref.batch and _norm_token(proof.batch) != _norm_token(ref.batch):
            issues.append(ReconciliationIssue(
                code='resale-proof-batch-mismatch',
                severity='error',
                message=(
                    f'Resale proof {proof.proof_id} covers batch {proof.batch!r}, '
                    f'but reference {ref.reference_id} declares batch {ref.batch!r}.'
                ),
                manifest_id=ref.manifest_id,
                reference_id=ref.reference_id,
                details={'proof_batch': proof.batch, 'reference_batch': ref.batch},
            ))

    def _resolve_responsibility(  # noqa: C901
        self,
        ref: _Reference,
        registry: _PartyRegistry,
        issues: List[ReconciliationIssue],
    ) -> Tuple[Party, str, AccountingStatus, List[str]]:
        hops = [hop for chain in ref.chains for hop in sorted(chain.hops, key=lambda item: item.sequence)]
        verified_resale_hops = [
            (hop, hop.proof)
            for hop in hops
            if hop.proof is not None and hop.proof.verified and hop.proof.kind == ProofKind.RESALE
        ]
        verified_standalone_proofs = [
            proof for proof in ref.proofs if proof.verified and proof.kind == ProofKind.RESALE
        ]
        has_blocking_proof_issue = any(
            issue.code == 'resale-proof-batch-mismatch'
            and issue.reference_id == ref.reference_id
            for issue in issues
        )

        if verified_resale_hops:
            hop, proof = verified_resale_hops[-1]
            party = registry.register(replace(hop.target_party, role=PartyRole.RESELLER)) or hop.target_party
            basis = f'verified-resale-proof:{proof.proof_id}:{party.id}'
            status = AccountingStatus.HELD if has_blocking_proof_issue else AccountingStatus.POSTED
            reasons = [f'Responsible party is the downstream reseller at chain stage {hop.sequence}.']
            if has_blocking_proof_issue:
                reasons.append('Resale proof batch does not match the reference batch.')
            return party, basis, status, reasons

        if verified_standalone_proofs:
            proof = verified_standalone_proofs[-1]
            base_party = ref.supplier_party or ref.manifest_party or Party(
                id='party:unidentified', name='Unidentified party', role=PartyRole.UNKNOWN,
            )
            party = registry.register(replace(base_party, role=PartyRole.RESELLER)) or base_party
            basis = f'verified-resale-proof:{proof.proof_id}:{party.id}'
            status = AccountingStatus.HELD if has_blocking_proof_issue else AccountingStatus.POSTED
            return party, basis, status, ['A standalone verified resale proof is attached to the reference.']

        root_party: Optional[Party] = None
        for hop in hops:
            if hop.source_party is not None:
                root_party = hop.source_party
                break
        if root_party is None and hops:
            root_party = hops[0].target_party
        candidate = ref.supplier_party or root_party or ref.manifest_party
        reasons: List[str] = []
        status = AccountingStatus.POSTED
        if candidate is None:
            candidate = Party(id='party:unidentified', name='Unidentified party', role=PartyRole.UNKNOWN)
            status = AccountingStatus.PENDING
            reasons.append('No supplier, chain, or manifest party can be identified.')
        elif candidate.role in {PartyRole.UNKNOWN, PartyRole.SUPPLIER}:
            candidate = replace(candidate, role=PartyRole.ORIGINAL_SUPPLIER)
            reasons.append('No verified resale proof; the original declaring supplier remains responsible.')
        else:
            reasons.append(f'No verified resale proof; using chain/declared role {candidate.role.value}.')
        party = registry.register(candidate) or candidate
        basis = f'original-declaration-without-resale-proof:{party.id}'
        if ref.quantity is None:
            status = AccountingStatus.PENDING
            reasons.append('Confirmed quantity is missing.')
        unverified_resale = any(
            proof.kind == ProofKind.RESALE and not proof.verified for proof in self._iter_chain_proofs(ref)
        )
        if unverified_resale:
            status = AccountingStatus.HELD
            reasons.append('A resale claim exists but its proof is not verified.')
        return party, basis, status, reasons

    @staticmethod
    def _assess_coverage(
        ref: _Reference,
        group: MaterialIdentity,
        evidence: Sequence[LicenseCoverageEvidence],
        remaining_capacity: Dict[str, Optional[Decimal]],
        issues: List[ReconciliationIssue],
    ) -> CoverageAssessment:
        material_evidence = [item for item in evidence if item.matches_material(group)]
        if ref.quantity is None:
            return CoverageAssessment(
                status=CoverageStatus.QUANTITY_UNCONFIRMED,
                evidence_ids=tuple(item.evidence_id for item in material_evidence),
                requested_quantity=None,
                covered_quantity=Decimal(0),
                message='Quantity was not confirmed; batch coverage cannot be allocated.',
            )
        valid_evidence = [
            item for item in material_evidence if item.is_valid() and item.matches_batch(ref.batch)
        ]
        if not material_evidence:
            return CoverageAssessment(
                status=CoverageStatus.MATERIAL_NOT_EVIDENCED,
                evidence_ids=(),
                requested_quantity=ref.quantity,
                covered_quantity=Decimal(0),
                message='No license evidence is bound to this material identity.',
            )
        if not valid_evidence:
            invalid_evidence = [item for item in material_evidence if not item.is_valid()]
            batch_mismatch = [item for item in material_evidence if item.is_valid()]
            if invalid_evidence and not batch_mismatch:
                status = CoverageStatus.EVIDENCE_INVALID
                message = 'Matching license evidence is revoked, expired, or unverified.'
            else:
                status = CoverageStatus.BATCH_NOT_COVERED
                covered_batches = sorted({batch for item in batch_mismatch for batch in item.batches})
                message = (
                    f'License evidence covers batches {covered_batches!r}; '
                    f'reference batch {ref.batch!r} is outside those batches.'
                )
            return CoverageAssessment(
                status=status,
                evidence_ids=tuple(item.evidence_id for item in material_evidence),
                requested_quantity=ref.quantity,
                covered_quantity=Decimal(0),
                message=message,
            )

        needed = ref.quantity
        allocated = Decimal(0)
        used: List[str] = []
        for item in valid_evidence:
            if needed <= 0:
                break
            capacity = remaining_capacity.get(item.evidence_id)
            if capacity is None:
                use = needed
            else:
                use = min(capacity, needed)
                remaining_capacity[item.evidence_id] = capacity - use
            if use <= 0:
                continue
            allocated += use
            needed -= use
            used.append(item.evidence_id)

        if allocated >= ref.quantity:
            return CoverageAssessment(
                status=CoverageStatus.COVERED,
                evidence_ids=tuple(used),
                requested_quantity=ref.quantity,
                covered_quantity=allocated,
                message='Confirmed quantity is within batch-scoped license evidence.',
            )
        issues.append(ReconciliationIssue(
            code='license-coverage-capacity-exhausted',
            severity='warning',
            message=(
                f'Reference {ref.reference_id} quantity {ref.quantity} exceeds available '
                f'batch license coverage; only {allocated} is covered.'
            ),
            manifest_id=ref.manifest_id,
            reference_id=ref.reference_id,
            material_group_id=group.group_id,
            details={'requested': str(ref.quantity), 'covered': str(allocated)},
        ))
        return CoverageAssessment(
            status=CoverageStatus.PARTIALLY_COVERED,
            evidence_ids=tuple(used),
            requested_quantity=ref.quantity,
            covered_quantity=allocated,
            message='Batch license evidence capacity covers only part of the confirmed quantity.',
        )

    @staticmethod
    def _build_accounts(lines: Sequence[WriteOffLine], refs: Sequence[_Reference]) -> List[AccountBalance]:
        buckets: Dict[Tuple[str, str, str], List[int]] = {}
        for index, line in enumerate(lines):
            key = (line.material.group_id, line.responsible_party.id, line.batch or '')
            buckets.setdefault(key, []).append(index)
        accounts: List[AccountBalance] = []
        for account_number, indices in enumerate(sorted(buckets.values(), key=lambda items: min(items)), start=1):
            first_line = lines[indices[0]]
            quantity = sum((lines[index].quantity or Decimal(0) for index in indices), Decimal(0))
            declaration_ids = set()
            for index in indices:
                declaration_ids.update(lines[index].declaration_ids)
                declaration_ids.update(refs[index].declaration_ids)
            accounts.append(AccountBalance(
                account_id=f'account-{account_number:04d}',
                material=first_line.material,
                responsible_party=first_line.responsible_party,
                batch=first_line.batch,
                quantity=quantity,
                line_ids=tuple(lines[index].line_id for index in indices),
                reference_ids=tuple(lines[index].reference_id for index in indices),
                declaration_ids=tuple(sorted(declaration_ids)),
                line_count=len(indices),
                confirmed_quantity_line_count=sum(lines[index].quantity is not None for index in indices),
                coverage_statuses=tuple(sorted({lines[index].coverage.status.value for index in indices})),
                accounting_statuses=tuple(sorted({lines[index].accounting_status.value for index in indices})),
            ))
        return accounts

    @staticmethod
    def _report_chains(refs: Sequence[_Reference]) -> Tuple[SourceChain, ...]:
        unique: Dict[str, SourceChain] = {}
        for ref in refs:
            for chain in ref.chains:
                key = chain.chain_id
                if key not in unique:
                    unique[key] = chain
        return tuple(unique[key] for key in sorted(unique))


# Public entry points
WriteOffEntry = ComplianceWriteOffEntry


def write_off_cyclonedx_manifests(
    manifests: Iterable[Any],
    *,
    evidence: Iterable[Union[LicenseCoverageEvidence, Mapping[str, Any]]] = (),
    chains: Iterable[Union[SourceChain, ChainHop, Mapping[str, Any], Iterable[Mapping[str, Any]]]] = (),
    confirmed_quantities: Optional[Mapping[str, Any]] = None,
) -> WriteOffReport:
    """Process multiple CycloneDX manifests through an independent write-off entry."""
    return ComplianceWriteOffEntry().process(
        manifests,
        evidence=evidence,
        chains=chains,
        confirmed_quantities=confirmed_quantities,
    )


def reconcile_cyclonedx_manifests(
    manifests: Iterable[Any],
    *,
    evidence: Iterable[Union[LicenseCoverageEvidence, Mapping[str, Any]]] = (),
    chains: Iterable[Union[SourceChain, ChainHop, Mapping[str, Any], Iterable[Mapping[str, Any]]]] = (),
    confirmed_quantities: Optional[Mapping[str, Any]] = None,
) -> WriteOffReport:
    """Alias for :func:`write_off_cyclonedx_manifests`."""
    return write_off_cyclonedx_manifests(
        manifests, evidence=evidence, chains=chains, confirmed_quantities=confirmed_quantities
    )


def write_off_manifest_records(request: Mapping[str, Any]) -> WriteOffReport:
    """Process a request mapping containing ``manifests`` and optional sidecars."""
    return write_off_cyclonedx_manifests(
        request.get('manifests', ()),
        evidence=request.get('evidence', ()),
        chains=request.get('chains', ()),
        confirmed_quantities=request.get('confirmed_quantities') or request.get('confirmedQuantities'),
    )


write_off = write_off_cyclonedx_manifests
write_off_manifests = write_off_cyclonedx_manifests
reconcile_manifests = reconcile_cyclonedx_manifests
