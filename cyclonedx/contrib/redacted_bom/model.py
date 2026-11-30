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

"""Models for redacted BOMs and their public witnesses."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from hashlib import sha256
from json import dumps as json_dumps, loads as json_loads
from typing import Any, Optional

from ...model.bom import Bom
from ._canonical import canonical_json, digest
from .exceptions import (
    InvalidRedactionPolicyException,
    WitnessFormatException,
    WitnessVerificationException,
)
from .licenses import LicenseRiskPolicy
from .merkle import MerkleProof

__all__ = [
    'WITNESS_SCHEMA',
    'ApprovedGroup',
    'RedactionPolicy',
    'WitnessScope',
    'WitnessGroup',
    'WitnessNode',
    'WitnessEdge',
    'UnknownNode',
    'GroupBinding',
    'WitnessAssertion',
    'PublicWitness',
    'VerificationReport',
    'RedactionLedger',
    'RedactedBom',
]

WITNESS_SCHEMA = 'urn:cyclonedx:contrib:redacted-witness:1'


@dataclass(frozen=True)
class ApprovedGroup:
    """A group approved for external disclosure, with its private members."""

    id: str
    members: tuple[str, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, 'members', tuple(self.members))
        if not self.id or not self.id.strip():
            raise InvalidRedactionPolicyException('approved group id must be non-empty')
        if not self.members:
            raise InvalidRedactionPolicyException(f'approved group {self.id!r} has no members')
        if len(set(self.members)) != len(self.members):
            raise InvalidRedactionPolicyException(f'approved group {self.id!r} contains duplicate members')


@dataclass(frozen=True)
class RedactionPolicy:
    """Policy controlling which components are published and how identities are hidden.

    ``salt`` is a secret.  It is never serialized and must not be sent to the
    reviewing party.  ``key_id`` is a one-way fingerprint that lets the auditor
    select the right secret without disclosing it.
    """

    groups: tuple[ApprovedGroup, ...]
    salt: bytes = field(repr=False)
    risk_policy: LicenseRiskPolicy = field(default_factory=LicenseRiskPolicy)
    strict: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(self, 'groups', tuple(self.groups))
        if not isinstance(self.salt, bytes) or len(self.salt) < 16:
            raise InvalidRedactionPolicyException('salt must be at least 16 bytes')
        if not self.groups:
            raise InvalidRedactionPolicyException('at least one approved group is required')
        group_ids = [group.id for group in self.groups]
        if len(set(group_ids)) != len(group_ids):
            raise InvalidRedactionPolicyException('approved group ids must be unique')
        members = [member for group in self.groups for member in group.members]
        if len(set(members)) != len(members):
            raise InvalidRedactionPolicyException('a component cannot belong to more than one approved group')

    @classmethod
    def from_members(cls, groups: Mapping[str, Iterable[str]], *,
                     salt: bytes, risk_policy: Optional[LicenseRiskPolicy] = None,
                     strict: bool = True) -> 'RedactionPolicy':
        return cls(
            groups=tuple(ApprovedGroup(id=group_id, members=tuple(members)) for group_id, members in groups.items()),
            salt=salt, risk_policy=risk_policy or LicenseRiskPolicy(), strict=strict,
        )

    @property
    def key_id(self) -> str:
        return sha256(b'cdx-redacted-salt-id\x00' + self.salt).hexdigest()[:16]

    def group_for(self, bom_ref: str) -> Optional[str]:
        for group in self.groups:
            if bom_ref in group.members:
                return group.id
        return None


@dataclass(frozen=True)
class WitnessScope:
    """What part of the source BOM the witness covers."""

    mode: str
    node_count: int
    edge_count: int
    elided_nodes: int
    elided_edges: int
    unknown_nodes: int
    assertion_count: int

    def to_dict(self) -> dict[str, Any]:
        return {
            'mode': self.mode,
            'nodeCount': self.node_count,
            'edgeCount': self.edge_count,
            'elidedNodes': self.elided_nodes,
            'elidedEdges': self.elided_edges,
            'unknownNodes': self.unknown_nodes,
            'assertionCount': self.assertion_count,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> 'WitnessScope':
        return cls(
            mode=str(data['mode']),
            node_count=int(data['nodeCount']), edge_count=int(data['edgeCount']),
            elided_nodes=int(data.get('elidedNodes', 0)), elided_edges=int(data.get('elidedEdges', 0)),
            unknown_nodes=int(data.get('unknownNodes', 0)), assertion_count=int(data.get('assertionCount', 0)),
        )


@dataclass(frozen=True)
class WitnessGroup:
    """The public commitment and Merkle root of one approved group."""

    id: str
    root: str
    commitment: str
    member_count: int

    def to_dict(self) -> dict[str, Any]:
        return {
            'id': self.id, 'root': self.root, 'commitment': self.commitment, 'memberCount': self.member_count,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> 'WitnessGroup':
        return cls(
            id=str(data['id']), root=str(data['root']), commitment=str(data['commitment']),
            member_count=int(data['memberCount']),
        )


@dataclass(frozen=True)
class WitnessNode:
    """A component identity replaced by a keyed commitment and group proof."""

    subject: str
    group: str
    identity_commitment: str
    membership: MerkleProof
    licenses: tuple[str, ...]
    license_state: str
    obligation: str
    license_keys: tuple[str, ...]
    unknown_terms: tuple[str, ...]
    unknown_reason: Optional[str]

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            'subject': self.subject,
            'group': self.group,
            'identityCommitment': self.identity_commitment,
            'membership': self.membership.to_dict(),
            'licenses': list(self.licenses),
            'licenseState': self.license_state,
            'obligation': self.obligation,
            'licenseKeys': list(self.license_keys),
            'unknownTerms': list(self.unknown_terms),
        }
        if self.unknown_reason is not None:
            data['unknownReason'] = self.unknown_reason
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> 'WitnessNode':
        membership = data.get('membership')
        if not isinstance(membership, dict):
            raise WitnessFormatException('node membership must be an object')
        return cls(
            subject=str(data['subject']), group=str(data['group']),
            identity_commitment=str(data['identityCommitment']),
            membership=MerkleProof.from_dict(membership),
            licenses=tuple(sorted(str(v).strip() for v in _list(data, 'licenses'))),
            license_state=str(data['licenseState']), obligation=str(data['obligation']),
            license_keys=tuple(sorted(str(v).strip() for v in _list(data, 'licenseKeys'))),
            unknown_terms=tuple(sorted(str(v).strip() for v in _list(data, 'unknownTerms'))),
            unknown_reason=_optional_str(data, 'unknownReason'),
        )


@dataclass(frozen=True)
class WitnessEdge:
    """One preserved dependency connection and its computed review result."""

    id: str
    source: str
    target: str
    source_obligation: str
    target_obligation: str
    risk: Optional[str]
    rule: Optional[str]
    digest: str

    def payload(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            'source': self.source, 'target': self.target,
            'sourceObligation': self.source_obligation, 'targetObligation': self.target_obligation,
        }
        if self.risk is not None:
            data['risk'] = self.risk
        if self.rule is not None:
            data['rule'] = self.rule
        return data

    def to_dict(self) -> dict[str, Any]:
        data = self.payload()
        data['id'] = self.id
        data['digest'] = self.digest
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> 'WitnessEdge':
        return cls(
            id=str(data['id']), source=str(data['source']), target=str(data['target']),
            source_obligation=str(data['sourceObligation']), target_obligation=str(data['targetObligation']),
            risk=_optional_str(data, 'risk'), rule=_optional_str(data, 'rule'), digest=str(data['digest']),
        )


@dataclass(frozen=True)
class UnknownNode:
    """An unknown license term that participated in the computation."""

    subject: str
    group: str
    state: str
    terms: tuple[str, ...]
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            'subject': self.subject, 'group': self.group, 'state': self.state,
            'terms': list(self.terms), 'reason': self.reason,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> 'UnknownNode':
        return cls(
            subject=str(data['subject']), group=str(data['group']), state=str(data['state']),
            terms=tuple(sorted(str(v) for v in _list(data, 'terms'))), reason=str(data['reason']),
        )


@dataclass(frozen=True)
class GroupBinding:
    """An assertion subject's inclusion proof in an approved group."""

    group: str
    role: str
    subject: str
    identity_commitment: str
    group_root: str
    group_commitment: str
    membership: MerkleProof

    def to_dict(self) -> dict[str, Any]:
        return {
            'group': self.group, 'role': self.role, 'subject': self.subject,
            'identityCommitment': self.identity_commitment,
            'groupRoot': self.group_root, 'groupCommitment': self.group_commitment,
            'membership': self.membership.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> 'GroupBinding':
        membership = data.get('membership')
        if not isinstance(membership, dict):
            raise WitnessFormatException('binding membership must be an object')
        return cls(
            group=str(data['group']), role=str(data['role']), subject=str(data['subject']),
            identity_commitment=str(data['identityCommitment']), group_root=str(data['groupRoot']),
            group_commitment=str(data['groupCommitment']), membership=MerkleProof.from_dict(membership),
        )


@dataclass(frozen=True)
class WitnessAssertion:
    """A public conclusion bound to one or more approved groups."""

    id: str
    kind: str
    severity: str
    rule: str
    subject: str
    groups: tuple[str, ...]
    bindings: tuple[GroupBinding, ...]
    edge: Optional[str]
    message: str
    digest: str

    def payload(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            'kind': self.kind, 'severity': self.severity, 'rule': self.rule,
            'subject': self.subject, 'groups': list(self.groups),
            'bindings': [binding.to_dict() for binding in self.bindings],
            'message': self.message,
        }
        if self.edge is not None:
            data['edge'] = self.edge
        return data

    def to_dict(self) -> dict[str, Any]:
        data = self.payload()
        data['id'] = self.id
        data['digest'] = self.digest
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> 'WitnessAssertion':
        bindings = data.get('bindings')
        if not isinstance(bindings, list):
            raise WitnessFormatException('assertion bindings must be a list')
        return cls(
            id=str(data['id']), kind=str(data['kind']), severity=str(data['severity']),
            rule=str(data['rule']), subject=str(data['subject']),
            groups=tuple(sorted(str(v) for v in _list(data, 'groups'))),
            bindings=tuple(GroupBinding.from_dict(_mapping_item(v, 'binding')) for v in bindings),
            edge=_optional_str(data, 'edge'), message=str(data['message']), digest=str(data['digest']),
        )


@dataclass(frozen=True)
class PublicWitness:
    """A self-describing, serializable witness for a redacted BOM."""

    issued_at: str
    key_id: str
    scope: WitnessScope
    policy: dict[str, Any]
    policy_digest: str
    group_manifest_digest: str
    license_summary: dict[str, Any]
    license_summary_digest: str
    groups: tuple[WitnessGroup, ...]
    nodes: tuple[WitnessNode, ...]
    edges: tuple[WitnessEdge, ...]
    unknowns: tuple[UnknownNode, ...]
    assertions: tuple[WitnessAssertion, ...]
    topology_digest: str
    conclusion_digest: str
    witness_digest: str
    schema: str = WITNESS_SCHEMA

    def payload(self) -> dict[str, Any]:
        return {
            'schema': self.schema,
            'issuedAt': self.issued_at,
            'keyId': self.key_id,
            'scope': self.scope.to_dict(),
            'policy': self.policy,
            'policyDigest': self.policy_digest,
            'groupManifestDigest': self.group_manifest_digest,
            'licenseSummary': self.license_summary,
            'licenseSummaryDigest': self.license_summary_digest,
            'groups': [group.to_dict() for group in self.groups],
            'nodes': [node.to_dict() for node in self.nodes],
            'edges': [edge.to_dict() for edge in self.edges],
            'unknowns': [unknown.to_dict() for unknown in self.unknowns],
            'assertions': [assertion.to_dict() for assertion in self.assertions],
            'topologyDigest': self.topology_digest,
            'conclusionDigest': self.conclusion_digest,
        }

    def to_dict(self) -> dict[str, Any]:
        data = self.payload()
        data['witnessDigest'] = self.witness_digest
        return data

    def to_json(self, *, indent: Optional[int] = None) -> str:
        return json_dumps(self.to_dict(), ensure_ascii=False, indent=indent)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> 'PublicWitness':
        scope = data.get('scope')
        policy = data.get('policy')
        summary = data.get('licenseSummary')
        if not isinstance(scope, dict) or not isinstance(policy, dict) or not isinstance(summary, dict):
            raise WitnessFormatException('scope, policy, and licenseSummary must be objects')
        return cls(
            issued_at=str(data['issuedAt']), key_id=str(data['keyId']), scope=WitnessScope.from_dict(scope),
            policy=dict(policy), policy_digest=str(data['policyDigest']), license_summary=dict(summary),
            group_manifest_digest=str(data['groupManifestDigest']),
            license_summary_digest=str(data['licenseSummaryDigest']),
            groups=tuple(WitnessGroup.from_dict(_mapping_item(v, 'group')) for v in _list(data, 'groups')),
            nodes=tuple(WitnessNode.from_dict(_mapping_item(v, 'node')) for v in _list(data, 'nodes')),
            edges=tuple(WitnessEdge.from_dict(_mapping_item(v, 'edge')) for v in _list(data, 'edges')),
            unknowns=tuple(UnknownNode.from_dict(_mapping_item(v, 'unknown')) for v in _list(data, 'unknowns')),
            assertions=tuple(
                WitnessAssertion.from_dict(_mapping_item(v, 'assertion')) for v in _list(data, 'assertions')
            ),
            topology_digest=str(data['topologyDigest']),
            conclusion_digest=str(data['conclusionDigest']),
            witness_digest=str(data['witnessDigest']),
            schema=str(data.get('schema', WITNESS_SCHEMA)),
        )

    @classmethod
    def from_json(cls, value: str) -> 'PublicWitness':
        parsed = json_loads(value)
        if not isinstance(parsed, dict):
            raise WitnessFormatException('witness JSON must be an object')
        return cls.from_dict(parsed)

    def compute_digest(self) -> str:
        return digest(self.payload())


@dataclass(frozen=True)
class VerificationReport:
    """Result of checking a public witness."""

    ok: bool
    errors: tuple[str, ...]
    recomputed: dict[str, Any] = field(default_factory=dict)

    def raise_for_errors(self) -> None:
        if not self.ok:
            raise WitnessVerificationException('; '.join(self.errors))


@dataclass(frozen=True)
class RedactionLedger:
    """Auditor-only mapping between public subjects and private identities."""

    salt: bytes = field(repr=False)
    token_to_ref: Mapping[str, str]
    ref_to_token: Mapping[str, str]
    group_members: Mapping[str, tuple[str, ...]]

    def resolve(self, subject: str) -> str:
        return self.token_to_ref[subject]


@dataclass
class RedactedBom:
    """A redacted CycloneDX BOM bundled with its public witness."""

    bom: Bom
    witness: PublicWitness
    ledger: RedactionLedger = field(repr=False)

    def to_bundle(self) -> dict[str, Any]:
        from ...output.json import JsonV1Dot7

        bom_json = json_loads(JsonV1Dot7(self.bom).output_as_string())
        return {'bom': bom_json, 'witness': self.witness.to_dict()}

    def to_json(self, *, indent: Optional[int] = None) -> str:
        return json_dumps(self.to_bundle(), ensure_ascii=False, indent=indent)


def _list(data: Mapping[str, Any], key: str) -> list[Any]:
    value = data.get(key)
    if not isinstance(value, list):
        raise WitnessFormatException(f'{key!r} must be a list')
    return value


def _mapping_item(value: Any, name: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        raise WitnessFormatException(f'{name} must be an object')
    return value


def _optional_str(data: Mapping[str, Any], key: str) -> Optional[str]:
    value = data.get(key)
    return None if value is None else str(value)


def canonical_witness_payload(witness: PublicWitness) -> str:
    """Expose canonical JSON for debugging and out-of-band digest comparison."""
    return canonical_json(witness.payload())
