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

"""Build, redact, and verify public witnesses for license review."""

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import replace
from datetime import datetime, timezone
from hashlib import sha256
from typing import Any, Optional
from uuid import UUID

from ...model import Property
from ...model.bom import Bom, BomMetaData
from ...model.bom_ref import BomRef
from ...model.component import Component
from ...model.dependency import Dependency
from ...model.license import DisjunctiveLicense, License, LicenseExpression
from ._canonical import canonical_json, digest, keyed_digest
from .exceptions import (
    DuplicateComponentException,
    RedactedBomException,
    UnassignedComponentException,
    UnknownGroupMemberException,
    UnresolvedDependencyException,
)
from .licenses import (
    ConnectionRisk,
    LicenseProfile,
    LicenseRiskPolicy,
    LicenseState,
)
from .merkle import (
    MerkleProof,
    build_merkle_proof,
    build_merkle_root,
    verify_merkle_proof,
)
from .model import (
    WITNESS_SCHEMA,
    GroupBinding,
    PublicWitness,
    RedactedBom,
    RedactionLedger,
    RedactionPolicy,
    UnknownNode,
    VerificationReport,
    WitnessAssertion,
    WitnessEdge,
    WitnessGroup,
    WitnessNode,
    WitnessScope,
)

__all__ = ['build_public_witness', 'redact_bom', 'verify_public_witness', 'verify_redacted_bom']


def build_public_witness(bom: Bom, policy: RedactionPolicy, *,
                         issued_at: Optional[datetime] = None) -> PublicWitness:
    """Build a public witness over the components approved by ``policy``."""
    return _build(bom, policy, issued_at)[0]


def redact_bom(bom: Bom, policy: RedactionPolicy, *,
               issued_at: Optional[datetime] = None) -> RedactedBom:
    """Build a redacted CycloneDX BOM and its public witness."""
    witness, ledger, components, tokens = _build(bom, policy, issued_at)
    nodes_by_subject = {node.subject: node for node in witness.nodes}
    redacted_components = {
        ref: _redacted_component(component, nodes_by_subject[tokens[ref]], witness.witness_digest)
        for ref, component in components.items()
    }
    root = None
    root_ref = None
    if bom.metadata.component is not None:
        root_ref = bom.metadata.component.bom_ref.value
        root = redacted_components.get(root_ref or '')
    metadata = BomMetaData(
        timestamp=_parse_issued_at(witness.issued_at),
        component=root,
        properties=_witness_properties(witness),
    )
    redacted_component_list = [
        component for ref, component in redacted_components.items() if ref != root_ref
    ]
    redacted = Bom(
        components=sorted(redacted_component_list, key=lambda item: item.name),
        metadata=metadata,
        dependencies=_redacted_dependencies(witness),
        serial_number=UUID(bytes=sha256(witness.witness_digest.encode('utf-8')).digest()[:16]),
        version=1,
    )
    return RedactedBom(bom=redacted, witness=witness, ledger=ledger)


def verify_public_witness(witness: PublicWitness, *,
                          expected_policy: Optional[LicenseRiskPolicy] = None,
                          expected_witness_digest: Optional[str] = None) -> VerificationReport:
    """Recompute a witness from its public claims and report any mismatch."""
    errors: list[str] = []
    if witness.schema != WITNESS_SCHEMA:
        errors.append(f'unsupported witness schema {witness.schema!r}')
    try:
        witness_policy = LicenseRiskPolicy.from_dict(witness.policy)
    except Exception as exc:  # noqa: BLE001 - malformed witness data is reported, not raised
        return VerificationReport(False, (f'malformed policy: {exc}',))
    if witness_policy.digest != witness.policy_digest:
        errors.append('policy digest does not match the serialized policy')
    policy = expected_policy or witness_policy
    if expected_policy is not None and expected_policy.digest != witness.policy_digest:
        errors.append('policy does not match the caller-pinned policy')
    if expected_witness_digest is not None and expected_witness_digest != witness.witness_digest:
        errors.append('witness digest does not match the caller-pinned digest')

    try:
        observed = _verify_structure(witness, policy)
        errors.extend(observed.pop('errors'))
    except Exception as exc:  # noqa: BLE001 - a malformed witness must produce a report
        return VerificationReport(False, tuple(errors + [f'verification failed: {exc}']))

    recomputed_digest = witness.compute_digest()
    if recomputed_digest != witness.witness_digest:
        errors.append('witness digest does not match the canonical payload')
    observed['witnessDigest'] = recomputed_digest
    return VerificationReport(not errors, tuple(errors), observed)


def verify_redacted_bom(bom: Bom, witness: PublicWitness, *,
                        expected_policy: Optional[LicenseRiskPolicy] = None,
                        expected_witness_digest: Optional[str] = None) -> VerificationReport:
    """Verify a redacted CycloneDX BOM and its binding to a public witness."""
    report = verify_public_witness(
        witness, expected_policy=expected_policy, expected_witness_digest=expected_witness_digest,
    )
    errors = list(report.errors)
    try:
        _verify_bom_binding(bom, witness, errors)
    except Exception as exc:  # noqa: BLE001 - a malformed bundle must produce a report
        errors.append(f'redacted BOM binding failed: {exc}')
    return VerificationReport(not errors, tuple(errors), report.recomputed)


def _verify_bom_binding(bom: Bom, witness: PublicWitness, errors: list[str]) -> None:
    metadata_properties = {prop.name: prop.value for prop in bom.metadata.properties}
    if metadata_properties.get('cdx:redacted:witness-digest') != witness.witness_digest:
        errors.append('BOM metadata does not carry the witness digest')
    components = _all_components(bom)
    expected_subjects = {node.subject for node in witness.nodes}
    if set(components) != expected_subjects:
        errors.append('BOM component refs do not match the witness subjects')
    for node in witness.nodes:
        component = components.get(node.subject)
        if component is None:
            continue
        _verify_redacted_component(component, node, witness.witness_digest, errors)
    actual_edges = set(_walk_dependencies(bom.dependencies))
    expected_edges = {(edge.source, edge.target) for edge in witness.edges}
    if actual_edges != expected_edges:
        errors.append('BOM dependency edges do not match the witness connections')


def _verify_redacted_component(component: Component, node: WitnessNode,
                               witness_digest: str, errors: list[str]) -> None:
    properties = {prop.name: prop.value for prop in component.properties}
    if properties.get('cdx:redacted:witness-digest') != witness_digest:
        errors.append(f'redacted component {node.subject} carries a different witness digest')
    if component.name != node.subject:
        errors.append(f'redacted component {node.subject} has a different public name')
    if component.group != node.group:
        errors.append(f'redacted component {node.subject} has a different approved group')
    if properties.get('cdx:redacted:identity-commitment') != node.identity_commitment:
        errors.append(f'redacted component {node.subject} has a different identity commitment')
    if properties.get('cdx:redacted:license-state') != node.license_state:
        errors.append(f'redacted component {node.subject} has a different license state')
    if properties.get('cdx:redacted:membership-proof') != canonical_json(node.membership.to_dict()):
        errors.append(f'redacted component {node.subject} has a different membership proof')
    licenses = sorted(_license_text(license_) for license_ in component.licenses)
    if tuple(licenses) != node.licenses:
        errors.append(f'redacted component {node.subject} has different license expressions')


def _license_text(license_: Any) -> str:
    if isinstance(license_, LicenseExpression):
        return license_.value.strip()
    if isinstance(license_, DisjunctiveLicense):
        return (license_.id or license_.name or 'UNKNOWN').strip()
    return 'UNKNOWN'


def _build(bom: Bom, policy: RedactionPolicy, issued_at: Optional[datetime]
           ) -> tuple[PublicWitness, RedactionLedger, dict[str, Component], dict[str, str]]:
    components, elided_nodes, all_refs = _published_components(bom, policy)
    groups, proofs, identities, tokens, group_by_ref = _prepare_groups(policy, components)
    profiles = {ref: policy.risk_policy.profile_from_licenses(component.licenses)
                for ref, component in components.items()}
    nodes = _build_nodes(components, profiles, proofs, identities, tokens, group_by_ref)
    raw_edges, elided_edges = _dependency_edges(bom, set(components), all_refs)
    edges = _build_edges(raw_edges, tokens, profiles, policy.risk_policy)
    assertions = _build_assertions(nodes, edges, groups, policy.risk_policy)
    summary = _license_summary(nodes)
    scope = WitnessScope(
        mode='approved-groups' if policy.strict else 'approved-only-subgraph',
        node_count=len(nodes), edge_count=len(edges),
        elided_nodes=elided_nodes, elided_edges=elided_edges,
        unknown_nodes=sum(1 for node in nodes if node.license_state == LicenseState.UNKNOWN.value),
        assertion_count=len(assertions),
    )
    topology_digest = _topology_digest(nodes, edges)
    conclusion_digest = _conclusion_digest(assertions, policy.risk_policy.digest)
    witness = PublicWitness(
        issued_at=_format_issued_at(issued_at), key_id=policy.key_id, scope=scope,
        policy=policy.risk_policy.to_dict(), policy_digest=policy.risk_policy.digest,
        group_manifest_digest=_group_manifest_digest(groups),
        license_summary=summary, license_summary_digest=digest(summary),
        groups=groups, nodes=nodes, edges=edges,
        unknowns=tuple(_unknowns(nodes)), assertions=assertions,
        topology_digest=topology_digest, conclusion_digest=conclusion_digest,
        witness_digest='',
    )
    witness = replace(witness, witness_digest=witness.compute_digest())
    ledger = RedactionLedger(
        salt=policy.salt,
        token_to_ref={tokens[ref]: ref for ref in components},
        ref_to_token=dict(tokens),
        group_members={group.id: group.members for group in policy.groups},
    )
    return witness, ledger, components, tokens


def _published_components(bom: Bom, policy: RedactionPolicy) -> tuple[dict[str, Component], int, set[str]]:
    all_components = _all_components(bom)
    published: dict[str, Component] = {}
    elided = 0
    missing = 0
    for ref, component in all_components.items():
        group_id = policy.group_for(ref)
        if group_id is None:
            if policy.strict:
                missing += 1
                continue
            elided += 1
            continue
        published[ref] = component
    if missing:
        raise UnassignedComponentException(f'{missing} component(s) are not assigned to an approved group')
    for group in policy.groups:
        for member in group.members:
            if member not in all_components:
                raise UnknownGroupMemberException(
                    f'approved group {group.id!r} references an unknown component {member!r}'
                )
    return published, elided, set(all_components)


def _all_components(bom: Bom) -> dict[str, Component]:
    found: dict[str, Component] = {}
    seen: set[int] = set()
    roots: list[Component] = list(bom.components)
    if bom.metadata.component is not None:
        roots.insert(0, bom.metadata.component)
    for root in roots:
        for component in root.iter_all_nested_components(include_self=True):
            if id(component) in seen:
                continue
            seen.add(id(component))
            ref = component.bom_ref.value
            if not ref:
                raise RedactedBomException('every component needs a non-empty bom-ref')
            if ref in found and found[ref] is not component:
                raise DuplicateComponentException('two components share the same bom-ref')
            found[ref] = component
    return found


def _prepare_groups(policy: RedactionPolicy, components: Mapping[str, Component]
                    ) -> tuple[tuple[WitnessGroup, ...], dict[str, MerkleProof], dict[str, str],
                               dict[str, str], dict[str, str]]:
    proofs: dict[str, MerkleProof] = {}
    identities: dict[str, str] = {}
    tokens: dict[str, str] = {}
    group_by_ref: dict[str, str] = {}
    witness_groups: list[WitnessGroup] = []
    for group in policy.groups:
        commitment_by_ref = {
            member: _identity_commitment(policy, group.id, components[member]) for member in group.members
        }
        commitments = sorted(commitment_by_ref.values())
        index_by_commitment = {commitment: index for index, commitment in enumerate(commitments)}
        root = build_merkle_root(commitments)
        for member in group.members:
            identity = commitment_by_ref[member]
            identities[member] = identity
            proofs[member] = build_merkle_proof(commitments, index_by_commitment[identity])
            tokens[member] = _subject_for(identity)
            group_by_ref[member] = group.id
        witness_groups.append(WitnessGroup(
            id=group.id, root=root, commitment=_group_commitment(group.id, root), member_count=len(group.members),
        ))
    if len(set(tokens.values())) != len(tokens):
        raise RedactedBomException('identity token collision')
    return tuple(sorted(witness_groups, key=lambda g: g.id)), proofs, identities, tokens, group_by_ref


def _identity_commitment(policy: RedactionPolicy, group_id: str, component: Component) -> str:
    return keyed_digest(policy.salt, f'identity|{group_id}', {
        'bomRef': component.bom_ref.value,
        'group': component.group,
        'name': component.name,
        'version': component.version,
        'purl': str(component.purl) if component.purl is not None else None,
        'type': component.type.value,
        'hashes': sorted(f'{h.alg.value}:{h.content}' for h in component.hashes),
    })


def _subject_for(identity_commitment: str) -> str:
    token = sha256(b'cdx-redacted-subject\x00' + identity_commitment.encode('utf-8')).hexdigest()
    return f'urn:cdx:redacted:{token}'


def _group_commitment(group_id: str, root: str) -> str:
    return digest({'group': group_id, 'root': root})


def _group_manifest_digest(groups: Sequence[WitnessGroup]) -> str:
    return digest([
        {'id': group.id, 'root': group.root, 'commitment': group.commitment, 'memberCount': group.member_count}
        for group in sorted(groups, key=lambda item: item.id)
    ])


def _build_nodes(components: Mapping[str, Component], profiles: Mapping[str, LicenseProfile],
                 proofs: Mapping[str, MerkleProof], identities: Mapping[str, str],
                 tokens: Mapping[str, str], group_by_ref: Mapping[str, str]) -> tuple[WitnessNode, ...]:
    nodes = []
    for ref in components:
        group_id = group_by_ref.get(ref)
        if group_id is None:
            raise UnassignedComponentException('component group assignment was lost')
        profile = profiles[ref]
        nodes.append(WitnessNode(
            subject=tokens[ref], group=group_id, identity_commitment=identities[ref],
            membership=proofs[ref], licenses=profile.expressions, license_state=profile.state.value,
            obligation=profile.obligation.value, license_keys=profile.keys,
            unknown_terms=profile.unknown_terms, unknown_reason=profile.unknown_reason,
        ))
    return tuple(sorted(nodes, key=lambda n: n.subject))


def _dependency_edges(bom: Bom, published_refs: set[str], all_component_refs: set[str]
                      ) -> tuple[set[tuple[str, str]], int]:
    known_refs: set[str] = set(all_component_refs)
    for service in bom.services:
        service_ref = service.bom_ref.value
        if service_ref:
            known_refs.add(service_ref)
    edges: set[tuple[str, str]] = set()
    elided: set[tuple[str, str]] = set()
    for source, target in _walk_dependencies(bom.dependencies):
        for ref in (source, target):
            if not ref or ref not in known_refs:
                raise UnresolvedDependencyException('dependency references a component that is not in the BOM')
        if source in published_refs and target in published_refs:
            edges.add((source, target))
        else:
            elided.add((source, target))
    return edges, len(elided)


def _walk_dependencies(dependencies: Iterable[Dependency]) -> Iterable[tuple[str, str]]:
    stack = list(dependencies)
    seen: set[int] = set()
    while stack:
        dependency = stack.pop()
        if id(dependency) in seen:
            continue
        seen.add(id(dependency))
        source = dependency.ref.value
        for child in dependency.dependencies:
            yield source or '', child.ref.value or ''
            stack.append(child)


def _build_edges(raw_edges: Iterable[tuple[str, str]], tokens: Mapping[str, str],
                 profiles: Mapping[str, LicenseProfile], policy: LicenseRiskPolicy
                 ) -> tuple[WitnessEdge, ...]:
    edges = []
    for source_ref, target_ref in sorted(raw_edges, key=lambda e: (tokens[e[0]], tokens[e[1]])):
        source = profiles[source_ref]
        target = profiles[target_ref]
        risk = None if source_ref == target_ref else policy.connection_risk(source, target)
        edges.append(_make_edge(tokens[source_ref], tokens[target_ref], source, target, risk))
    if len({edge.id for edge in edges}) != len(edges):
        raise RedactedBomException('edge id collision')
    return tuple(edges)


def _make_edge(source: str, target: str, source_profile: LicenseProfile,
               target_profile: LicenseProfile, risk: Optional[ConnectionRisk]) -> WitnessEdge:
    payload: dict[str, Any] = {
        'source': source, 'target': target,
        'sourceObligation': source_profile.obligation.value,
        'targetObligation': target_profile.obligation.value,
    }
    if risk is not None:
        payload['risk'] = risk.severity
        payload['rule'] = risk.rule
    edge_digest = digest(payload)
    return WitnessEdge(
        id=f'edge:{edge_digest.rsplit(":", 1)[-1][:20]}', source=source, target=target,
        source_obligation=source_profile.obligation.value,
        target_obligation=target_profile.obligation.value,
        risk=risk.severity if risk is not None else None,
        rule=risk.rule if risk is not None else None,
        digest=edge_digest,
    )


def _build_assertions(nodes: Sequence[WitnessNode], edges: Sequence[WitnessEdge],
                      groups: Sequence[WitnessGroup], policy: LicenseRiskPolicy) -> tuple[WitnessAssertion, ...]:
    groups_by_id = {group.id: group for group in groups}
    nodes_by_subject = {node.subject: node for node in nodes}
    assertions: list[WitnessAssertion] = []
    for edge in edges:
        if edge.risk is None or edge.rule is None:
            continue
        source = nodes_by_subject[edge.source]
        target = nodes_by_subject[edge.target]
        bindings = (_binding(source, 'source', groups_by_id), _binding(target, 'target', groups_by_id))
        assertions.append(_make_assertion(
            kind='license-connection', severity=edge.risk, rule=edge.rule,
            subject=source.subject, bindings=bindings, edge=edge.id,
            message=f'{source.subject} depends on {target.subject}: {edge.rule}',
        ))
    for node in nodes:
        if node.license_state == LicenseState.UNKNOWN.value:
            rule, severity = 'unknown-license', policy.unknown_severity
        elif node.unknown_terms:
            rule, severity = 'unknown-license-term', policy.unknown_term_severity
        else:
            continue
        bindings = (_binding(node, 'subject', groups_by_id),)
        assertions.append(_make_assertion(
            kind='unknown-license', severity=severity, rule=rule, subject=node.subject,
            bindings=bindings, edge=None,
            message=f'{node.subject} has {node.license_state} license state',
        ))
    return tuple(sorted(assertions, key=lambda a: (a.kind, a.rule, a.subject, a.edge or '')))


def _binding(node: WitnessNode, role: str, groups: Mapping[str, WitnessGroup]) -> GroupBinding:
    group = groups[node.group]
    return GroupBinding(
        group=node.group, role=role, subject=node.subject, identity_commitment=node.identity_commitment,
        group_root=group.root, group_commitment=group.commitment, membership=node.membership,
    )


def _make_assertion(kind: str, severity: str, rule: str, subject: str,
                    bindings: Sequence[GroupBinding], edge: Optional[str], message: str) -> WitnessAssertion:
    groups = tuple(sorted({binding.group for binding in bindings}))
    provisional = WitnessAssertion(
        id='', kind=kind, severity=severity, rule=rule, subject=subject, groups=groups,
        bindings=tuple(bindings), edge=edge, message=message, digest='',
    )
    assertion_digest = digest(provisional.payload())
    return replace(
        provisional,
        id=f'assert:{assertion_digest.rsplit(":", 1)[-1][:20]}', digest=assertion_digest,
    )


def _license_summary(nodes: Sequence[WitnessNode]) -> dict[str, Any]:
    expressions: Counter[str] = Counter()
    obligations: Counter[str] = Counter()
    states: Counter[str] = Counter()
    for node in nodes:
        expressions.update(node.licenses)
        obligations[node.obligation] += 1
        states[node.license_state] += 1
    return {
        'expressions': [
            {'expression': expression, 'count': count} for expression, count in sorted(expressions.items())
        ],
        'obligations': [
            {'obligation': obligation, 'count': count} for obligation, count in sorted(obligations.items())
        ],
        'states': [{'state': state, 'count': count} for state, count in sorted(states.items())],
        'unknownTermCount': sum(len(node.unknown_terms) for node in nodes),
    }


def _unknowns(nodes: Sequence[WitnessNode]) -> Iterable[UnknownNode]:
    for node in sorted(nodes, key=lambda item: item.subject):
        if node.unknown_reason is None:
            continue
        yield UnknownNode(
            subject=node.subject, group=node.group, state=node.license_state,
            terms=node.unknown_terms, reason=node.unknown_reason,
        )


def _topology_digest(nodes: Sequence[WitnessNode], edges: Sequence[WitnessEdge]) -> str:
    return digest({
        'nodes': sorted(node.subject for node in nodes),
        'edges': sorted([edge.source, edge.target] for edge in edges),
    })


def _conclusion_digest(assertions: Sequence[WitnessAssertion], policy_digest: str) -> str:
    return digest({
        'policy': policy_digest,
        'assertions': sorted(assertion.digest for assertion in assertions),
    })


def _format_issued_at(value: Optional[datetime]) -> str:
    timestamp = value or datetime.now(timezone.utc)
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    return timestamp.astimezone(timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')


def _parse_issued_at(value: str) -> datetime:
    return datetime.fromisoformat(value.replace('Z', '+00:00'))


def _redacted_component(component: Component, node: WitnessNode, witness_digest: str) -> Component:
    properties = [
        Property(name='cdx:redacted:witness-digest', value=witness_digest),
        Property(name='cdx:redacted:identity-commitment', value=node.identity_commitment),
        Property(name='cdx:redacted:license-state', value=node.license_state),
        Property(name='cdx:redacted:membership-proof', value=canonical_json(node.membership.to_dict())),
    ]
    return Component(
        name=node.subject, type=component.type, bom_ref=BomRef(node.subject), group=node.group,
        licenses=_public_licenses(component.licenses), properties=properties,
    )


def _public_licenses(licenses: Iterable[License]) -> list[License]:
    public: list[License] = []
    for license_ in licenses:
        if isinstance(license_, LicenseExpression):
            public.append(LicenseExpression(license_.value, acknowledgement=license_.acknowledgement))
        elif isinstance(license_, DisjunctiveLicense):
            if license_.id:
                public.append(DisjunctiveLicense(id=license_.id, acknowledgement=license_.acknowledgement))
            else:
                public.append(DisjunctiveLicense(name=license_.name, acknowledgement=license_.acknowledgement))
    return public


def _witness_properties(witness: PublicWitness) -> list[Property]:
    return [
        Property(name='cdx:redacted:witness-digest', value=witness.witness_digest),
        Property(name='cdx:redacted:policy-digest', value=witness.policy_digest),
        Property(name='cdx:redacted:group-manifest-digest', value=witness.group_manifest_digest),
        Property(name='cdx:redacted:license-summary-digest', value=witness.license_summary_digest),
        Property(name='cdx:redacted:topology-digest', value=witness.topology_digest),
        Property(name='cdx:redacted:conclusion-digest', value=witness.conclusion_digest),
    ]


def _redacted_dependencies(witness: PublicWitness) -> list[Dependency]:
    by_source: dict[str, list[Dependency]] = {}
    for node in witness.nodes:
        by_source[node.subject] = []
    for edge in witness.edges:
        by_source.setdefault(edge.source, []).append(Dependency(ref=BomRef(edge.target)))
    return [
        Dependency(ref=BomRef(source), dependencies=dependencies)
        for source, dependencies in sorted(by_source.items())
    ]


def _verify_structure(witness: PublicWitness, policy: LicenseRiskPolicy) -> dict[str, Any]:
    errors: list[str] = []
    _verify_header(witness, errors)
    groups_by_id = {group.id: group for group in witness.groups}
    nodes_by_subject = {node.subject: node for node in witness.nodes}
    _verify_unique_entries(witness, groups_by_id, nodes_by_subject, errors)
    profiles = {subject: _verify_node(node, groups_by_id, policy, errors)
                for subject, node in nodes_by_subject.items()}
    _verify_groups(witness, nodes_by_subject, errors)
    edges = tuple(_verify_edges(witness.edges, profiles, policy, errors))
    unknowns, summary_digest = _verify_summary(witness, nodes_by_subject, errors)
    assertions, topology_digest, conclusion_digest = _verify_conclusions(
        witness, nodes_by_subject, edges, policy, errors,
    )
    _verify_scope(witness, errors)
    return {
        'errors': errors,
        'nodeCount': len(nodes_by_subject), 'edgeCount': len(edges),
        'assertionCount': len(assertions), 'unknownCount': len(unknowns),
        'licenseSummaryDigest': summary_digest,
        'topologyDigest': topology_digest,
        'conclusionDigest': conclusion_digest,
    }


def _verify_header(witness: PublicWitness, errors: list[str]) -> None:
    if len(witness.key_id) != 16 or any(c not in '0123456789abcdef' for c in witness.key_id):
        errors.append('keyId must be a 16-character lowercase hex fingerprint')
    try:
        _parse_issued_at(witness.issued_at)
    except ValueError:
        errors.append('issuedAt is not a valid ISO-8601 timestamp')


def _verify_unique_entries(witness: PublicWitness, groups: Mapping[str, WitnessGroup],
                           nodes: Mapping[str, WitnessNode], errors: list[str]) -> None:
    if len(groups) != len(witness.groups):
        errors.append('duplicate group id')
    if len(nodes) != len(witness.nodes):
        errors.append('duplicate node subject')


def _verify_summary(witness: PublicWitness, nodes: Mapping[str, WitnessNode],
                    errors: list[str]) -> tuple[tuple[UnknownNode, ...], str]:
    unknowns = tuple(_unknowns(tuple(nodes.values())))
    if unknowns != witness.unknowns:
        errors.append('unknown-license list does not match the nodes')
    summary = _license_summary(tuple(nodes.values()))
    if summary != witness.license_summary:
        errors.append('license summary does not match the nodes')
    summary_digest = digest(summary)
    if summary_digest != witness.license_summary_digest:
        errors.append('license summary digest does not match the summary')
    if _group_manifest_digest(witness.groups) != witness.group_manifest_digest:
        errors.append('group manifest digest does not match the approved groups')
    return unknowns, summary_digest


def _verify_conclusions(witness: PublicWitness, nodes: Mapping[str, WitnessNode],
                        edges: Sequence[WitnessEdge], policy: LicenseRiskPolicy,
                        errors: list[str]) -> tuple[tuple[WitnessAssertion, ...], str, str]:
    assertions = _build_assertions(tuple(nodes.values()), edges, witness.groups, policy)
    if [a.to_dict() for a in assertions] != [a.to_dict() for a in witness.assertions]:
        errors.append('assertions do not match recomputation from the public data')
    if len({a.id for a in witness.assertions}) != len(witness.assertions):
        errors.append('duplicate assertion id')
    topology_digest = _topology_digest(tuple(nodes.values()), edges)
    conclusion_digest = _conclusion_digest(assertions, policy.digest)
    if topology_digest != witness.topology_digest:
        errors.append('topology digest does not match the nodes and edges')
    if conclusion_digest != witness.conclusion_digest:
        errors.append('conclusion digest does not match the assertions')
    return assertions, topology_digest, conclusion_digest


def _verify_node(node: WitnessNode, groups: Mapping[str, WitnessGroup], policy: LicenseRiskPolicy,
                 errors: list[str]) -> LicenseProfile:
    if node.group not in groups:
        errors.append(f'node {node.subject} references an unknown group')
    if _subject_for(node.identity_commitment) != node.subject:
        errors.append(f'node {node.subject} subject token does not match its commitment')
    group = groups.get(node.group)
    if group is not None and not verify_merkle_proof(node.identity_commitment, node.membership, group.root):
        errors.append(f'node {node.subject} has an invalid membership proof')
    profile = policy.profile_from_expressions(node.licenses)
    if profile.to_dict() != {
        'expressions': list(node.licenses), 'state': node.license_state, 'obligation': node.obligation,
        'keys': list(node.license_keys), 'unknownTerms': list(node.unknown_terms),
        **({'unknownReason': node.unknown_reason} if node.unknown_reason is not None else {}),
    }:
        errors.append(f'node {node.subject} license profile does not match its expressions')
    return profile


def _verify_groups(witness: PublicWitness, nodes: Mapping[str, WitnessNode], errors: list[str]) -> None:
    for group in witness.groups:
        members = sorted(node.identity_commitment for node in nodes.values() if node.group == group.id)
        if len(members) != group.member_count:
            errors.append(f'group {group.id} member count does not match its nodes')
            continue
        if not members:
            errors.append(f'group {group.id} has no public members')
            continue
        if build_merkle_root(members) != group.root:
            errors.append(f'group {group.id} root does not match its public members')
        if _group_commitment(group.id, group.root) != group.commitment:
            errors.append(f'group {group.id} commitment does not match its root')


def _verify_edges(edges: Sequence[WitnessEdge], profiles: Mapping[str, LicenseProfile],
                  policy: LicenseRiskPolicy, errors: list[str]) -> Iterable[WitnessEdge]:
    seen: set[tuple[str, str]] = set()
    for edge in edges:
        if edge.source not in profiles or edge.target not in profiles:
            errors.append(f'edge {edge.id} references an unknown node')
            continue
        key = (edge.source, edge.target)
        if key in seen:
            errors.append(f'duplicate edge {edge.id}')
        seen.add(key)
        risk = None if edge.source == edge.target else policy.connection_risk(
            profiles[edge.source], profiles[edge.target]
        )
        expected = _make_edge(edge.source, edge.target, profiles[edge.source], profiles[edge.target], risk)
        if edge.to_dict() != expected.to_dict():
            errors.append(f'edge {edge.id} does not match recomputation')
        yield expected


def _verify_scope(witness: PublicWitness, errors: list[str]) -> None:
    scope = witness.scope
    if scope.mode not in ('approved-groups', 'approved-only-subgraph'):
        errors.append('scope mode is not recognized')
    if scope.node_count != len(witness.nodes):
        errors.append('scope node count does not match the witness')
    if scope.edge_count != len(witness.edges):
        errors.append('scope edge count does not match the witness')
    if scope.assertion_count != len(witness.assertions):
        errors.append('scope assertion count does not match the witness')
    if scope.unknown_nodes != sum(1 for node in witness.nodes if node.license_state == LicenseState.UNKNOWN.value):
        errors.append('scope unknown count does not match the witness')
    if min(scope.elided_nodes, scope.elided_edges) < 0:
        errors.append('scope elided counts must be non-negative')
