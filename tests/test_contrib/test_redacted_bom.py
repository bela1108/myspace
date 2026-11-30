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


from collections import defaultdict
from dataclasses import replace
from datetime import datetime, timezone
from unittest import TestCase

from packageurl import PackageURL

from cyclonedx.contrib.redacted_bom import (
    PublicWitness,
    RedactionPolicy,
    UnassignedComponentException,
    build_merkle_root,
    build_public_witness,
    redact_bom,
    verify_merkle_proof,
    verify_public_witness,
    verify_redacted_bom,
)
from cyclonedx.model import AttachedText, XsUri
from cyclonedx.model.bom import Bom, BomMetaData
from cyclonedx.model.bom_ref import BomRef
from cyclonedx.model.component import Component
from cyclonedx.model.dependency import Dependency
from cyclonedx.model.license import DisjunctiveLicense, LicenseExpression

_SALT = b'0123456789abcdef0123456789abcdef'
_ISSUED_AT = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)


def _components() -> list[Component]:
    return [
        Component(
            name='secret-alpha', bom_ref='secret-alpha-ref', version='top-secret-version-9.8.7',
            purl=PackageURL(type='pypi', name='secret-alpha', version='top-secret-version-9.8.7'),
            licenses=[LicenseExpression('GPL-3.0-only')],
        ),
        Component(
            name='secret-beta', bom_ref='secret-beta-ref',
            licenses=[DisjunctiveLicense(
                id='MIT', text=AttachedText(content='secret-license-text'),
                url=XsUri('https://secret.example/license'),
            )],
        ),
        Component(name='secret-gamma', bom_ref='secret-gamma-ref'),
    ]


def _dependencies(edges: list[tuple[str, str]]) -> list[Dependency]:
    by_source: dict[str, list[Dependency]] = defaultdict(list)
    for source, target in edges:
        by_source[source].append(Dependency(ref=BomRef(target)))
    return [
        Dependency(ref=BomRef(source), dependencies=targets)
        for source, targets in sorted(by_source.items())
    ]


def _bom(edges: list[tuple[str, str]], components: list[Component] | None = None) -> Bom:
    return Bom(components=components or _components(), dependencies=_dependencies(edges))


def _policy() -> RedactionPolicy:
    return RedactionPolicy.from_members(
        {'team-a': ('secret-alpha-ref', 'secret-beta-ref'), 'team-b': ('secret-gamma-ref',)},
        salt=_SALT,
    )


class TestRedactedPublicWitness(TestCase):

    def test_same_license_summary_different_connections_are_distinguished(self) -> None:
        flat = build_public_witness(_bom([]), _policy(), issued_at=_ISSUED_AT)
        wired = build_public_witness(
            _bom([('secret-alpha-ref', 'secret-beta-ref')]), _policy(), issued_at=_ISSUED_AT,
        )

        self.assertEqual(flat.license_summary, wired.license_summary)
        self.assertEqual(flat.license_summary_digest, wired.license_summary_digest)
        self.assertEqual(
            [node.subject for node in flat.nodes], [node.subject for node in wired.nodes],
            'the same components under the same policy must receive the same subjects',
        )
        self.assertNotEqual(flat.topology_digest, wired.topology_digest)
        self.assertNotEqual(flat.conclusion_digest, wired.conclusion_digest)
        self.assertEqual(0, len(flat.edges))
        self.assertEqual(1, len(wired.edges))
        self.assertEqual([], [a for a in flat.assertions if a.kind == 'license-connection'])

        findings = [a for a in wired.assertions if a.kind == 'license-connection']
        self.assertEqual(1, len(findings))
        self.assertEqual('high', findings[0].severity)
        self.assertEqual('strong-copyleft-crosses-license-boundary', findings[0].rule)
        self.assertIn('team-a', findings[0].groups)
        self.assertTrue(verify_public_witness(flat).ok)
        self.assertTrue(verify_public_witness(wired).ok)

    def test_reversed_connection_has_different_topology(self) -> None:
        forward = build_public_witness(
            _bom([('secret-alpha-ref', 'secret-beta-ref')]), _policy(), issued_at=_ISSUED_AT,
        )
        reverse = build_public_witness(
            _bom([('secret-beta-ref', 'secret-alpha-ref')]), _policy(), issued_at=_ISSUED_AT,
        )
        self.assertEqual(forward.license_summary, reverse.license_summary)
        self.assertNotEqual(forward.topology_digest, reverse.topology_digest)
        self.assertNotEqual(
            (forward.edges[0].source, forward.edges[0].target),
            (reverse.edges[0].source, reverse.edges[0].target),
        )

    def test_public_bundle_does_not_disclose_identities_or_the_salt(self) -> None:
        redacted = redact_bom(
            _bom([('secret-alpha-ref', 'secret-beta-ref'), ('secret-beta-ref', 'secret-gamma-ref')]),
            _policy(), issued_at=_ISSUED_AT,
        )
        public = redacted.to_json()
        for secret in (
            'secret-alpha', 'secret-beta', 'secret-gamma',
            'secret-alpha-ref', 'secret-beta-ref', 'secret-gamma-ref',
            'top-secret-version-9.8.7', 'pkg:pypi/secret-alpha',
            'secret-license-text', 'secret.example',
        ):
            self.assertNotIn(secret, public)
        self.assertNotIn(_SALT.decode('ascii'), public)
        self.assertIn('GPL-3.0-only', public)
        self.assertIn('MIT', public)
        self.assertIn('team-a', public)
        self.assertIn(redacted.witness.witness_digest, public)
        for component in redacted.bom.components:
            self.assertTrue(component.name.startswith('urn:cdx:redacted:'))
            self.assertIsNone(component.purl)
            self.assertIsNone(component.version)

    def test_unknown_licenses_and_unknown_terms_are_preserved(self) -> None:
        components = _components()
        components[2] = Component(
            name='secret-gamma', bom_ref='secret-gamma-ref',
            licenses=[LicenseExpression('LicenseRef-Internal-Review')],
        )
        witness = build_public_witness(
            _bom([('secret-alpha-ref', 'secret-gamma-ref')], components), _policy(), issued_at=_ISSUED_AT,
        )
        unknown_subject = next(node.subject for node in witness.nodes if node.group == 'team-b')
        unknown = next(item for item in witness.unknowns if item.subject == unknown_subject)
        self.assertEqual('unknown', unknown.state)
        self.assertIn('LicenseRef-Internal-Review', unknown.terms)
        edge = next(item for item in witness.edges if item.target == unknown_subject)
        self.assertEqual('review', edge.risk)
        self.assertEqual('unknown-license-in-connection', edge.rule)
        self.assertTrue(any(
            assertion.rule == 'unknown-license' and unknown_subject in assertion.subject
            for assertion in witness.assertions
        ))
        self.assertTrue(verify_public_witness(witness).ok)

    def test_license_expression_operators_are_preserved(self) -> None:
        components = [
            Component(
                name='secret-or', bom_ref='secret-or-ref',
                licenses=[LicenseExpression('GPL-3.0-only OR MIT')],
            ),
            Component(
                name='secret-and', bom_ref='secret-and-ref',
                licenses=[LicenseExpression('GPL-3.0-only AND MIT')],
            ),
        ]
        policy = RedactionPolicy.from_members(
            {'team-expr': ('secret-or-ref', 'secret-and-ref')}, salt=_SALT,
        )
        witness = build_public_witness(Bom(components=components), policy, issued_at=_ISSUED_AT)
        by_license = {node.licenses: node for node in witness.nodes}
        self.assertEqual('permissive', by_license[('GPL-3.0-only OR MIT',)].obligation)
        self.assertEqual('strong-copyleft', by_license[('GPL-3.0-only AND MIT',)].obligation)
        self.assertIn('GPL-3.0-only OR MIT', witness.to_json())
        self.assertIn('GPL-3.0-only AND MIT', witness.to_json())

    def test_expression_operator_change_with_same_keys_is_a_finding(self) -> None:
        components = [
            Component(
                name='secret-and', bom_ref='secret-and-ref',
                licenses=[LicenseExpression('GPL-3.0-only AND MIT')],
            ),
            Component(
                name='secret-or', bom_ref='secret-or-ref',
                licenses=[LicenseExpression('GPL-3.0-only OR MIT')],
            ),
        ]
        policy = RedactionPolicy.from_members(
            {'team-expr': ('secret-and-ref', 'secret-or-ref')}, salt=_SALT,
        )
        witness = build_public_witness(
            Bom(
                components=components,
                dependencies=[Dependency(ref=BomRef('secret-and-ref'),
                                        dependencies=[Dependency(ref=BomRef('secret-or-ref'))])],
            ),
            policy, issued_at=_ISSUED_AT,
        )
        by_license = {node.licenses: node for node in witness.nodes}
        and_node = by_license[('GPL-3.0-only AND MIT',)]
        or_node = by_license[('GPL-3.0-only OR MIT',)]
        self.assertEqual(and_node.license_keys, or_node.license_keys)
        self.assertNotEqual(and_node.obligation, or_node.obligation)
        finding = next(a for a in witness.assertions if a.kind == 'license-connection')
        self.assertEqual('high', finding.severity)
        self.assertEqual('strong-copyleft-crosses-license-boundary', finding.rule)

    def test_assertions_are_bound_to_verified_group_proofs(self) -> None:
        witness = build_public_witness(
            _bom([('secret-alpha-ref', 'secret-gamma-ref')]), _policy(), issued_at=_ISSUED_AT,
        )
        groups = {group.id: group for group in witness.groups}
        for assertion in witness.assertions:
            self.assertTrue(assertion.groups)
            for binding in assertion.bindings:
                group = groups[binding.group]
                self.assertEqual(group.root, binding.group_root)
                self.assertEqual(group.commitment, binding.group_commitment)
                self.assertTrue(verify_merkle_proof(
                    binding.identity_commitment, binding.membership, group.root,
                ))
        for group in witness.groups:
            leaves = sorted(node.identity_commitment for node in witness.nodes if node.group == group.id)
            self.assertEqual(build_merkle_root(leaves), group.root)

    def test_merkle_proofs_for_odd_group_size(self) -> None:
        components = [
            Component(name=f'secret-{index}', bom_ref=f'secret-ref-{index}',
                      licenses=[DisjunctiveLicense(id='MIT')])
            for index in range(5)
        ]
        refs = tuple(component.bom_ref.value or '' for component in components)
        policy = RedactionPolicy.from_members({'team-odd': refs}, salt=_SALT)
        witness = build_public_witness(Bom(components=components), policy, issued_at=_ISSUED_AT)
        group = witness.groups[0]
        self.assertEqual(5, group.member_count)
        for node in witness.nodes:
            self.assertTrue(verify_merkle_proof(node.identity_commitment, node.membership, group.root))
        self.assertTrue(verify_public_witness(witness).ok)

    def test_verifier_rejects_tampering(self) -> None:
        witness = build_public_witness(
            _bom([('secret-alpha-ref', 'secret-beta-ref')]), _policy(), issued_at=_ISSUED_AT,
        )
        bad_assertion = replace(witness.assertions[0], severity='low')
        tampered_assertion = replace(witness, assertions=(bad_assertion,) + witness.assertions[1:])
        self.assertFalse(verify_public_witness(tampered_assertion).ok)

        bad_group = replace(witness.groups[0], root='0' * 64)
        tampered_group = replace(witness, groups=(bad_group,) + witness.groups[1:])
        self.assertFalse(verify_public_witness(tampered_group).ok)

        bad_node = replace(witness.nodes[0], identity_commitment='hmac-sha256:' + '0' * 64)
        tampered_node = replace(witness, nodes=(bad_node,) + witness.nodes[1:])
        self.assertFalse(verify_public_witness(tampered_node).ok)

    def test_json_round_trip_and_pinned_digest(self) -> None:
        witness = build_public_witness(
            _bom([('secret-alpha-ref', 'secret-beta-ref')]), _policy(), issued_at=_ISSUED_AT,
        )
        parsed = PublicWitness.from_json(witness.to_json())
        self.assertEqual(witness.to_dict(), parsed.to_dict())
        self.assertTrue(verify_public_witness(
            parsed, expected_witness_digest=witness.witness_digest,
        ).ok)
        self.assertFalse(verify_public_witness(
            parsed, expected_witness_digest='sha256:' + '0' * 64,
        ).ok)

    def test_same_input_is_deterministic_and_salt_changes_subjects(self) -> None:
        bom = _bom([('secret-alpha-ref', 'secret-beta-ref')])
        first = build_public_witness(bom, _policy(), issued_at=_ISSUED_AT)
        second = build_public_witness(bom, _policy(), issued_at=_ISSUED_AT)
        self.assertEqual(first.to_dict(), second.to_dict())

        other = RedactionPolicy.from_members(
            {'team-a': ('secret-alpha-ref', 'secret-beta-ref'), 'team-b': ('secret-gamma-ref',)},
            salt=b'fedcba9876543210fedcba9876543210',
        )
        third = build_public_witness(bom, other, issued_at=_ISSUED_AT)
        self.assertEqual(first.license_summary, third.license_summary)
        self.assertNotEqual([n.subject for n in first.nodes], [n.subject for n in third.nodes])

    def test_unapproved_component_fails_closed(self) -> None:
        bom = _bom([], components=_components() + [
            Component(name='secret-delta', bom_ref='secret-delta-ref', licenses=[DisjunctiveLicense(id='Apache-2.0')]),
        ])
        with self.assertRaises(UnassignedComponentException):
            build_public_witness(bom, _policy(), issued_at=_ISSUED_AT)

        permissive = RedactionPolicy(
            groups=_policy().groups, salt=_SALT, strict=False,
        )
        witness = build_public_witness(bom, permissive, issued_at=_ISSUED_AT)
        self.assertEqual(1, witness.scope.elided_nodes)
        self.assertEqual(3, len(witness.nodes))
        self.assertNotIn('secret-delta-ref', [node.subject for node in witness.nodes])
        self.assertTrue(verify_public_witness(witness).ok)

    def test_metadata_root_is_redacted_without_duplication(self) -> None:
        root = Component(name='secret-root', bom_ref='secret-root-ref', licenses=[LicenseExpression('MIT')])
        child = Component(name='secret-child', bom_ref='secret-child-ref', licenses=[LicenseExpression('GPL-3.0-only')])
        bom = Bom(
            components=[child],
            metadata=BomMetaData(component=root),
            dependencies=[Dependency(ref=BomRef('secret-root-ref'),
                                    dependencies=[Dependency(ref=BomRef('secret-child-ref'))])],
        )
        policy = RedactionPolicy.from_members(
            {'team-root': ('secret-root-ref', 'secret-child-ref')}, salt=_SALT,
        )
        redacted = redact_bom(bom, policy, issued_at=_ISSUED_AT)
        self.assertIsNotNone(redacted.bom.metadata.component)
        self.assertTrue(redacted.bom.metadata.component.name.startswith('urn:cdx:redacted:'))
        self.assertEqual(1, len(redacted.bom.components))
        self.assertNotIn('secret-root', redacted.to_json())
        self.assertTrue(verify_public_witness(redacted.witness).ok)
        self.assertTrue(verify_redacted_bom(redacted.bom, redacted.witness).ok)

    def test_redacted_bom_must_match_the_witness(self) -> None:
        redacted = redact_bom(
            _bom([('secret-alpha-ref', 'secret-beta-ref')]), _policy(), issued_at=_ISSUED_AT,
        )
        self.assertTrue(verify_redacted_bom(redacted.bom, redacted.witness).ok)
        redacted.bom.components[0].group = 'tampered-group'
        self.assertFalse(verify_redacted_bom(redacted.bom, redacted.witness).ok)
