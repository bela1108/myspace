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
Identity continuation for BOM security approval exemptions.

Internal scanning processes may grant *exemptions* for certain components --
for example a vendor's test package that is allowed to skip parts of the
security scan. Release tooling is free to change its ``bom-ref`` generation
rules, and component names may vary from build to build, so neither of them is
a stable handle for carrying an exemption over to the next BOM.

This module therefore matches exemptions to components exclusively through the
persistent identifiers that the CycloneDX specification declares for component
identity -- PackageURL (``purl``), ``cpe`` and ``swid`` -- in combination with
the declared ``version`` and the dependency role
(:class:`~cyclonedx.model.component.ComponentScope`).

Hard rules:

* An exemption whose identity cannot be determined deterministically is never
  applied. Such components are listed for :attr:`ApprovalDecision.MANUAL_REVIEW`
  instead. There is intentionally **no** fallback to matching by name.
* A component that keeps its persistent identifiers keeps its exemption
  credentials, even if its ``bom-ref`` or name changed.
* A component that shares a name with an exempted component but carries
  different persistent identifiers (i.e. a different source) is put back into
  :attr:`ApprovalDecision.SECURITY_REVIEW`.
"""

__all__ = [
    'ApprovalDecision',
    'BomApprovalReport',
    'ComponentApproval',
    'ComponentExemption',
    'ExemptionEvaluator',
]

from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any, Optional, Union
from urllib.parse import parse_qsl

from packageurl import PackageURL

from ...model.component import Component, ComponentScope

if TYPE_CHECKING:  # pragma: no cover
    from ...model.bom import Bom


class ApprovalDecision(Enum):
    """The possible outcomes of evaluating a component against the known exemptions."""

    EXEMPT = 'exempt'
    """The component's persistent identity continues a granted exemption."""

    SECURITY_REVIEW = 'security_review'
    """No exemption covers this component; it must (re-)enter the security review."""

    MANUAL_REVIEW = 'manual_review'
    """It cannot be determined whether an exemption applies; a human must decide."""


def _normalize_qualifiers(qualifiers: Any) -> tuple:
    if not qualifiers:
        return ()
    if isinstance(qualifiers, str):
        qualifiers = dict(parse_qsl(qualifiers))
    return tuple(sorted(qualifiers.items()))


def _purl_identity_key(purl: PackageURL) -> tuple:
    """Build the version-independent identity key of a PackageURL."""
    return (
        purl.type,
        purl.namespace,
        purl.name,
        _normalize_qualifiers(purl.qualifiers),
        purl.subpath,
    )


@dataclass(frozen=True)
class ComponentExemption:
    """
    An exemption granted by internal scanning for one specific component identity.

    The persistent identifiers (``purl``, ``cpe``, ``swid_tag_id``) are the
    authoritative basis for continuing the exemption onto later BOMs.
    At least one of them must be declared for the exemption to be
    *determinable*; otherwise it can only ever route components to manual
    review, never to an automatic exemption.

    ``name`` is a non-authoritative hint only. It is used to route possibly
    affected components to manual review and for human-readable reporting --
    never to grant an exemption.
    """

    name: Optional[str] = None
    """Non-authoritative hint. Never used to grant the exemption."""

    purl: Optional[Union[str, PackageURL]] = None
    cpe: Optional[str] = None
    swid_tag_id: Optional[str] = None
    version: Optional[str] = None
    scope: Optional[ComponentScope] = None
    reason: str = ''

    def __post_init__(self) -> None:
        if isinstance(self.purl, str):
            object.__setattr__(self, 'purl', PackageURL.from_string(self.purl))

    @property
    def is_determinable(self) -> bool:
        """Whether this exemption declares at least one persistent identifier."""
        return self.purl is not None or self.cpe is not None or self.swid_tag_id is not None


@dataclass(frozen=True)
class _IdentityMatch:
    """Internal result of comparing one exemption with one component."""

    matched_identifiers: frozenset = frozenset()
    conflicting_identifiers: frozenset = frozenset()

    @property
    def identity_matches(self) -> bool:
        return bool(self.matched_identifiers) and not self.conflicting_identifiers


def _component_identity(component: Component) -> dict:
    identity: dict = {}
    if component.purl is not None:
        identity['purl'] = _purl_identity_key(component.purl)
    if component.cpe is not None:
        identity['cpe'] = component.cpe
    if component.swid is not None:
        identity['swid'] = component.swid.tag_id
    return identity


def _exemption_identity(exemption: ComponentExemption) -> dict:
    identity: dict = {}
    if exemption.purl is not None:
        assert isinstance(exemption.purl, PackageURL)
        identity['purl'] = _purl_identity_key(exemption.purl)
    if exemption.cpe is not None:
        identity['cpe'] = exemption.cpe
    if exemption.swid_tag_id is not None:
        identity['swid'] = exemption.swid_tag_id
    return identity


def _match_identity(exemption: ComponentExemption, component: Component) -> _IdentityMatch:
    exemption_identity = _exemption_identity(exemption)
    component_identity = _component_identity(component)
    matched = set()
    conflicting = set()
    for kind in exemption_identity.keys() & component_identity.keys():
        if exemption_identity[kind] == component_identity[kind]:
            matched.add(kind)
        else:
            conflicting.add(kind)
    return _IdentityMatch(frozenset(matched), frozenset(conflicting))


def _version_matches(exemption: ComponentExemption, component: Component) -> bool:
    if exemption.version is not None and exemption.version != component.version:
        return False
    exemption_purl = exemption.purl
    if isinstance(exemption_purl, PackageURL) and exemption_purl.version is not None \
            and component.purl is not None:
        return exemption_purl.version == component.purl.version
    return True


def _scope_matches(exemption: ComponentExemption, component: Component) -> bool:
    return exemption.scope is None or exemption.scope == component.scope


@dataclass(frozen=True)
class ComponentApproval:
    """The approval evaluation result for a single component."""

    component: Component
    decision: ApprovalDecision
    detail: str
    exemption: Optional[ComponentExemption] = None


@dataclass(frozen=True)
class BomApprovalReport:
    """The aggregated approval evaluation result for a whole BOM."""

    records: tuple = field(default_factory=tuple)

    def _by_decision(self, decision: ApprovalDecision) -> tuple:
        return tuple(record for record in self.records if record.decision is decision)

    @property
    def exempted(self) -> tuple:
        """Records of components whose exemption credentials were continued."""
        return self._by_decision(ApprovalDecision.EXEMPT)

    @property
    def security_review(self) -> tuple:
        """Records of components that must (re-)enter the security review."""
        return self._by_decision(ApprovalDecision.SECURITY_REVIEW)

    @property
    def manual_review(self) -> tuple:
        """Records of components that a human must triage."""
        return self._by_decision(ApprovalDecision.MANUAL_REVIEW)


class ExemptionEvaluator:
    """
    Evaluate the components of a BOM against a set of granted exemptions.

    The evaluator provides the *identity continuation* for BOM approval:
    exemptions are carried over purely via persistent identifiers, version and
    dependency role -- never via ``bom-ref`` or name.
    """

    def __init__(self, exemptions: tuple = ()) -> None:
        self._exemptions = tuple(exemptions)

    @property
    def exemptions(self) -> tuple:
        return self._exemptions

    def evaluate_bom(self, bom: 'Bom') -> BomApprovalReport:
        """Evaluate all components of a BOM."""
        return BomApprovalReport(tuple(
            self.evaluate_component(component) for component in bom.components
        ))

    def evaluate_component(self, component: Component) -> ComponentApproval:
        """Evaluate a single component against the known exemptions."""
        undeterminable_name_hit = False
        same_name_different_source = False
        identity_conflict = False
        for exemption in self._exemptions:
            if not exemption.is_determinable:
                if exemption.name is not None and exemption.name == component.name:
                    undeterminable_name_hit = True
                continue
            match = _match_identity(exemption, component)
            if match.identity_matches:
                if not _version_matches(exemption, component):
                    return ComponentApproval(
                        component, ApprovalDecision.SECURITY_REVIEW,
                        f'identity matches an exemption, but the version differs; '
                        f'the exemption does not cover version {component.version!r}',
                        exemption)
                if not _scope_matches(exemption, component):
                    return ComponentApproval(
                        component, ApprovalDecision.SECURITY_REVIEW,
                        f'identity matches an exemption, but the dependency role '
                        f'{component.scope!r} is not the exempted one',
                        exemption)
                return ComponentApproval(
                    component, ApprovalDecision.EXEMPT,
                    'exemption continued via persistent identifiers '
                    f'({", ".join(sorted(match.matched_identifiers))})',
                    exemption)
            if match.matched_identifiers and match.conflicting_identifiers:
                # partial identity overlap with contradiction: cannot determine
                identity_conflict = True
            if exemption.name is not None and exemption.name == component.name \
                    and match.conflicting_identifiers and not match.matched_identifiers:
                same_name_different_source = True
        if identity_conflict:
            return ComponentApproval(
                component, ApprovalDecision.MANUAL_REVIEW,
                'persistent identifiers partially match an exemption but also '
                'contradict it; a human must resolve the identity')
        if same_name_different_source:
            return ComponentApproval(
                component, ApprovalDecision.SECURITY_REVIEW,
                'name matches an exempted component, but the persistent identifiers '
                'differ; treated as a different source and put back into security review')
        if undeterminable_name_hit:
            return ComponentApproval(
                component, ApprovalDecision.MANUAL_REVIEW,
                'an exemption without persistent identifiers might apply; '
                'name fallback is not permitted, so a human must decide')
        if not _component_identity(component) and any(
                exemption.name is not None and exemption.name == component.name
                for exemption in self._exemptions):
            return ComponentApproval(
                component, ApprovalDecision.MANUAL_REVIEW,
                'component declares no persistent identifiers, so exemption '
                'applicability cannot be determined; a human must decide')
        return ComponentApproval(
            component, ApprovalDecision.SECURITY_REVIEW,
            'no exemption covers this component')
