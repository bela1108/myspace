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

"""License classification and edge-level risk evaluation.

The policy is deliberately structural.  It does not attempt to decide legal
compatibility; it selects connections that a human reviewer should examine.
"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

from license_expression import (  # type:ignore[import-untyped]
    AND,
    OR,
    LicenseSymbol,
    LicenseWithExceptionSymbol,
    get_spdx_licensing,
)

from ...model.license import DisjunctiveLicense, License, LicenseExpression
from ._canonical import digest as _digest

__all__ = [
    'LicenseClass',
    'LicenseState',
    'LicenseProfile',
    'ConnectionRisk',
    'LicenseRiskPolicy',
]


class LicenseClass(str, Enum):
    """Coarse obligation classes used by the example risk policy."""

    PUBLIC_DOMAIN = 'public-domain'
    PERMISSIVE = 'permissive'
    WEAK_COPYLEFT = 'weak-copyleft'
    STRONG_COPYLEFT = 'strong-copyleft'
    NETWORK_COPYLEFT = 'network-copyleft'
    UNKNOWN = 'unknown'


class LicenseState(str, Enum):
    KNOWN = 'known'
    UNKNOWN = 'unknown'


_RANK = {
    LicenseClass.PUBLIC_DOMAIN: 0,
    LicenseClass.PERMISSIVE: 1,
    LicenseClass.WEAK_COPYLEFT: 2,
    LicenseClass.STRONG_COPYLEFT: 3,
    LicenseClass.NETWORK_COPYLEFT: 4,
    LicenseClass.UNKNOWN: 5,
}

_DEFAULT_PUBLIC_DOMAIN = frozenset({'CC0-1.0', 'PDDL-1.0'})
_DEFAULT_PERMISSIVE = frozenset({
    '0BSD', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'BSL-1.0', 'ISC', 'MIT',
    'Python-2.0', 'PSF-2.0', 'Unlicense', 'WTFPL', 'X11', 'Zlib',
})
_DEFAULT_WEAK_COPYLEFT = frozenset({
    'CDDL-1.0', 'CDDL-1.1', 'EPL-1.0', 'EPL-2.0',
    'LGPL-2.1-only', 'LGPL-2.1-or-later', 'LGPL-3.0-only', 'LGPL-3.0-or-later', 'MPL-2.0',
})
_DEFAULT_STRONG_COPYLEFT = frozenset({
    'GPL-1.0-only', 'GPL-1.0-or-later', 'GPL-2.0-only', 'GPL-2.0-or-later',
    'GPL-3.0-only', 'GPL-3.0-or-later',
})
_DEFAULT_NETWORK_COPYLEFT = frozenset({'AGPL-3.0-only', 'AGPL-3.0-or-later'})
_DEFAULT_UNKNOWN_LABELS = frozenset({'NONE', 'NOASSERTION', 'UNKNOWN'})
_DEFAULT_LINKING_EXCEPTIONS = frozenset({'Classpath-exception-2.0', 'GCC-exception-3.1'})


@dataclass(frozen=True)
class LicenseProfile:
    """Normalized, public license information for one component."""

    expressions: tuple[str, ...]
    state: LicenseState
    obligation: LicenseClass
    keys: tuple[str, ...]
    unknown_terms: tuple[str, ...] = ()
    unknown_reason: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            'expressions': list(self.expressions),
            'state': self.state.value,
            'obligation': self.obligation.value,
            'keys': list(self.keys),
            'unknownTerms': list(self.unknown_terms),
        }
        if self.unknown_reason is not None:
            data['unknownReason'] = self.unknown_reason
        return data


@dataclass(frozen=True)
class ConnectionRisk:
    """A reviewable conclusion for one dependency connection."""

    rule: str
    severity: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {'rule': self.rule, 'severity': self.severity, 'detail': self.detail}


@dataclass(frozen=True)
class LicenseRiskPolicy:
    """Configurable structural policy for license-connection review.

    The defaults are illustrative and intentionally conservative.  They are
    not legal advice and do not encode a full compatibility matrix.
    """

    version: str = 'cdx-license-risk/1'
    public_domain_ids: frozenset[str] = field(default_factory=lambda: _DEFAULT_PUBLIC_DOMAIN)
    permissive_ids: frozenset[str] = field(default_factory=lambda: _DEFAULT_PERMISSIVE)
    weak_copyleft_ids: frozenset[str] = field(default_factory=lambda: _DEFAULT_WEAK_COPYLEFT)
    strong_copyleft_ids: frozenset[str] = field(default_factory=lambda: _DEFAULT_STRONG_COPYLEFT)
    network_copyleft_ids: frozenset[str] = field(default_factory=lambda: _DEFAULT_NETWORK_COPYLEFT)
    unknown_labels: frozenset[str] = field(default_factory=lambda: _DEFAULT_UNKNOWN_LABELS)
    linking_exceptions: frozenset[str] = field(default_factory=lambda: _DEFAULT_LINKING_EXCEPTIONS)
    unknown_severity: str = 'review'
    network_severity: str = 'high'
    strong_severity: str = 'high'
    weak_severity: str = 'medium'
    unknown_term_severity: str = 'informational'

    def to_dict(self) -> dict[str, Any]:
        return {
            'version': self.version,
            'publicDomainIds': sorted(self.public_domain_ids),
            'permissiveIds': sorted(self.permissive_ids),
            'weakCopyleftIds': sorted(self.weak_copyleft_ids),
            'strongCopyleftIds': sorted(self.strong_copyleft_ids),
            'networkCopyleftIds': sorted(self.network_copyleft_ids),
            'unknownLabels': sorted(self.unknown_labels),
            'linkingExceptions': sorted(self.linking_exceptions),
            'severities': {
                'unknown': self.unknown_severity,
                'network': self.network_severity,
                'strong': self.strong_severity,
                'weak': self.weak_severity,
                'unknownTerm': self.unknown_term_severity,
            },
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> 'LicenseRiskPolicy':
        severities = data.get('severities', {})
        return cls(
            version=str(data.get('version', 'cdx-license-risk/1')),
            public_domain_ids=frozenset(data.get('publicDomainIds', ())),
            permissive_ids=frozenset(data.get('permissiveIds', ())),
            weak_copyleft_ids=frozenset(data.get('weakCopyleftIds', ())),
            strong_copyleft_ids=frozenset(data.get('strongCopyleftIds', ())),
            network_copyleft_ids=frozenset(data.get('networkCopyleftIds', ())),
            unknown_labels=frozenset(data.get('unknownLabels', ())),
            linking_exceptions=frozenset(data.get('linkingExceptions', ())),
            unknown_severity=str(severities.get('unknown', 'review')),
            network_severity=str(severities.get('network', 'high')),
            strong_severity=str(severities.get('strong', 'high')),
            weak_severity=str(severities.get('weak', 'medium')),
            unknown_term_severity=str(severities.get('unknownTerm', 'informational')),
        )

    @property
    def digest(self) -> str:
        return _digest(self.to_dict())

    def classify_key(self, key: str) -> LicenseClass:
        if key in self.unknown_labels:
            return LicenseClass.UNKNOWN
        if key in self.public_domain_ids:
            return LicenseClass.PUBLIC_DOMAIN
        if key in self.permissive_ids:
            return LicenseClass.PERMISSIVE
        if key in self.weak_copyleft_ids:
            return LicenseClass.WEAK_COPYLEFT
        if key in self.strong_copyleft_ids:
            return LicenseClass.STRONG_COPYLEFT
        if key in self.network_copyleft_ids:
            return LicenseClass.NETWORK_COPYLEFT
        # Family fallbacks keep common SPDX variants usable without a huge table.
        if key.startswith('AGPL-'):
            return LicenseClass.NETWORK_COPYLEFT
        if key.startswith('GPL-'):
            return LicenseClass.STRONG_COPYLEFT
        if key.startswith(('LGPL-', 'MPL-', 'EPL-', 'CDDL-')):
            return LicenseClass.WEAK_COPYLEFT
        return LicenseClass.UNKNOWN

    def profile_from_licenses(self, licenses: Iterable[License]) -> LicenseProfile:
        return self.profile_from_expressions(
            [_license_to_string(license_) for license_ in licenses]
        )

    def profile_from_expressions(self, expressions: Iterable[str]) -> LicenseProfile:
        values = tuple(sorted(str(e) for e in expressions))
        if not values:
            return LicenseProfile(
                expressions=(), state=LicenseState.UNKNOWN, obligation=LicenseClass.UNKNOWN,
                keys=(), unknown_reason='no-license',
            )

        classes: list[LicenseClass] = []
        keys: set[str] = set()
        unknown: set[str] = set()
        for value in values:
            expression_class, expression_keys, expression_unknown = self._evaluate_expression(value)
            classes.append(expression_class)
            keys.update(expression_keys)
            unknown.update(expression_unknown)

        known_classes = [c for c in classes if c is not LicenseClass.UNKNOWN]
        state = LicenseState.KNOWN if known_classes else LicenseState.UNKNOWN
        # A component's license list is a disjunctive choice, so the least
        # restrictive known alternative governs the effective obligation.
        obligation = min(known_classes, key=_RANK.__getitem__) if known_classes else LicenseClass.UNKNOWN
        reason: Optional[str] = None
        if state is LicenseState.UNKNOWN:
            reason = 'unrecognized-license'
        elif unknown:
            reason = 'unknown-license-alternative'
        return LicenseProfile(
            expressions=values, state=state, obligation=obligation,
            keys=tuple(sorted(keys)), unknown_terms=tuple(sorted(unknown)), unknown_reason=reason,
        )

    def _evaluate_expression(self, value: str) -> tuple[LicenseClass, set[str], set[str]]:
        parsed = _parse_expression(value)
        if parsed is None:
            return LicenseClass.UNKNOWN, set(), {value}
        return self._walk_expression(parsed)

    def _walk_expression(self, expression: Any) -> tuple[LicenseClass, set[str], set[str]]:
        if isinstance(expression, LicenseWithExceptionSymbol):
            base = self.classify_key(expression.license_symbol.key)
            if base in (LicenseClass.STRONG_COPYLEFT, LicenseClass.WEAK_COPYLEFT) \
                    and expression.exception_symbol.key in self.linking_exceptions:
                base = LicenseClass.WEAK_COPYLEFT
            unknown = {expression.license_symbol.key} if base is LicenseClass.UNKNOWN else set()
            return base, {expression.license_symbol.key}, unknown
        if isinstance(expression, LicenseSymbol):
            key = expression.key
            license_class = self.classify_key(key)
            return license_class, {key}, ({key} if license_class is LicenseClass.UNKNOWN else set())
        if isinstance(expression, AND):
            parts = [self._walk_expression(part) for part in expression.args]
            return self._combine_parts(parts, most_restrictive=True)
        if isinstance(expression, OR):
            parts = [self._walk_expression(part) for part in expression.args]
            return self._combine_parts(parts, most_restrictive=False)
        return LicenseClass.UNKNOWN, set(), set()

    @staticmethod
    def _combine_parts(
        parts: Iterable[tuple[LicenseClass, set[str], set[str]]],
        *, most_restrictive: bool,
    ) -> tuple[LicenseClass, set[str], set[str]]:
        collected = list(parts)
        keys: set[str] = set()
        unknown: set[str] = set()
        for _, part_keys, part_unknown in collected:
            keys.update(part_keys)
            unknown.update(part_unknown)
        classes = [part[0] for part in collected]
        if most_restrictive:
            license_class = max(classes, key=_RANK.__getitem__)
        else:
            license_class = min(classes, key=_RANK.__getitem__)
        return license_class, keys, unknown

    def connection_risk(self, source: LicenseProfile, target: LicenseProfile) -> Optional[ConnectionRisk]:
        """Return a reviewable finding for a dependency connection, if any."""
        if source.state is LicenseState.UNKNOWN or target.state is LicenseState.UNKNOWN:
            return ConnectionRisk(
                rule='unknown-license-in-connection', severity=self.unknown_severity,
                detail='a dependency connection touches a component whose license state is unknown',
            )
        if source.expressions == target.expressions:
            return None
        classes = {source.obligation, target.obligation}
        if LicenseClass.NETWORK_COPYLEFT in classes:
            return ConnectionRisk(
                rule='network-copyleft-crosses-license-boundary', severity=self.network_severity,
                detail='a network-copyleft component is connected to a differently licensed component',
            )
        if LicenseClass.STRONG_COPYLEFT in classes:
            return ConnectionRisk(
                rule='strong-copyleft-crosses-license-boundary', severity=self.strong_severity,
                detail='a strong-copyleft component is connected to a differently licensed component',
            )
        if LicenseClass.WEAK_COPYLEFT in classes:
            return ConnectionRisk(
                rule='weak-copyleft-crosses-license-boundary', severity=self.weak_severity,
                detail='a weak-copyleft component is connected to a differently licensed component',
            )
        return None


_LICENSING = get_spdx_licensing()


def _parse_expression(value: str) -> Any:
    try:
        return _LICENSING.parse(value)
    except Exception:
        return None


def _license_to_string(license_: License) -> str:
    if isinstance(license_, LicenseExpression):
        return license_.value.strip()
    if isinstance(license_, DisjunctiveLicense):
        return (license_.id or license_.name or 'UNKNOWN').strip()
    return 'UNKNOWN'
