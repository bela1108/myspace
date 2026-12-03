# -*- coding: utf-8 -*-

"""Optional field-category claim authorization for signed JSON.

This module is an opt-in layer on top of the existing signedjson.sign
signature verification.  The wire format and the Ed25519 signature
calculation are unchanged: every conclusion starts from the original
verify_signed_json check.

The signed checklist itself declares, inside the canonical (and therefore
signature-covered) payload, the field category of every item (for example
packaging or license) and an optional scope such as a product line.  A
compliance-side AuthorizationRegistry records which signing entity is
allowed to confirm which category/scope and which grants have been revoked.
Evaluating one and the same signed JSON document against different frozen
policy snapshots yields a publication-time proof (the policy in force when
the document was released, together with the still-valid signatures) and a
current re-review conclusion (later, possibly scoped, revocations).

Multi-role signatures, composite fields spanning several categories and
unknown business categories all produce explicit, per-category results.
"""

from __future__ import annotations

from collections.abc import Mapping as MappingABC
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

from signedjson.sign import SignatureVerifyException, verify_signed_json
from signedjson.types import VerifyKey

JsonDict = Dict[str, Any]

#: Field-category acceptance statuses.
STATUS_ACCEPTED = "accepted"
STATUS_REVOKED = "revoked"
STATUS_SIGNATURE_INVALID = "signature_invalid"
STATUS_UNKNOWN_SIGNER = "unknown_signer"
STATUS_NOT_AUTHORIZED = "not_authorized"
STATUS_MISSING_SIGNATURE = "missing_signature"
STATUS_UNKNOWN_CATEGORY = "unknown_category"
STATUS_MALFORMED_ITEM = "malformed_item"

#: Authorization decision statuses (compliance policy, independent of crypto).
AUTH_GRANTED = "granted"
AUTH_REVOKED = "revoked"
AUTH_NOT_GRANTED = "not_granted"

#: Evaluation modes used in reports.
MODE_PUBLICATION_PROOF = "publication_proof"
MODE_CURRENT_REVIEW = "current_review"

#: When no role/category is accepted, the first status in this list is the
#: decisive, most actionable failure.  Full per-role detail is always kept.
_FAILURE_PRECEDENCE = [
    STATUS_REVOKED,
    STATUS_SIGNATURE_INVALID,
    STATUS_UNKNOWN_SIGNER,
    STATUS_NOT_AUTHORIZED,
    STATUS_MISSING_SIGNATURE,
    STATUS_UNKNOWN_CATEGORY,
    STATUS_MALFORMED_ITEM,
]

Scope = Dict[str, str]
AuthorizationInput = Union["AuthorizationRegistry", "AuthorizationView"]


class ClaimFormatError(ValueError):
    """The signed JSON does not have the expected checklist shape."""


def normalize_scope(scope: Optional[MappingABC[str, Any]]) -> Scope:
    """Normalize a scope mapping to dimension/value string pairs."""
    if not scope:
        return {}
    return {str(key): str(value) for key, value in scope.items()}


def scope_matches(
    constraint: MappingABC[str, Any], actual: MappingABC[str, Any]
) -> bool:
    """Return whether every constraint dimension is satisfied by actual.

    An empty constraint matches every scope.  A grant/revocation scope is a
    constraint subset of the item scope, so product_line=line-alpha matches
    an item scoped to product_line=line-alpha (and any extra dimensions).
    """
    return all(str(actual.get(key)) == str(value) for key, value in constraint.items())


def scope_label(scope: MappingABC[str, Any]) -> str:
    """Stable human/JSON label for a scope, e.g. product_line=line-alpha."""
    if not scope:
        return "*"
    return ";".join("%s=%s" % (key, scope[key]) for key in sorted(scope))


def _failure_precedence_index(status: str) -> int:
    try:
        return _FAILURE_PRECEDENCE.index(status)
    except ValueError:
        return len(_FAILURE_PRECEDENCE)


def decisive_failure(statuses: List[str]) -> str:
    """Pick the decisive failure status from a list of statuses."""
    failures = [status for status in statuses if status != STATUS_ACCEPTED]
    if not failures:
        return STATUS_ACCEPTED
    return min(failures, key=_failure_precedence_index)


@dataclass(frozen=True)
class Grant:
    """A compliance grant: entity may confirm category under scope."""

    entity: str
    category: str
    scope: Scope = field(default_factory=dict)
    grant_id: Optional[str] = None
    granted_at: Optional[str] = None
    reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Revocation:
    """A scoped revocation superseding matching grants for one entity/category."""

    entity: str
    category: str
    scope: Scope = field(default_factory=dict)
    revocation_id: Optional[str] = None
    revoked_at: Optional[str] = None
    reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class AuthorizationDecision:
    """The policy decision for one entity/category/scope."""

    status: str
    entity: str
    category: str
    scope: Scope
    reason: str
    grant: Optional[Grant] = None
    revocation: Optional[Revocation] = None


@dataclass(frozen=True)
class AuthorizationView:
    """An immutable policy snapshot used for one evaluation.

    Pass the snapshot taken at publication time to preserve the release
    proof, and a fresh snapshot after revocations for current re-review.
    """

    grants: Tuple[Grant, ...] = ()
    revocations: Tuple[Revocation, ...] = ()
    known_categories: Optional[frozenset] = None

    def is_known_category(self, category: str) -> bool:
        if self.known_categories is not None:
            return category in self.known_categories
        return any(grant.category == category for grant in self.grants) or any(
            revocation.category == category for revocation in self.revocations
        )

    def decide(
        self,
        entity: str,
        category: str,
        scope: Optional[MappingABC[str, Any]] = None,
    ) -> AuthorizationDecision:
        """Decide whether entity is authorized for category/scope."""
        normalized_scope = normalize_scope(scope)

        matching_revocations = [
            revocation
            for revocation in self.revocations
            if revocation.entity == entity
            and revocation.category == category
            and scope_matches(revocation.scope, normalized_scope)
        ]
        if matching_revocations:
            revocation = matching_revocations[-1]
            return AuthorizationDecision(
                status=AUTH_REVOKED,
                entity=entity,
                category=category,
                scope=normalized_scope,
                reason="revocation %s covers %s/%s @ %s"
                % (
                    revocation.revocation_id or "<no-id>",
                    entity,
                    category,
                    scope_label(normalized_scope),
                ),
                revocation=revocation,
            )

        matching_grants = [
            grant
            for grant in self.grants
            if grant.entity == entity
            and grant.category == category
            and scope_matches(grant.scope, normalized_scope)
        ]
        if matching_grants:
            grant = matching_grants[-1]
            return AuthorizationDecision(
                status=AUTH_GRANTED,
                entity=entity,
                category=category,
                scope=normalized_scope,
                reason="grant %s authorizes %s/%s @ %s"
                % (
                    grant.grant_id or "<no-id>",
                    entity,
                    category,
                    scope_label(normalized_scope),
                ),
                grant=grant,
            )

        return AuthorizationDecision(
            status=AUTH_NOT_GRANTED,
            entity=entity,
            category=category,
            scope=normalized_scope,
            reason="no active grant covers %s/%s @ %s"
            % (entity, category, scope_label(normalized_scope)),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "known_categories": sorted(self.known_categories)
            if self.known_categories is not None
            else None,
            "grants": [grant.to_dict() for grant in self.grants],
            "revocations": [revocation.to_dict() for revocation in self.revocations],
        }


class AuthorizationRegistry:
    """Mutable compliance authorization registry.

    Grants and scoped revocations are recorded as audit events.  Use
    snapshot() to freeze the policy state for an evaluation.
    """

    def __init__(self, known_categories: Optional[Iterable[str]] = None) -> None:
        self._known_categories: Optional[frozenset] = (
            None if known_categories is None else frozenset(known_categories)
        )
        self._grants: List[Grant] = []
        self._revocations: List[Revocation] = []

    def add_grant(
        self,
        entity: str,
        category: str,
        scope: Optional[MappingABC[str, Any]] = None,
        grant_id: Optional[str] = None,
        granted_at: Optional[str] = None,
        reason: Optional[str] = None,
    ) -> Grant:
        grant = Grant(
            entity=entity,
            category=category,
            scope=normalize_scope(scope),
            grant_id=grant_id,
            granted_at=granted_at,
            reason=reason,
        )
        self._grants.append(grant)
        return grant

    def revoke(
        self,
        entity: str,
        category: str,
        scope: Optional[MappingABC[str, Any]] = None,
        revocation_id: Optional[str] = None,
        revoked_at: Optional[str] = None,
        reason: Optional[str] = None,
    ) -> Revocation:
        revocation = Revocation(
            entity=entity,
            category=category,
            scope=normalize_scope(scope),
            revocation_id=revocation_id,
            revoked_at=revoked_at,
            reason=reason,
        )
        self._revocations.append(revocation)
        return revocation

    def snapshot(self) -> AuthorizationView:
        return AuthorizationView(
            grants=tuple(self._grants),
            revocations=tuple(self._revocations),
            known_categories=self._known_categories,
        )

    def decide(
        self,
        entity: str,
        category: str,
        scope: Optional[MappingABC[str, Any]] = None,
    ) -> AuthorizationDecision:
        return self.snapshot().decide(entity, category, scope)

    def to_dict(self) -> Dict[str, Any]:
        return self.snapshot().to_dict()


class KeyRing:
    """Verify keys indexed by (entity_name, key_id).

    The entity name is the signature_name used with sign_json; the key id is
    derived from the key algorithm/version exactly as in the existing code.
    """

    def __init__(self) -> None:
        self._keys: Dict[Tuple[str, str], VerifyKey] = {}

    def register(self, entity: str, verify_key: VerifyKey) -> KeyRing:
        key_id = "%s:%s" % (verify_key.alg, verify_key.version)
        self._keys[(entity, key_id)] = verify_key
        return self

    def get(self, entity: str, key_id: str) -> Optional[VerifyKey]:
        return self._keys.get((entity, key_id))

    def key_ids_for(self, entity: str) -> List[str]:
        return sorted(
            key_id
            for registered_entity, key_id in self._keys
            if registered_entity == entity
        )

    @classmethod
    def from_entity_keys(
        cls, entity_keys: MappingABC[str, VerifyKey]
    ) -> KeyRing:
        ring = cls()
        for entity, verify_key in entity_keys.items():
            ring.register(entity, verify_key)
        return ring


@dataclass
class SignatureResult:
    """Result of verifying one (entity, key_id) signature via the original API."""

    entity: str
    key_id: str
    valid: bool
    verifiable: bool
    status: str
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class RoleCategoryResult:
    """How one signing role fares for one field category."""

    entity: str
    key_id: Optional[str]
    signature_status: str
    signature_valid: bool
    authorization_status: str
    accepted: bool
    reason: str
    grant_id: Optional[str] = None
    revocation_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CategoryResult:
    """The category-level conclusion for one item's category contribution."""

    category: str
    scope: Scope
    status: str
    accepted: bool
    signer: Optional[str]
    key_id: Optional[str]
    reason: str
    roles: List[RoleCategoryResult] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "category": self.category,
            "scope": dict(self.scope),
            "scope_label": scope_label(self.scope),
            "status": self.status,
            "accepted": self.accepted,
            "signer": self.signer,
            "key_id": self.key_id,
            "reason": self.reason,
            "roles": [role.to_dict() for role in self.roles],
        }


@dataclass
class FieldResult:
    """Aggregate conclusion for one checklist item, including composites."""

    item_id: str
    field: str
    categories: List[str]
    scope: Scope
    status: str
    accepted: bool
    partial: bool
    category_results: List[CategoryResult]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "item_id": self.item_id,
            "field": self.field,
            "categories": list(self.categories),
            "scope": dict(self.scope),
            "scope_label": scope_label(self.scope),
            "status": self.status,
            "accepted": self.accepted,
            "partial": self.partial,
            "category_results": [
                category.to_dict() for category in self.category_results
            ],
        }


@dataclass
class AcceptanceReport:
    """Full field-category acceptance report for one signed checklist."""

    mode: str
    document_id: Optional[str]
    issued_at: Optional[str]
    evaluated_at: Optional[str]
    signature_results: List[SignatureResult]
    fields: List[FieldResult]
    category_conclusions: Dict[str, Dict[str, Dict[str, Any]]]
    review_flags: List[str]

    @property
    def proof_intact(self) -> bool:
        """True when every present signature was cryptographically verified."""
        return bool(self.signature_results) and all(
            result.valid for result in self.signature_results
        )

    @property
    def signature_summary(self) -> Dict[str, int]:
        return {
            "present": len(self.signature_results),
            "valid": sum(1 for result in self.signature_results if result.valid),
            "invalid": sum(
                1
                for result in self.signature_results
                if not result.valid and result.verifiable
            ),
            "unverifiable": sum(
                1 for result in self.signature_results if not result.verifiable
            ),
        }

    @property
    def accepted(self) -> bool:
        """True when every checklist field is accepted under the policy."""
        return all(field_result.accepted for field_result in self.fields)

    @property
    def counts(self) -> Dict[str, int]:
        status_counts: Dict[str, int] = {}
        for field_result in self.fields:
            status_counts[field_result.status] = (
                status_counts.get(field_result.status, 0) + 1
            )
        return {
            "fields": len(self.fields),
            "accepted_fields": sum(1 for f in self.fields if f.accepted),
            "partial_fields": sum(1 for f in self.fields if f.partial),
            **status_counts,
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "mode": self.mode,
            "document_id": self.document_id,
            "issued_at": self.issued_at,
            "evaluated_at": self.evaluated_at,
            "proof_intact": self.proof_intact,
            "signature_summary": self.signature_summary,
            "accepted": self.accepted,
            "review_required": bool(self.review_flags),
            "review_flags": list(self.review_flags),
            "counts": self.counts,
            "signature_results": [
                result.to_dict() for result in self.signature_results
            ],
            "fields": [field_result.to_dict() for field_result in self.fields],
            "category_conclusions": self.category_conclusions,
        }


@dataclass(frozen=True)
class ClaimSchema:
    """Key names used to locate checklist items and claim metadata.

    Defaults match the delivery checklist shape; other layouts can override
    them.
    """

    items_key: str = "items"
    item_id_key: str = "item_id"
    field_key: str = "field"
    category_key: str = "category"
    categories_key: str = "categories"
    scope_key: str = "product_line"
    scope_map_key: str = "scope"
    document_id_key: str = "checklist_id"
    issued_at_key: str = "issued_at"


def verify_document_signatures(
    signed_json: JsonDict, key_ring: KeyRing
) -> List[SignatureResult]:
    """Verify every signature present via the original signedjson API.

    Each (entity, key_id) signature is checked with the key registered in
    key_ring.  Failures are captured as SignatureResult so multi-role
    documents always yield explicit results instead of raising mid-report.
    """
    results: List[SignatureResult] = []
    signatures = signed_json.get("signatures") or {}

    for entity in sorted(signatures):
        entity_signatures = signatures[entity] or {}
        for key_id in sorted(entity_signatures):
            verify_key = key_ring.get(entity, key_id)
            if verify_key is None:
                results.append(
                    SignatureResult(
                        entity=entity,
                        key_id=key_id,
                        valid=False,
                        verifiable=False,
                        status=STATUS_UNKNOWN_SIGNER,
                        error="No verify key registered for %s %s"
                        % (entity, key_id),
                    )
                )
                continue
            try:
                verify_signed_json(signed_json, entity, verify_key)
            except SignatureVerifyException as exc:
                results.append(
                    SignatureResult(
                        entity=entity,
                        key_id=key_id,
                        valid=False,
                        verifiable=True,
                        status=STATUS_SIGNATURE_INVALID,
                        error=str(exc),
                    )
                )
            else:
                results.append(
                    SignatureResult(
                        entity=entity,
                        key_id=key_id,
                        valid=True,
                        verifiable=True,
                        status=STATUS_ACCEPTED,
                    )
                )
    return results


def _extract_categories(
    item: MappingABC[str, Any], schema: ClaimSchema
) -> List[str]:
    categories: List[str] = []
    raw_categories = item.get(schema.categories_key)
    if isinstance(raw_categories, list):
        for value in raw_categories:
            category = str(value)
            if category and category not in categories:
                categories.append(category)
    if not categories:
        single_category = item.get(schema.category_key)
        if single_category is not None and str(single_category):
            categories.append(str(single_category))
    return categories


def _extract_scope(item: MappingABC[str, Any], schema: ClaimSchema) -> Scope:
    raw_scope = item.get(schema.scope_map_key)
    if isinstance(raw_scope, MappingABC):
        return normalize_scope(raw_scope)
    scope_value = item.get(schema.scope_key)
    if scope_value is not None:
        return {schema.scope_key: str(scope_value)}
    return {}


def _entity_signature_state(
    entity: str, signature_results: List[SignatureResult]
) -> Tuple[bool, Optional[str], str, Optional[str]]:
    """Aggregate all key signatures of one entity into one role state."""
    entity_results = [
        result for result in signature_results if result.entity == entity
    ]
    if any(result.valid for result in entity_results):
        valid_result = next(result for result in entity_results if result.valid)
        return True, valid_result.key_id, STATUS_ACCEPTED, None

    key_id = entity_results[0].key_id if entity_results else None
    if entity_results and not any(result.verifiable for result in entity_results):
        return (
            False,
            key_id,
            STATUS_UNKNOWN_SIGNER,
            next((result.error for result in entity_results if result.error), None),
        )
    error = next((result.error for result in entity_results if result.error), None)
    return False, key_id, STATUS_SIGNATURE_INVALID, error


def _role_category_status(role: RoleCategoryResult) -> str:
    if role.accepted:
        return STATUS_ACCEPTED
    if not role.signature_valid:
        return role.signature_status
    if role.authorization_status == AUTH_REVOKED:
        return STATUS_REVOKED
    return STATUS_NOT_AUTHORIZED


def _evaluate_category(
    category: str,
    scope: Scope,
    signature_results: List[SignatureResult],
    view: AuthorizationView,
) -> CategoryResult:
    if not view.is_known_category(category):
        return CategoryResult(
            category=category,
            scope=dict(scope),
            status=STATUS_UNKNOWN_CATEGORY,
            accepted=False,
            signer=None,
            key_id=None,
            reason=(
                "Business category %r is not in the registered field-category "
                "catalog; it gets an explicit unknown-category result and is "
                "not accepted automatically." % category
            ),
            roles=[],
        )

    entities = sorted({result.entity for result in signature_results})
    roles: List[RoleCategoryResult] = []
    for entity in entities:
        signature_valid, key_id, signature_status, signature_error = (
            _entity_signature_state(entity, signature_results)
        )
        decision = view.decide(entity, category, scope)

        if signature_valid:
            if decision.status == AUTH_GRANTED:
                role_status = STATUS_ACCEPTED
                accepted = True
                reason = (
                    "Original signedjson verification passed for %s %s; %s."
                    % (entity, key_id, decision.reason)
                )
            elif decision.status == AUTH_REVOKED:
                role_status = STATUS_REVOKED
                accepted = False
                reason = "Signature is valid, but %s." % decision.reason
            else:
                role_status = STATUS_NOT_AUTHORIZED
                accepted = False
                reason = "Signature is valid, but %s." % decision.reason
        else:
            role_status = signature_status
            accepted = False
            reason = "Signature check failed (%s); authorization decision: %s." % (
                signature_error or signature_status,
                decision.status,
            )

        roles.append(
            RoleCategoryResult(
                entity=entity,
                key_id=key_id,
                signature_status=signature_status,
                signature_valid=signature_valid,
                authorization_status=decision.status,
                accepted=accepted,
                reason=reason,
                grant_id=(
                    decision.grant.grant_id
                    if decision.grant is not None
                    else None
                ),
                revocation_id=decision.revocation.revocation_id
                if decision.revocation is not None
                else None,
            )
        )

    accepted_roles = [role for role in roles if role.accepted]
    if accepted_roles:
        chosen = accepted_roles[0]
        return CategoryResult(
            category=category,
            scope=dict(scope),
            status=STATUS_ACCEPTED,
            accepted=True,
            signer=chosen.entity,
            key_id=chosen.key_id,
            reason=chosen.reason,
            roles=roles,
        )

    if not roles:
        return CategoryResult(
            category=category,
            scope=dict(scope),
            status=STATUS_MISSING_SIGNATURE,
            accepted=False,
            signer=None,
            key_id=None,
            reason="No signature is present for category %s @ %s."
            % (category, scope_label(scope)),
            roles=[],
        )

    role_statuses = [_role_category_status(role) for role in roles]
    status = decisive_failure(role_statuses)
    chosen = next(
        role for role, role_status in zip(roles, role_statuses) if role_status == status
    )
    return CategoryResult(
        category=category,
        scope=dict(scope),
        status=status,
        accepted=False,
        signer=chosen.entity,
        key_id=chosen.key_id,
        reason=chosen.reason,
        roles=roles,
    )


def evaluate_claims(
    signed_json: JsonDict,
    key_ring: KeyRing,
    authorization: AuthorizationInput,
    schema: Optional[ClaimSchema] = None,
    mode: str = MODE_CURRENT_REVIEW,
    evaluated_at: Optional[str] = None,
) -> AcceptanceReport:
    """Evaluate field-category acceptance for one signed JSON document.

    Args:
        signed_json: A signed JSON object in the existing signedjson format.
        key_ring: Verify keys for the signing entities, indexed by entity and
            key id.
        authorization: An AuthorizationRegistry (its current snapshot is
            used) or a frozen AuthorizationView for publication-time vs
            current-review policy states.
        schema: Key-name mapping for the checklist layout.
        mode: Label for the evaluation context (publication_proof or
            current_review by convention).
        evaluated_at: Optional ISO-8601 label of the review instant.

    Returns:
        An AcceptanceReport with per-signature, per-field and per
        (category, scope) conclusions.
    """
    claim_schema = schema or ClaimSchema()
    if hasattr(authorization, "snapshot"):
        view = authorization.snapshot()
    else:
        view = authorization
    if not isinstance(view, AuthorizationView):
        raise TypeError(
            "authorization must be an AuthorizationRegistry or AuthorizationView"
        )

    signature_results = verify_document_signatures(signed_json, key_ring)

    document_id = signed_json.get(claim_schema.document_id_key)
    issued_at = signed_json.get(claim_schema.issued_at_key)
    raw_items = signed_json.get(claim_schema.items_key, [])
    if raw_items is None:
        raw_items = []
    if not isinstance(raw_items, list):
        raise ClaimFormatError(
            "Expected %r to be a list of checklist items" % claim_schema.items_key
        )

    fields: List[FieldResult] = []
    conclusions: Dict[str, Dict[str, Dict[str, Any]]] = {}
    review_flags: List[str] = []

    for index, item in enumerate(raw_items):
        if not isinstance(item, MappingABC):
            item_id = "item-%d" % index
            fields.append(
                FieldResult(
                    item_id=item_id,
                    field=item_id,
                    categories=[],
                    scope={},
                    status=STATUS_MALFORMED_ITEM,
                    accepted=False,
                    partial=False,
                    category_results=[],
                )
            )
            review_flags.append("malformed_item:%s" % item_id)
            continue

        item_id = str(item.get(claim_schema.item_id_key) or "item-%d" % index)
        field_name = str(item.get(claim_schema.field_key) or item_id)
        categories = _extract_categories(item, claim_schema)
        scope = _extract_scope(item, claim_schema)

        if not categories:
            category_results: List[CategoryResult] = [
                CategoryResult(
                    category="",
                    scope=dict(scope),
                    status=STATUS_MALFORMED_ITEM,
                    accepted=False,
                    signer=None,
                    key_id=None,
                    reason="Item %s declares neither %r nor %r."
                    % (
                        item_id,
                        claim_schema.category_key,
                        claim_schema.categories_key,
                    ),
                    roles=[],
                )
            ]
            review_flags.append("malformed_item:%s:no_category" % item_id)
        else:
            category_results = [
                _evaluate_category(category, scope, signature_results, view)
                for category in categories
            ]

        field_status = decisive_failure(
            [result.status for result in category_results]
        )
        accepted = all(result.accepted for result in category_results)
        accepted_count = sum(1 for result in category_results if result.accepted)
        partial = 0 < accepted_count < len(category_results)

        fields.append(
            FieldResult(
                item_id=item_id,
                field=field_name,
                categories=list(categories),
                scope=dict(scope),
                status=field_status,
                accepted=accepted,
                partial=partial,
                category_results=category_results,
            )
        )

        for category_result in category_results:
            category = category_result.category or "<unclassified>"
            label = scope_label(category_result.scope)

            if category_result.status == STATUS_UNKNOWN_CATEGORY:
                review_flags.append(
                    "unknown_category:%s:%s"
                    % (item_id, category_result.category or "<none>")
                )
            elif category_result.status == STATUS_SIGNATURE_INVALID:
                review_flags.append(
                    "signature_invalid:%s:%s"
                    % (item_id, category_result.signer or "?")
                )
            elif category_result.status == STATUS_UNKNOWN_SIGNER:
                review_flags.append(
                    "unknown_signer:%s:%s"
                    % (item_id, category_result.signer or "?")
                )
            elif category_result.status == STATUS_REVOKED:
                review_flags.append(
                    "revoked_scope:%s:%s:%s"
                    % (category_result.category, label, category_result.signer or "?")
                )

            category_bucket = conclusions.setdefault(category, {})
            bucket = category_bucket.setdefault(
                label,
                {
                    "category": category_result.category or None,
                    "scope": dict(category_result.scope),
                    "scope_label": label,
                    "status": STATUS_ACCEPTED,
                    "accepted": True,
                    "item_ids": [],
                    "signers": set(),
                    "reasons": [],
                },
            )
            bucket["item_ids"].append(item_id)
            if category_result.signer is not None:
                bucket["signers"].add(category_result.signer)
            if category_result.status != STATUS_ACCEPTED:
                bucket["accepted"] = False
                if (
                    _failure_precedence_index(category_result.status)
                    < _failure_precedence_index(bucket["status"])
                ):
                    bucket["status"] = category_result.status
            if (
                category_result.reason
                and category_result.reason not in bucket["reasons"]
            ):
                bucket["reasons"].append(category_result.reason)

    finalized_conclusions: Dict[str, Dict[str, Dict[str, Any]]] = {}
    for category, labels in conclusions.items():
        finalized_conclusions[category] = {}
        for label, bucket in labels.items():
            bucket["signers"] = sorted(bucket["signers"])
            bucket["item_ids"] = sorted(set(bucket["item_ids"]))
            finalized_conclusions[category][label] = bucket

    if not signature_results:
        review_flags.append("no_signatures_present")
    elif not all(result.valid for result in signature_results):
        review_flags.append("signature_verification_failure")

    return AcceptanceReport(
        mode=mode,
        document_id=str(document_id) if document_id is not None else None,
        issued_at=str(issued_at) if issued_at is not None else None,
        evaluated_at=evaluated_at,
        signature_results=signature_results,
        fields=fields,
        category_conclusions=finalized_conclusions,
        review_flags=review_flags,
    )


def format_acceptance_report(report: AcceptanceReport) -> str:
    """Render a compact human-readable summary of an acceptance report."""
    lines = [
        "Acceptance report (mode=%s, document=%s, proof_intact=%s)"
        % (report.mode, report.document_id, report.proof_intact),
        "Signatures: %s" % report.signature_summary,
    ]
    for category, labels in sorted(report.category_conclusions.items()):
        for label, conclusion in sorted(labels.items()):
            lines.append(
                "  [%s] %s @ %s accepted=%s signers=%s items=%s"
                % (
                    conclusion["status"],
                    category,
                    label,
                    conclusion["accepted"],
                    ",".join(conclusion["signers"]) or "-",
                    ",".join(conclusion["item_ids"]),
                )
            )
    for field_result in report.fields:
        if field_result.partial or not field_result.accepted:
            lines.append(
                "  field %s (%s) -> %s partial=%s"
                % (
                    field_result.item_id,
                    ",".join(field_result.categories) or "?",
                    field_result.status,
                    field_result.partial,
                )
            )
    if report.review_flags:
        lines.append("Review flags:")
        lines.extend("  - %s" % flag for flag in report.review_flags)
    return chr(10).join(lines)
