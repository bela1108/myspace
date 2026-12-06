"""Execution paths for payment orders.

Two deliberately separated paths implement the confidentiality boundary:

* PublicRevisionService is the low-privilege ordinary revision path
  (普通修订单).  Restricted keys are stripped from the patch before Marshmallow
  sees it, the schema only declares public fields, and only the public
  projection of the constraint graph is evaluated.  The persisted
  internal_note is preserved but never returned.  Consequently two revisions
  that differ only in internal_note produce the same external result, and no
  branch of this path can reveal the restricted value.
* AuthorizedReviewService is the reviewer-and-sign (审签岗) internal-review
  path.  It requires the reviewer role, loads the full schema including
  internal_note and evaluates the complete graph.  Failures carry structured
  Violations with the exact responsible field plus an audit record, so an
  authorized submission that violates a constraint is traceable to the
  owning field.
"""

from __future__ import annotations

import copy
import datetime as dt
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from marshmallow import ValidationError

from .graph import ConstraintGraph, Role, Violation, violations_to_error_tree
from .schemas import GRAPH, PublicPaymentOrderSchema, ReviewerPaymentOrderSchema

#: Ordinary operator role allowed on the low-privilege revision path.
OPERATOR_ROLE = "operator"
#: Review-and-sign role (审签岗) allowed on the authorized review path.
REVIEWER_ROLE = "reviewer"

#: Top-level field paths that are restricted to the reviewer path.
RESTRICTED_TOP_LEVEL_FIELDS: tuple[str, ...] = ("internal_note",)


class PaymentAuthorizationError(PermissionError):
    """Raised when an actor lacks the role required by an execution path."""


@dataclass(frozen=True)
class Actor:
    """A authenticated caller with a set of business roles."""

    actor_id: str
    roles: frozenset[str]
    display_name: str = ""

    def has_role(self, role: str) -> bool:
        return role in self.roles


@dataclass
class ExternalResult:
    """Result returned on the external (role-safe) channel."""

    accepted: bool
    status: str
    errors: dict[str, Any]
    order: dict[str, Any] | None
    violations: list[Violation] = field(default_factory=list)
    audit: dict[str, Any] = field(default_factory=dict)

    def external_surface(self) -> dict[str, Any]:
        """The only data a low-privilege caller may observe."""
        return {"status": self.status, "errors": self.errors, "order": self.order}


@dataclass
class ReviewResult(ExternalResult):
    """Result of the authorized review path, including provenance."""

    reviewer_id: str | None = None


class PaymentRepository:
    """Small in-memory payment-order store used by the execution paths."""

    def __init__(self, seed: Mapping[str, Any] | None = None) -> None:
        self._orders: dict[str, dict[str, Any]] = {}
        if seed is not None:
            self.save(dict(seed))

    def get(self, order_id: str) -> dict[str, Any] | None:
        order = self._orders.get(order_id)
        return copy.deepcopy(order) if order is not None else None

    def save(self, order: Mapping[str, Any]) -> None:
        self._orders[str(order["order_id"])] = copy.deepcopy(dict(order))

    def all_ids(self) -> list[str]:
        return sorted(self._orders)


def deep_merge(base: Mapping[str, Any], patch: Mapping[str, Any]) -> dict[str, Any]:
    """Recursively merge a partial patch into a stored document."""
    merged: dict[str, Any] = copy.deepcopy(dict(base))
    for key, value in patch.items():
        if isinstance(value, Mapping) and isinstance(merged.get(key), dict):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def strip_restricted_fields(
    data: Mapping[str, Any],
    restricted: tuple[str, ...] = RESTRICTED_TOP_LEVEL_FIELDS,
) -> dict[str, Any]:
    """Remove reviewer-only top-level fields from a low-privilege payload."""
    blocked = set(restricted)
    return {
        key: copy.deepcopy(value) for key, value in data.items() if key not in blocked
    }


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


class PublicRevisionService:
    """Low-privilege partial-revision path for ordinary payment orders."""

    def __init__(
        self,
        repository: PaymentRepository,
        *,
        schema_cls: type[PublicPaymentOrderSchema] = PublicPaymentOrderSchema,
    ) -> None:
        self.repository = repository
        self.schema_cls = schema_cls

    def revise(
        self,
        actor: Actor,
        order_id: str,
        changes: Mapping[str, Any],
    ) -> ExternalResult:
        if not (actor.has_role(OPERATOR_ROLE) or actor.has_role(REVIEWER_ROLE)):
            msg = f"actor {actor.actor_id!r} has no payment revision role"
            raise PaymentAuthorizationError(msg)

        stored = self.repository.get(order_id)
        if stored is None:
            return ExternalResult(
                accepted=False,
                status="rejected",
                errors={"order_id": [f"付款单 {order_id} 不存在"]},
                order=None,
            )

        # Boundary 1: restricted keys never reach Marshmallow on this path.
        safe_changes = strip_restricted_fields(changes)

        # Stage 1: field/shape validation of the partial patch.  The graph
        # hook is skipped for partial loads (see schemas.py).
        patch_schema = self.schema_cls()
        try:
            validated_patch = patch_schema.load(safe_changes, partial=True)
        except ValidationError as exc:
            return ExternalResult(
                accepted=False,
                status="rejected",
                errors=dict(exc.messages),
                order=None,
            )

        # Stage 2: merge with the persisted document and validate the complete
        # merged order with the public graph projection.
        merged = deep_merge(stored, validated_patch)
        full_schema = self.schema_cls()
        try:
            full_schema.load(merged)
        except ValidationError as exc:
            return ExternalResult(
                accepted=False,
                status="rejected",
                errors=dict(exc.messages),
                order=None,
            )

        # Persist the merged document (the stored internal_note is untouched
        # because the patch never carried a validated restricted key).
        self.repository.save(merged)

        # External view is dumped through the public schema: internal_note is
        # not a declared field and therefore never serialized.
        external_order = full_schema.dump(merged)
        return ExternalResult(
            accepted=True,
            status="accepted",
            errors={},
            order=external_order,
        )


class AuthorizedReviewService:
    """Authorized internal-review path for reviewer-and-sign users.

    This is the only execution path that accepts and validates
    internal_note and evaluates the restricted graph rules.  It returns
    field-accurate Marshmallow errors together with structured Violations
    (rule id + responsible field) and an audit record.
    """

    def __init__(
        self,
        repository: PaymentRepository | None = None,
        *,
        graph: ConstraintGraph = GRAPH,
        schema_cls: type[ReviewerPaymentOrderSchema] = ReviewerPaymentOrderSchema,
    ) -> None:
        self.repository = repository if repository is not None else PaymentRepository()
        self.graph = graph
        self.schema_cls = schema_cls

    def _require_reviewer(self, actor: Actor) -> None:
        if not actor.has_role(REVIEWER_ROLE):
            msg = (
                f"actor {actor.actor_id!r} lacks the {REVIEWER_ROLE!r} role; "
                "internal remarks and review constraints are only available "
                "on the authorized review path"
            )
            raise PaymentAuthorizationError(msg)

    def _audit_record(
        self,
        actor: Actor,
        document: Mapping[str, Any],
        violations: list[Violation],
        decision: str,
    ) -> dict[str, Any]:
        return {
            "path": "authorized_review",
            "role": Role.REVIEWER.value,
            "actor_id": actor.actor_id,
            "submitted_at": _now_iso(),
            "active_rule_ids": [
                rule.rule_id for rule in self.graph.active_rules(document)
            ],
            "decision": decision,
            "violations": [violation.to_dict() for violation in violations],
        }

    def submit(self, actor: Actor, payload: Mapping[str, Any]) -> ReviewResult:
        """Validate and, when accepted, persist a full reviewed payment."""
        self._require_reviewer(actor)
        schema = self.schema_cls()

        try:
            loaded = schema.load(payload)
        except ValidationError as exc:
            # Re-run the full graph on the submitted material to attach
            # structured provenance; the schema error tree already carries
            # the same field-localized messages.
            violations = self.graph.evaluate(payload)
            audit = self._audit_record(actor, payload, violations, decision="rejected")
            return ReviewResult(
                accepted=False,
                status="rejected",
                errors=dict(exc.messages),
                order=None,
                violations=violations,
                audit=audit,
                reviewer_id=actor.actor_id,
            )

        violations = self.graph.evaluate(loaded)
        if violations:
            # Defensive: the schema validator normally raises before here.
            audit = self._audit_record(actor, loaded, violations, decision="rejected")
            return ReviewResult(
                accepted=False,
                status="rejected",
                errors=violations_to_error_tree(violations),
                order=None,
                violations=violations,
                audit=audit,
                reviewer_id=actor.actor_id,
            )

        self.repository.save(loaded)
        reviewed_order = schema.dump(loaded)
        audit = self._audit_record(actor, loaded, [], decision="approved")
        return ReviewResult(
            accepted=True,
            status="accepted",
            errors={},
            order=reviewed_order,
            violations=[],
            audit=audit,
            reviewer_id=actor.actor_id,
        )
