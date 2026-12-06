"""Role-aware Marshmallow schemas for payment orders.

The schema layer is the Marshmallow entry point for the constraint graph:

* PublicPaymentOrderSchema declares only ordinary fields, including the
  nested ContactSchema.  It never declares internal_note; Meta.unknown =
  EXCLUDE drops any restricted key a low-privilege client may send before
  validation.  Its schema-level validator runs only the public projection of
  the graph.
* ReviewerPaymentOrderSchema adds internal_note and runs the full graph, so
  the internal cross-field relationships are enforced only on the authorized
  review path.

During partial loads (the patch stage of a revision) the graph hook skips
cross-field rules: a patch may only touch one nested field, so rules that
need the whole document are evaluated after the patch is deep-merged into
the stored order by the service layer (a full, non-partial load).
"""

from __future__ import annotations

from typing import ClassVar

from marshmallow import EXCLUDE, Schema, ValidationError, fields, validates_schema
from marshmallow import validate as mm_validate

from .catalog import PAYMENT_METHOD_VALUES, build_payment_graph
from .graph import ConstraintGraph, Role, violations_to_error_tree

#: Canonical graph and its role projections (built once).
GRAPH = build_payment_graph()
PUBLIC_GRAPH = GRAPH.project(Role.PUBLIC)
REVIEWER_GRAPH = GRAPH


class ContactSchema(Schema):
    """Ordinary nested contact information (普通联系人)."""

    class Meta:
        unknown = EXCLUDE

    name = fields.String(allow_none=True, validate=mm_validate.Length(max=64))
    phone = fields.String(allow_none=True, validate=mm_validate.Length(max=20))
    company = fields.String(allow_none=True, validate=mm_validate.Length(max=128))


class _PaymentOrderGraphSchema(Schema):
    """Shared payment fields plus the graph-backed schema-level validator."""

    class Meta:
        unknown = EXCLUDE

    order_id = fields.String(allow_none=True, validate=mm_validate.Length(max=40))
    payment_method = fields.String(
        required=True,
        validate=mm_validate.OneOf(
            PAYMENT_METHOD_VALUES,
            error="不支持的付款方式：{input}（可选 offline_cash / offline_check / online_bank）",
        ),
    )
    contact = fields.Nested(ContactSchema, required=True)

    #: Role-projected graph; set by the concrete role schemas.
    graph_view: ClassVar[ConstraintGraph]

    @validates_schema
    def validate_cross_field_graph(self, data, *, partial=None, **kwargs):
        # Partial patch data is sparse; the service validates the merged
        # document with a full load, so cross-field rules do not fire here.
        if partial:
            return
        violations = self.graph_view.evaluate(data)
        if violations:
            raise ValidationError(violations_to_error_tree(violations))


class PublicPaymentOrderSchema(_PaymentOrderGraphSchema):
    """Low-privilege revision view: ordinary fields and public graph only."""

    graph_view = PUBLIC_GRAPH


class ReviewerPaymentOrderSchema(_PaymentOrderGraphSchema):
    """Review-and-sign view (审签岗): adds internal_note and the full graph."""

    internal_note = fields.String(
        allow_none=True,
        load_default=None,
        validate=mm_validate.Length(max=500),
    )
    graph_view = REVIEWER_GRAPH


def build_schema_for_role(role: Role | str, *, partial: bool = False) -> Schema:
    """Instantiate the schema appropriate for role."""
    role_enum = Role(role) if not isinstance(role, Role) else role
    schema_cls = (
        ReviewerPaymentOrderSchema
        if role_enum.allows_restricted
        else PublicPaymentOrderSchema
    )
    return schema_cls(partial=partial)
