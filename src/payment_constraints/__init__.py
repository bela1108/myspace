"""Payment-order cross-field constraint graph built on Marshmallow.

The package organizes the validation relationships of a payment order into a
queryable graph (field nodes + constraint edges), projects that graph by
execution role, and wires the projection into Marshmallow schema-level
validation, partial updates and nested contact data.

Public API::

    from payment_constraints import (
        Role,
        Access,
        FieldGroup,
        ConstraintGraph,
        ConstraintRule,
        FieldNode,
        Violation,
        build_payment_graph,
        PublicPaymentOrderSchema,
        ReviewerPaymentOrderSchema,
        PublicRevisionService,
        AuthorizedReviewService,
        PaymentRepository,
        Actor,
    )
"""

from __future__ import annotations

from .catalog import (
    OFFLINE_CASH,
    OFFLINE_CHECK,
    ONLINE_BANK,
    PAYMENT_METHOD_VALUES,
    build_payment_graph,
)
from .graph import (
    Access,
    ConstraintGraph,
    ConstraintRule,
    FieldGroup,
    FieldNode,
    GraphBoundaryError,
    GraphEdge,
    Role,
    Violation,
    violations_to_error_tree,
)
from .schemas import (
    ContactSchema,
    PublicPaymentOrderSchema,
    ReviewerPaymentOrderSchema,
)
from .services import (
    OPERATOR_ROLE,
    REVIEWER_ROLE,
    Actor,
    AuthorizedReviewService,
    ExternalResult,
    PaymentAuthorizationError,
    PaymentRepository,
    PublicRevisionService,
    ReviewResult,
    deep_merge,
    strip_restricted_fields,
)

__all__ = [
    "OFFLINE_CASH",
    "OFFLINE_CHECK",
    "ONLINE_BANK",
    "OPERATOR_ROLE",
    "PAYMENT_METHOD_VALUES",
    "REVIEWER_ROLE",
    "Access",
    "Actor",
    "AuthorizedReviewService",
    "ConstraintGraph",
    "ConstraintRule",
    "ContactSchema",
    "ExternalResult",
    "FieldGroup",
    "FieldNode",
    "GraphBoundaryError",
    "GraphEdge",
    "PaymentAuthorizationError",
    "PaymentRepository",
    "PublicPaymentOrderSchema",
    "PublicRevisionService",
    "ReviewResult",
    "ReviewerPaymentOrderSchema",
    "Role",
    "Violation",
    "build_payment_graph",
    "deep_merge",
    "strip_restricted_fields",
    "violations_to_error_tree",
]

__version__ = "1.0.0"
