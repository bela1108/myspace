=================
 Approval Workflow
=================

The approval API produces offline, versioned equivalence proofs. Identity
proofs use only syntax-based RFC 3986 normalization, including decoding
percent-encoded unreserved characters. Presentation rules are kept separate
and never establish that two URIs identify the same approved object.

Relative references require an explicit, absolute base URI. A server must not
select a base implicitly when none was supplied, even if a stored approval can
match the resulting string.

.. autoclass:: rfc3986.approval.EquivalenceProof
    :members:

.. autoclass:: rfc3986.approval.ApprovalRecord
    :members:

.. autoclass:: rfc3986.approval.ApprovalRegistry
    :members:

.. autofunction:: rfc3986.approval.canonical_identity

.. autofunction:: rfc3986.approval.display_normalize

.. autofunction:: rfc3986.approval.identity_rules

.. autofunction:: rfc3986.approval.is_identity_rule

.. autofunction:: rfc3986.approval.is_display_only_rule
