"""Registration approval ledger and sensitivity projection configuration.

The ledger is the audit authority's record of *which implementation* was
approved for which capability at registration time. Plugin code never
self-asserts approval; the :class:`pluggy.CapabilityPolicy` consults this
ledger while stamping each ``HookImpl`` during ``PluginManager.register``.
"""

from __future__ import annotations

from pluggy import CapabilityPolicy


#: Capability tokens for the two financial projections.
FINANCE_LEDGER = "finance.ledger"
FINANCE_ACCOUNTS = "finance.accounts"

#: Parameter-name -> capability projection used by the adjudication engine.
#: Only parameters listed here are treated as sensitive; an implementation
#: that does not declare such a parameter never projects it and therefore
#: needs no approval for it.
PARAM_CAPABILITIES: dict[str, str] = {
    "ledger": FINANCE_LEDGER,
    "accounts": FINANCE_ACCOUNTS,
}

#: The three local plugins mounted by the scenario, in canonical order.
PLUGIN_NAMES: tuple[str, ...] = (
    "audit_ledger",
    "audit_accounts",
    "shadow_custom",
)

#: Registration-time approvals:
#: ``(plugin_name, hook_name, implementation_name, granted capabilities)``.
#:
#: * ``audit_ledger.audit_review`` is a legacy narrow signature that only
#:   declares ``ledger`` and is approved for ``finance.ledger``.
#: * ``audit_ledger.audit_review_guard`` is a new-style wrapper that
#:   declares both financial projections and is approved for both.
#: * ``audit_accounts.audit_review`` is a narrow signature declaring only
#:   ``accounts`` and is approved for ``finance.accounts``.
#: * ``shadow_custom`` is a business-team plugin with a full financial
#:   signature but *no* registration approval: its financial hook impl is
#:   excluded, while its non-sensitive hooks still run.
APPROVAL_LEDGER: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    (
        "audit_ledger",
        "audit_review",
        "audit_review",
        (FINANCE_LEDGER,),
    ),
    (
        "audit_ledger",
        "audit_review",
        "audit_review_guard",
        (FINANCE_LEDGER, FINANCE_ACCOUNTS),
    ),
    (
        "audit_accounts",
        "audit_review",
        "audit_review",
        (FINANCE_ACCOUNTS,),
    ),
)


def build_policy(
    *,
    recursion_limit: int | None = None,
) -> CapabilityPolicy:
    """Build a fresh capability policy populated with the approval ledger."""
    policy = CapabilityPolicy(
        name="audit-service",
        param_capabilities=PARAM_CAPABILITIES,
        recursion_limit=recursion_limit,
    )
    for plugin_name, hook_name, impl_name, capabilities in APPROVAL_LEDGER:
        policy.approve(
            plugin_name,
            hook_name,
            *capabilities,
            impl_name=impl_name,
        )
    return policy
