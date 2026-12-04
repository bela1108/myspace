"""Public facade for the explicit proxy-chain feature.

Import from here for a stable entry point, for example::

    from guardian.proxy import ProxyChain, create_proxy_chain, revoke_proxy_chain
    from guardian.proxy import explain_permission

The implementation lives in guardian.delegation (resolution and
explanation) and guardian.models.delegation (the model).
"""

from guardian.delegation import (
    REASON_ACTIVE,
    REASON_AGENT_POST_CHANGED,
    REASON_EXPIRED,
    REASON_NOT_STARTED,
    REASON_REVOKED,
    REASON_LABELS,
    ACTIVE,
    AGENT_POST_CHANGED,
    ChainInfo,
    ChainStatus,
    EXPIRED,
    NOT_STARTED,
    PermissionExplanation,
    REVOKED,
    ReasonCode,
    active_chain_codename_queryset,
    active_chain_q,
    active_delegation_rows,
    create_delegation,
    create_delegation_chain,
    create_proxy_chain,
    delegate_permission,
    delegation_map,
    evaluate_chain,
    explain_chain,
    explain_object_permissions,
    explain_perm,
    explain_permission,
    explain_perms,
    get_delegation_chains,
    get_proxy_chain,
    get_proxy_chains,
    grant_proxy_chain,
    normalize_codename,
    qualified_delegation_pks,
    resolve_permission,
    revoke_chain,
    revoke_delegation,
    revoke_proxy_chain,
)
from guardian.models import (
    Delegation,
    DelegationChain,
    DelegatedPermission,
    PermissionDelegation,
    ProxyChain,
    ProxyDelegation,
    ProxyGrant,
)

# Additional model-name aliases.
PermissionProxy = ProxyChain
ProxyPermission = ProxyChain
PermissionChain = ProxyChain
DutyDelegation = ProxyChain
DelegationRecord = ProxyChain
ProxyRecord = ProxyChain
Proxy = ProxyChain

__all__ = [
    "ProxyChain",
    "DelegationChain",
    "PermissionDelegation",
    "Delegation",
    "ProxyGrant",
    "DelegatedPermission",
    "ProxyDelegation",
    "PermissionProxy",
    "ProxyPermission",
    "PermissionChain",
    "DutyDelegation",
    "DelegationRecord",
    "ProxyRecord",
    "Proxy",
    "create_proxy_chain",
    "create_delegation",
    "create_delegation_chain",
    "grant_proxy_chain",
    "delegate_permission",
    "revoke_proxy_chain",
    "revoke_chain",
    "revoke_delegation",
    "get_proxy_chains",
    "get_delegation_chains",
    "get_proxy_chain",
    "explain_permission",
    "explain_perm",
    "explain_object_permissions",
    "explain_perms",
    "explain_chain",
    "evaluate_chain",
    "active_chain_q",
    "active_chain_codename_queryset",
    "active_delegation_rows",
    "delegation_map",
    "qualified_delegation_pks",
    "ChainStatus",
    "ChainInfo",
    "PermissionExplanation",
    "ReasonCode",
    "REASON_ACTIVE",
    "REASON_REVOKED",
    "REASON_EXPIRED",
    "REASON_NOT_STARTED",
    "REASON_AGENT_POST_CHANGED",
    "REASON_LABELS",
    "ACTIVE",
    "REVOKED",
    "EXPIRED",
    "NOT_STARTED",
    "AGENT_POST_CHANGED",
    "normalize_codename",
    "resolve_permission",
]
