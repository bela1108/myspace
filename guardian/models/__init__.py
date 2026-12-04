from .delegation import ProxyChain
from .models import (
    BaseGenericObjectPermission,
    BaseObjectPermission,
    Group,
    GroupObjectPermission,
    GroupObjectPermissionAbstract,
    GroupObjectPermissionBase,
    Permission,
    UserObjectPermission,
    UserObjectPermissionAbstract,
    UserObjectPermissionBase,
)

# Compatibility names for the explicit proxy-chain feature.  These all refer
# to the same concrete model/table.
DelegationChain = ProxyChain
PermissionDelegation = ProxyChain
Delegation = ProxyChain
ProxyGrant = ProxyChain
DelegatedPermission = ProxyChain
ProxyDelegation = ProxyChain
PermissionProxy = ProxyChain
ProxyPermission = ProxyChain
PermissionChain = ProxyChain
DutyDelegation = ProxyChain
DelegationRecord = ProxyChain
ProxyRecord = ProxyChain
Proxy = ProxyChain

__all__ = [
    "BaseObjectPermission",
    "BaseGenericObjectPermission",
    "UserObjectPermissionBase",
    "UserObjectPermissionAbstract",
    "GroupObjectPermissionBase",
    "GroupObjectPermissionAbstract",
    "Permission",
    "Group",
    "UserObjectPermission",
    "GroupObjectPermission",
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
]
