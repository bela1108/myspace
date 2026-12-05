"""
requests.identity_commitment
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Compatibility entry point for the optional identity commitment subsystem.

The implementation lives in :mod:`requests.channels`; this module re-exports
the public commitment and channel API so the concept can be imported under
its direct name.
"""

from __future__ import annotations

from .channels import (
    PARTNER_CHANNEL,
    PUBLIC_CHANNEL,
    CertHandle,
    Channel,
    ChannelConfig,
    ChannelGateway,
    ChannelRegistry,
    EnvironmentState,
    IdentityCommitment,
    ProxyPolicy,
    ServiceIdentity,
    source_matches,
    url_origin_parts,
)
from .exceptions import (
    ChannelConfigError,
    ChannelError,
    ChannelTargetError,
    IdentityCommitmentError,
)

__all__ = (
    "PARTNER_CHANNEL",
    "PUBLIC_CHANNEL",
    "CertHandle",
    "Channel",
    "ChannelConfig",
    "ChannelConfigError",
    "ChannelError",
    "ChannelGateway",
    "ChannelRegistry",
    "ChannelTargetError",
    "EnvironmentState",
    "IdentityCommitment",
    "IdentityCommitmentError",
    "ProxyPolicy",
    "ServiceIdentity",
    "source_matches",
    "url_origin_parts",
)
