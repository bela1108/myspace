# Copyright Amethyst Reese
# Licensed under the MIT license

"""Convenience re-export of the restricted lease API.

The primary implementation lives in :mod:`aiosqlite.lease`; this module exists
so ``from aiosqlite.leases import RestrictedLease, LeasePool`` style imports
keep working.
"""

from .lease import (
    Lease,
    LeaseCleanupError,
    LeaseClosedError,
    LeaseError,
    LeaseManager,
    LeasePool,
    LeasePoolError,
    Pool,
    RestrictedDatabaseLease,
    RestrictedLease,
    RestrictedLeasePool,
    WorkerGate,
    lease,
    quote_mount,
    restricted_lease,
)

__all__ = [
    "Lease",
    "LeaseCleanupError",
    "LeaseClosedError",
    "LeaseError",
    "LeaseManager",
    "LeasePool",
    "LeasePoolError",
    "Pool",
    "RestrictedDatabaseLease",
    "RestrictedLease",
    "RestrictedLeasePool",
    "WorkerGate",
    "lease",
    "quote_mount",
    "restricted_lease",
]
