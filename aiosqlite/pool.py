# Copyright Amethyst Reese
# Licensed under the MIT license

"""Connection-pool entry point for restricted leases.

Re-exports :class:`aiosqlite.lease.LeasePool` and its aliases so callers can
import the pool from ``aiosqlite.pool``.
"""

from .lease import (
    ConnectionPool,
    LeaseManager,
    LeasePool,
    LeasePoolError,
    Pool,
    RestrictedLeasePool,
)

__all__ = [
    "ConnectionPool",
    "LeaseManager",
    "LeasePool",
    "LeasePoolError",
    "Pool",
    "RestrictedLeasePool",
]
