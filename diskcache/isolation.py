"""Isolation-ledger queue API (alias module).

The canonical implementation is :mod:`diskcache.quarantine`; this module
re-exports the same public API under the ``diskcache.isolation`` name.
"""

from .quarantine import *  # noqa: F401,F403
from .quarantine import (
    Claim,
    ClaimNotFound,
    ClaimRecord,
    DutyMessage,
    DutyMessageQueue,
    DutyQueue,
    DutyQueueError,
    Housekeeping,
    IsolationFull,
    IsolationLedger,
    IsolationQueue,
    IsolationRecord,
    IsolatedQueue,
    IsolationAccount,
    InvalidIsolationState,
    MessageNotFound,
    NotIsolated,
    OrderCoordinate,
    PositionConflict,
    Preview,
    QuarantineLedger,
    QuarantineQueue,
    QueueEmpty,
    QueueFull,
    RequeueResult,
    ReviewQueue,
    Settlement,
    open_duty_queue,
)

__all__ = [
    'DutyQueue', 'IsolationLedger', 'DutyMessage', 'Claim', 'Preview',
    'IsolationRecord', 'ClaimRecord', 'OrderCoordinate', 'Settlement',
    'RequeueResult', 'Housekeeping', 'DutyQueueError', 'QueueEmpty',
    'QueueFull', 'IsolationFull', 'MessageNotFound', 'ClaimNotFound',
    'NotIsolated', 'InvalidIsolationState', 'PositionConflict',
    'IsolationQueue', 'IsolatedQueue', 'QuarantineQueue', 'ReviewQueue',
    'DutyMessageQueue', 'QuarantineLedger', 'IsolationAccount',
    'open_duty_queue',
]
