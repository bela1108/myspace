"""Root-level compatibility entry point for the duty isolation queue.

Usage::

    from duty_queue import DutyQueue

The canonical implementation is diskcache.quarantine; this shim only
re-exports its public API.
"""

from diskcache.quarantine import *  # noqa: F401,F403
from diskcache.quarantine import (  # noqa: F401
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
    'IsolatedQueue', 'QuarantineQueue', 'ReviewQueue', 'DutyMessageQueue',
    'QuarantineLedger', 'IsolationAccount', 'open_duty_queue',
]
