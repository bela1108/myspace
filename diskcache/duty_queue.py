"""Duty-message isolation queue (compatibility entry point).

The implementation and design documentation live in the
diskcache.quarantine module.  This module re-exports the public API so the
feature is importable as diskcache.duty_queue as well.
"""

from .quarantine import *  # noqa: F401,F403
from .quarantine import (  # noqa: F401
    CLAIM_EXPIRED,
    CLAIM_OPEN,
    CLAIM_QUARANTINED,
    CLAIM_REQUEUED,
    CLAIM_SETTLED,
    CLAIM_SUPERSEDED,
    ACK_OUTCOMES,
    ACTIVE_STATES,
    DISCARD_DECISIONS,
    RELEASE_DECISIONS,
    RETRY_OUTCOMES,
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
    IsolationQueue,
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
    'IsolationQueue',
    'IsolatedQueue', 'QuarantineQueue', 'ReviewQueue', 'DutyMessageQueue',
    'QuarantineLedger', 'IsolationAccount', 'open_duty_queue',
]
