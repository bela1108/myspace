"""
DiskCache API Reference
=======================

The :doc:`tutorial` provides a helpful walkthrough of most methods.
"""

from .core import (
    DEFAULT_SETTINGS,
    ENOVAL,
    EVICTION_POLICY,
    UNKNOWN,
    Cache,
    Disk,
    EmptyDirWarning,
    JSONDisk,
    Timeout,
    UnknownFileWarning,
)
from .fanout import FanoutCache
from .persistent import Deque, Index
from .quarantine import (
    CLAIM_EXPIRED,
    CLAIM_OPEN,
    CLAIM_QUARANTINED,
    CLAIM_REQUEUED,
    CLAIM_SETTLED,
    CLAIM_SUPERSEDED,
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
from .recipes import (
    Averager,
    BoundedSemaphore,
    Lock,
    RLock,
    barrier,
    memoize_stampede,
    throttle,
)

__all__ = [
    'Averager',
    'BoundedSemaphore',
    'Cache',
    'DEFAULT_SETTINGS',
    'Deque',
    'Disk',
    'ENOVAL',
    'EVICTION_POLICY',
    'EmptyDirWarning',
    'FanoutCache',
    'Index',
    'JSONDisk',
    'Lock',
    'RLock',
    'Timeout',
    'UNKNOWN',
    'UnknownFileWarning',
    'barrier',
    'memoize_stampede',
    'throttle',
    'CLAIM_EXPIRED',
    'CLAIM_OPEN',
    'CLAIM_QUARANTINED',
    'CLAIM_REQUEUED',
    'CLAIM_SETTLED',
    'CLAIM_SUPERSEDED',
    'Claim',
    'ClaimNotFound',
    'ClaimRecord',
    'DutyMessage',
    'DutyMessageQueue',
    'DutyQueue',
    'DutyQueueError',
    'Housekeeping',
    'IsolationFull',
    'IsolationLedger',
    'IsolationRecord',
    'IsolationQueue',
    'IsolatedQueue',
    'IsolationAccount',
    'InvalidIsolationState',
    'MessageNotFound',
    'NotIsolated',
    'OrderCoordinate',
    'PositionConflict',
    'Preview',
    'QuarantineLedger',
    'QuarantineQueue',
    'QueueEmpty',
    'QueueFull',
    'RequeueResult',
    'ReviewQueue',
    'Settlement',
    'open_duty_queue',
]

try:
    from .djangocache import DjangoCache  # noqa

    __all__.append('DjangoCache')
except Exception:  # pylint: disable=broad-except  # pragma: no cover
    # Django not installed or not setup so ignore.
    pass

__title__ = 'diskcache'
__version__ = '5.6.3'
__build__ = 0x050603
__author__ = 'Grant Jenks'
__license__ = 'Apache 2.0'
__copyright__ = 'Copyright 2016-2023 Grant Jenks'
