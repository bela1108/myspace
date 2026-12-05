"""
DiskCache API Reference
=======================

The :doc:`tutorial` provides a helpful walkthrough of most methods.
"""

from .core import (
    AUDIT,
    DEFAULT_SETTINGS,
    ENOVAL,
    EVICTION_POLICY,
    INTERNAL,
    PUBLIC,
    STATS_MIN_HITS,
    STATS_MIN_KEYS,
    STATS_MIN_TAGS,
    UNKNOWN,
    Cache,
    DisclosureLevel,
    Disk,
    EmptyDirWarning,
    JSONDisk,
    StatsResult,
    Timeout,
    UnknownFileWarning,
)
from .fanout import FanoutCache
from .persistent import Deque, Index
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
    'AUDIT',
    'Averager',
    'BoundedSemaphore',
    'Cache',
    'DEFAULT_SETTINGS',
    'Deque',
    'DisclosureLevel',
    'Disk',
    'ENOVAL',
    'EVICTION_POLICY',
    'EmptyDirWarning',
    'FanoutCache',
    'Index',
    'INTERNAL',
    'JSONDisk',
    'Lock',
    'PUBLIC',
    'RLock',
    'STATS_MIN_HITS',
    'STATS_MIN_KEYS',
    'STATS_MIN_TAGS',
    'StatsResult',
    'Timeout',
    'UNKNOWN',
    'UnknownFileWarning',
    'barrier',
    'memoize_stampede',
    'throttle',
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
