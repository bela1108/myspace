from bottleneck.benchmark.bench import bench
from bottleneck.benchmark.bench_detailed import bench_detailed
from bottleneck.tests.util import get_functions

from . import slow
from ._pytesttester import PytestTester
from ._push_state import (
    Push,
    PushAccumulator,
    PushContext,
    PushPartitionState,
    PushResult,
    PushState,
    StatefulPush,
    partition_push,
    push,
    push_chunked,
    push_chunks,
    push_channels,
    push_fill,
    push_partition,
    push_partitioned,
    push_state,
    push_stream,
    push_update,
    push_with_state,
)
from .move import (
    move_argmax,
    move_argmin,
    move_max,
    move_mean,
    move_median,
    move_min,
    move_rank,
    move_std,
    move_sum,
    move_var,
)
from .nonreduce import replace
from . import nonreduce_axis as _nonreduce_axis
from .nonreduce_axis import argpartition, nanrankdata, partition, rankdata
from .reduce import (
    allnan,
    anynan,
    median,
    nanargmax,
    nanargmin,
    nanmax,
    nanmean,
    nanmedian,
    nanmin,
    nanstd,
    nansum,
    nanvar,
    ss,
)

test = PytestTester(__name__)
del PytestTester

_c_push = _nonreduce_axis.push
_nonreduce_axis.push = push

from ._version import get_versions  # noqa: E402

__version__ = get_versions()["version"]
del get_versions

from . import _version  # noqa: E402

__version__ = _version.get_versions()["version"]
