"""
dtaidistance.subsequence
~~~~~~~~~~~~~~~~~~~~~~~~

(requires version 2.3.0 or higher)

Subsequence search

:author: Wannes Meert
:copyright: Copyright 2017-2022 KU Leuven, DTAI Research Group.
:license: Apache License, Version 2.0, see LICENSE for details.

"""

from .dtw import SubsequenceAlignment, subsequence_alignment
from .subsequencealignment import GroupMatchSelection
from .groupselection import (
    ENDPOINT_POLICY_DISJOINT_SAMPLES,
    ENDPOINT_POLICY_SHARED_BOUNDARY,
    TIE_BREAK_CANONICAL,
    GroupCandidate,
    GroupSelection,
    GroupSelectionError,
    select_group,
    select_group_or_raise,
)

__all__ = [
    "SubsequenceAlignment",
    "subsequence_alignment",
    "GroupMatchSelection",
    "GroupCandidate",
    "GroupSelection",
    "GroupSelectionError",
    "select_group",
    "select_group_or_raise",
    "ENDPOINT_POLICY_DISJOINT_SAMPLES",
    "ENDPOINT_POLICY_SHARED_BOUNDARY",
    "TIE_BREAK_CANONICAL",
]
