# This file is part of CycloneDX Python Library
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) OWASP Foundation. All Rights Reserved.

"""Bom related functionality"""

from typing import Any

__all__ = [
    'AdmissionDecision',
    'AdmissionLedger',
    'AdmissionRecord',
    'BuildActivity',
    'ComponentIdentity',
    'LineageReconciler',
    'LineageReport',
    'ReviewItem',
    'ReviewReason',
    'TransitionClaim',
    'TransitionKind',
    'reconcile',
    'reconcile_files',
    'verify_lineage',
]


def __getattr__(name: str) -> Any:
    if name in __all__:
        from . import lineage
        return getattr(lineage, name)
    raise AttributeError(f'module {__name__!r} has no attribute {name!r}')
