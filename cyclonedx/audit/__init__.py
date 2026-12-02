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

"""Context-bound compliance auditing for CycloneDX BOM models.

An approval only applies to a specific component, caller, purpose, runtime
scope, and deployment role tuple. Reports carry stable component-level and
artifact-level summaries plus explicit findings for missing relationships and
dependency cycles.
"""

from .engine import audit_artifacts, audit_bom
from .manifest import audit_from_manifest, load_bom, read_approvals, read_manifest
from .model import (
    AUDIT_SCHEMA,
    Approval,
    ArtifactSummary,
    AuditArtifact,
    AuditReport,
    ComponentRecord,
    ComponentSummary,
    Decision,
    Deployment,
    DeploymentStatus,
    Finding,
    Usage,
    UseAssessment,
)

__all__ = (
    'AUDIT_SCHEMA',
    'Approval',
    'ArtifactSummary',
    'AuditArtifact',
    'AuditReport',
    'ComponentRecord',
    'ComponentSummary',
    'Decision',
    'Deployment',
    'DeploymentStatus',
    'Finding',
    'UseAssessment',
    'Usage',
    'audit_artifacts',
    'audit_bom',
    'audit_from_manifest',
    'load_bom',
    'read_approvals',
    'read_manifest',
)
