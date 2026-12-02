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

"""Load reproducible audit manifests that reference local CycloneDX BOMs."""

from json import loads as json_loads
from pathlib import Path
from typing import Any, Dict, List, Union

from ..model.bom import Bom
from .engine import audit_artifacts
from .model import Approval, AuditArtifact, AuditReport, Decision, Deployment, DeploymentStatus, Usage


def _object(value: Any, what: str) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f'{what} must be a JSON object')
    return value


def _string(data: Dict[str, Any], key: str, what: str, default: str = '') -> str:
    value = data.get(key, default)
    if not isinstance(value, str):
        raise ValueError(f'{what}.{key} must be a string')
    return value


def _entries(value: Any, what: str) -> List[Dict[str, Any]]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f'{what} must be a JSON array')
    return [_object(entry, f'{what} entry') for entry in value]


def _deployment(data: Dict[str, Any]) -> Deployment:
    status = _string(data, 'status', 'deployment', DeploymentStatus.ACTIVE.value)
    return Deployment(
        artifact_ref=_string(data, 'artifact', 'deployment'),
        deployment_role=_string(data, 'deploymentRole', 'deployment'),
        runtime_scope=_string(data, 'runtimeScope', 'deployment'),
        status=status,
    )


def _usage(data: Dict[str, Any]) -> Usage:
    return Usage(
        caller_ref=_string(data, 'caller', 'usage'),
        component_ref=_string(data, 'component', 'usage'),
        purpose=_string(data, 'purpose', 'usage'),
    )


def _approval(data: Dict[str, Any]) -> Approval:
    decision = _string(data, 'decision', 'approval', Decision.APPROVED.value)
    return Approval(
        component_ref=_string(data, 'component', 'approval'),
        caller_ref=_string(data, 'caller', 'approval'),
        purpose=_string(data, 'purpose', 'approval'),
        runtime_scope=_string(data, 'runtimeScope', 'approval'),
        deployment_role=_string(data, 'deploymentRole', 'approval'),
        decision=decision,
        reference=_string(data, 'reference', 'approval'),
        artifact_ref=_string(data, 'artifact', 'approval'),
    )


def load_bom(path: Union[str, Path]) -> Bom:
    data = _object(json_loads(Path(path).read_text(encoding='utf-8')), 'BOM')
    bom = Bom.from_json(data)
    if not isinstance(bom, Bom):
        raise ValueError(f'{path} did not deserialize to a CycloneDX BOM')
    return bom


def read_manifest(path: Union[str, Path]) -> List[AuditArtifact]:
    """Read artifact declarations and approvals from a manifest."""

    manifest_path = Path(path)
    data = _object(json_loads(manifest_path.read_text(encoding='utf-8')), 'manifest')
    artifacts: List[AuditArtifact] = []
    for entry in _entries(data.get('artifacts'), 'artifacts'):
        bom_path = manifest_path.resolve().parent / _string(entry, 'bom', 'artifact')
        artifacts.append(AuditArtifact(
            bom=load_bom(bom_path),
            deployment=_deployment(_object(entry.get('deployment'), 'artifact.deployment')),
            usages=tuple(_usage(_object(u, 'usage')) for u in _entries(entry.get('usages'), 'usages')),
        ))
    return artifacts


def read_approvals(path: Union[str, Path]) -> List[Approval]:
    data = _object(json_loads(Path(path).read_text(encoding='utf-8')), 'manifest')
    return [_approval(_object(entry, 'approvals entry'))
            for entry in _entries(data.get('approvals'), 'approvals')]


def audit_from_manifest(path: Union[str, Path]) -> AuditReport:
    """Run an audit entirely from a manifest and its local BOM files."""

    data = _object(json_loads(Path(path).read_text(encoding='utf-8')), 'manifest')
    artifacts = read_manifest(path)
    approvals = [_approval(_object(entry, 'approvals entry'))
                 for entry in _entries(data.get('approvals'), 'approvals')]
    return audit_artifacts(artifacts, approvals)
