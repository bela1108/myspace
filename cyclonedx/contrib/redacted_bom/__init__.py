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

"""Redacted CycloneDX BOMs with reviewable public license witnesses.

The public artifact contains no component names, versions, PURLs, or
descriptions.  It retains licenses, dependency connections, unknown license
terms, keyed identity commitments, and group-bound assertions.
"""

from .builder import build_public_witness, redact_bom, verify_public_witness, verify_redacted_bom
from .exceptions import (
    DuplicateComponentException,
    InvalidRedactionPolicyException,
    RedactedBomException,
    UnassignedComponentException,
    UnknownGroupMemberException,
    UnresolvedDependencyException,
    WitnessFormatException,
    WitnessVerificationException,
)
from .licenses import (
    ConnectionRisk,
    LicenseClass,
    LicenseProfile,
    LicenseRiskPolicy,
    LicenseState,
)
from .merkle import (
    MerkleProof,
    build_merkle_proof,
    build_merkle_root,
    verify_merkle_proof,
)
from .model import (
    WITNESS_SCHEMA,
    ApprovedGroup,
    GroupBinding,
    PublicWitness,
    RedactedBom,
    RedactionLedger,
    RedactionPolicy,
    UnknownNode,
    VerificationReport,
    WitnessAssertion,
    WitnessEdge,
    WitnessGroup,
    WitnessNode,
    WitnessScope,
)

__all__ = [
    'WITNESS_SCHEMA',
    'ApprovedGroup',
    'ConnectionRisk',
    'DuplicateComponentException',
    'GroupBinding',
    'InvalidRedactionPolicyException',
    'LicenseClass',
    'LicenseProfile',
    'LicenseRiskPolicy',
    'LicenseState',
    'MerkleProof',
    'PublicWitness',
    'RedactedBom',
    'RedactedBomException',
    'RedactionLedger',
    'RedactionPolicy',
    'UnassignedComponentException',
    'UnknownGroupMemberException',
    'UnknownNode',
    'UnresolvedDependencyException',
    'VerificationReport',
    'WitnessAssertion',
    'WitnessEdge',
    'WitnessFormatException',
    'WitnessGroup',
    'WitnessNode',
    'WitnessScope',
    'WitnessVerificationException',
    'build_merkle_proof',
    'build_merkle_root',
    'build_public_witness',
    'redact_bom',
    'verify_merkle_proof',
    'verify_public_witness',
    'verify_redacted_bom',
]
