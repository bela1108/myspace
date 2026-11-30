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

"""Exceptions for redacted-BOM public witnesses."""

from ...exception import CycloneDxException

__all__ = [
    'RedactedBomException',
    'InvalidRedactionPolicyException',
    'UnassignedComponentException',
    'UnknownGroupMemberException',
    'DuplicateComponentException',
    'UnresolvedDependencyException',
    'WitnessFormatException',
    'WitnessVerificationException',
]


class RedactedBomException(CycloneDxException):
    """Base exception for redacted-BOM witness handling."""


class InvalidRedactionPolicyException(RedactedBomException):
    """The redaction policy is malformed or unsafe."""


class UnassignedComponentException(RedactedBomException):
    """A component was not assigned to any approved group."""


class UnknownGroupMemberException(RedactedBomException):
    """An approved group references a component that is not in the BOM."""


class DuplicateComponentException(RedactedBomException):
    """Two components share the same BOM reference."""


class UnresolvedDependencyException(RedactedBomException):
    """A dependency references something that is neither a component nor a service."""


class WitnessFormatException(RedactedBomException):
    """A serialized witness does not match the expected shape."""


class WitnessVerificationException(RedactedBomException):
    """A public witness failed verification."""
