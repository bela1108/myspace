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

"""
Provenance auditing based on repackaging relationships.

This package provides tools to audit the provenance of inventory items
across multiple installation media (BOMs/manifests) that ship the same
software component versions - either redistributed as-is, or repackaged
inside a publisher's own wrapper component.

The auditor works on the CycloneDX model (see cyclonedx.model.bom.Bom)
as well as on the formal (serialized JSON) output, and keeps the following
dimensions strictly separate:

- component identity (by PackageURL)
- the publisher of the parent container an item is wrapped in
- the approval of external reference links
- the internal/external distribution scope

Inventory items with incomplete metadata are never dropped silently -
they stay in the report, marked for manual review.
"""

