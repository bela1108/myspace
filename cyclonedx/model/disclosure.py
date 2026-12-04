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

from collections.abc import Iterable
from enum import Enum
from typing import Any, Optional

from sortedcontainers import SortedSet

from .._internal.compare import ComparableTuple as _ComparableTuple


class DisclosureDeliveryStatus(str, Enum):
    COMPLETE = 'complete'
    PARTIAL = 'partial'
    UNDELIVERABLE = 'undeliverable'


class DisclosureField:
    def __init__(
        self, *,
        name: str,
        approved: bool = False,
        delivery_status: DisclosureDeliveryStatus,
        detail: Optional[str] = None,
        offline_reference: Optional[str] = None,
    ) -> None:
        self.name = name
        self.approved = approved
        self.delivery_status = delivery_status
        self.detail = detail
        self.offline_reference = offline_reference

    @property
    def name(self) -> str:
        return self._name

    @name.setter
    def name(self, name: str) -> None:
        self._name = name

    @property
    def approved(self) -> bool:
        return self._approved

    @approved.setter
    def approved(self, approved: bool) -> None:
        self._approved = approved

    @property
    def delivery_status(self) -> DisclosureDeliveryStatus:
        return self._delivery_status

    @delivery_status.setter
    def delivery_status(self, delivery_status: DisclosureDeliveryStatus) -> None:
        self._delivery_status = delivery_status

    @property
    def detail(self) -> Optional[str]:
        return self._detail

    @detail.setter
    def detail(self, detail: Optional[str]) -> None:
        self._detail = detail

    @property
    def offline_reference(self) -> Optional[str]:
        return self._offline_reference

    @offline_reference.setter
    def offline_reference(self, offline_reference: Optional[str]) -> None:
        self._offline_reference = offline_reference

    def __comparable_tuple(self) -> _ComparableTuple:
        return _ComparableTuple((
            self.name, self.approved, self.delivery_status, self.detail, self.offline_reference,
        ))

    def __eq__(self, other: object) -> bool:
        if isinstance(other, DisclosureField):
            return self.__comparable_tuple() == other.__comparable_tuple()
        return False

    def __lt__(self, other: Any) -> bool:
        if isinstance(other, DisclosureField):
            return self.__comparable_tuple() < other.__comparable_tuple()
        return NotImplemented

    def __hash__(self) -> int:
        return hash(self.__comparable_tuple())

    def __repr__(self) -> str:
        return f'<DisclosureField name={self.name}, delivery_status={self.delivery_status}>'


class OfflineDisclosure:
    def __init__(
        self, *,
        description: str,
        fields: Optional[Iterable[DisclosureField]] = None,
    ) -> None:
        self.description = description
        self.fields = fields or ()

    @property
    def description(self) -> str:
        return self._description

    @description.setter
    def description(self, description: str) -> None:
        self._description = description

    @property
    def fields(self) -> 'SortedSet[DisclosureField]':
        return self._fields

    @fields.setter
    def fields(self, fields: Iterable[DisclosureField]) -> None:
        self._fields = SortedSet(fields)

    def delivery_checklist(self) -> dict[DisclosureDeliveryStatus, tuple[DisclosureField, ...]]:
        return {
            status: tuple(field for field in self.fields if field.delivery_status is status)
            for status in DisclosureDeliveryStatus
        }

    def __comparable_tuple(self) -> _ComparableTuple:
        return _ComparableTuple((
            self.description, _ComparableTuple(self.fields),
        ))

    def __eq__(self, other: object) -> bool:
        if isinstance(other, OfflineDisclosure):
            return self.__comparable_tuple() == other.__comparable_tuple()
        return False

    def __lt__(self, other: Any) -> bool:
        if isinstance(other, OfflineDisclosure):
            return self.__comparable_tuple() < other.__comparable_tuple()
        return NotImplemented

    def __hash__(self) -> int:
        return hash(self.__comparable_tuple())

    def __repr__(self) -> str:
        return f'<OfflineDisclosure fields={len(self.fields)}>'
