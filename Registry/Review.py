#!/bin/python
# -*- coding: utf-8 -*-

#    This file is part of python-registry.
#
#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.
from __future__ import print_function

import io
import json

from .Registry import RegistryValueNotFoundException


BLANK_SOURCE = "blank_source"
NOT_COLLECTED = "not_collected"
AUTHORIZATION_SKIPPED = "authorization_skipped"

COLLECTION_STATUS_COLLECTED = "collected"
COLLECTION_STATUS_NOT_COLLECTED = "not_collected"
COLLECTION_STATUS_SKIPPED = "skipped"

_COLLECTION_STATUSES = (
    COLLECTION_STATUS_COLLECTED,
    COLLECTION_STATUS_NOT_COLLECTED,
    COLLECTION_STATUS_SKIPPED,
)

_FOLLOW_UP = {
    BLANK_SOURCE: {
        "action": "accept_blank",
        "instruction": "确认原始内容为空，保持外发为空，不从邻近项补值。",
    },
    NOT_COLLECTED: {
        "action": "recollect",
        "instruction": "退回采集端重新取得；外发保持为空，禁止从邻近项挪值填写。",
    },
    AUTHORIZATION_SKIPPED: {
        "action": "review_authorization",
        "instruction": "先完成授权复核；未获授权前不得采集、外发或在错误信息中展示内容。",
    },
}


class FieldReview(object):
    """A review entry for a field that is blank in the outgoing table."""

    def __init__(self, field_name, status, location, source_present, value_type=None):
        self.field_name = field_name
        self.status = status
        self.location = dict(location)
        self.source_present = source_present
        self.value_type = value_type
        self.displayed_value = ""
        follow_up = _FOLLOW_UP[status]
        self.action = follow_up["action"]
        self.instruction = follow_up["instruction"]

    def as_dict(self):
        return {
            "field_name": self.field_name,
            "displayed_value": self.displayed_value,
            "status": self.status,
            "source_present": self.source_present,
            "value_type": self.value_type,
            "location": dict(self.location),
            "follow_up": {
                "action": self.action,
                "instruction": self.instruction,
            },
        }


class ReviewReport(object):
    """A serializable handoff report for blank-field review entries."""

    def __init__(self):
        self.entries = []

    def add(self, entry):
        if not isinstance(entry, FieldReview):
            raise ValueError("A FieldReview entry is required")
        self.entries.append(entry)
        return entry

    def as_dict(self):
        return {
            "format_version": 1,
            "entries": [entry.as_dict() for entry in self.entries],
        }

    def to_json(self):
        return json.dumps(self.as_dict(), ensure_ascii=False, indent=2, sort_keys=True)

    def write_handoff(self, path):
        with io.open(path, "w", encoding="utf-8") as output:
            output.write(self.to_json())
            output.write(u"\n")


def _display_value_name(value_name):
    if value_name == "":
        return "(default)"
    return value_name


def _is_blank(value):
    if value == "" or value == b"":
        return True
    return isinstance(value, (list, tuple, dict, set)) and len(value) == 0


def review_blank_field(key, value_name, collection_status, authorized=True, field_name=None):
    """
    Create an opt-in review entry without changing normal registry output.

    The collection status is supplied explicitly by the collection layer. This
    function never searches neighboring values or uses one value to fill another.
    Unauthorized values are never read, so their contents cannot appear in the
    returned report or in an error message.
    """
    if collection_status not in _COLLECTION_STATUSES:
        raise ValueError("Unknown collection status")

    display_name = _display_value_name(value_name)
    selected_field_name = field_name or display_name
    location = {
        "key_path": key.path(),
        "value_name": display_name,
    }

    if not authorized:
        if collection_status == COLLECTION_STATUS_COLLECTED:
            raise ValueError("Collected field requires authorization before review")
        return FieldReview(
            selected_field_name,
            AUTHORIZATION_SKIPPED,
            location,
            False,
        )

    if collection_status == COLLECTION_STATUS_SKIPPED:
        raise ValueError("Skipped collection requires an authorization decision")

    if collection_status == COLLECTION_STATUS_NOT_COLLECTED:
        return FieldReview(
            selected_field_name,
            NOT_COLLECTED,
            location,
            False,
        )

    try:
        registry_value = key.value(value_name)
    except RegistryValueNotFoundException:
        raise ValueError("Collected field was not found")

    value = registry_value.value()
    if not _is_blank(value):
        raise ValueError("Review entry is only valid for a blank field")

    return FieldReview(
        selected_field_name,
        BLANK_SOURCE,
        location,
        True,
        registry_value.value_type_str(),
    )
