# Copyright © 2026 The vt-py authors. All Rights Reserved.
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

"""Strict field budgeting for partner-facing lightweight reports.

A report is built from VirusTotal API objects but only a curated set of
summary attributes is approved for external consumption. Internal diagnostic
material (object relationships, context attributes and free-form data) is
replaced rather than forwarded. Privileged, local checks can still request the
relationship graph through a separate view.

Every transformation is defensive: a single failing attribute, object or
relationship is skipped and accounted for in the audit trail instead of
aborting the whole report. The audit only records counts and machine generated
reasons, never the names or values of the fields that were dropped, so a
report itself can never reveal that a skipped field existed.
"""

import collections.abc
import typing

from .object import Object


__all__ = [
    "FieldBudget",
    "ReportBuilder",
    "SkippedField",
    "SkippedObject",
]
_AuditList = typing.Optional[typing.List["SkippedField"]]


class SkippedField:
  """Audit entry for a field that could not be included in a report.

  The entry carries only a machine generated reason. Callers learn how many
  fields were dropped and why, never their names, values or the object they
  belonged to, keeping the existence of unapproved internal fields undisclosed.
  """

  def __init__(self, reason: str):
    self.reason = reason

  def __eq__(self, other: typing.Any) -> bool:
    if not isinstance(other, SkippedField):
      return NotImplemented
    return self.reason == other.reason

  def __repr__(self) -> str:
    return f"SkippedField(reason={self.reason!r})"


class SkippedObject:
  """Audit entry for an object that could not be converted at all."""

  def __init__(self, index: int, reason: str):
    self.index = index
    self.reason = reason

  def __eq__(self, other: typing.Any) -> bool:
    if not isinstance(other, SkippedObject):
      return NotImplemented
    return self.index == other.index and self.reason == other.reason

  def __repr__(self) -> str:
    return f"SkippedObject(index={self.index!r}, reason={self.reason!r})"


class FieldBudget:
  """Whitelist of attributes, per object type, approved for a report.

  :param allowed_attributes: Maps an object ``type`` to the iterable of
    attribute names approved for that type. Object types absent from the
    mapping expose no attributes at all.
  """

  def __init__(
      self,
      allowed_attributes: typing.Dict[str, typing.Iterable[str]],
  ):
    self._allowed = {
        object_type: frozenset(names)
        for object_type, names in (allowed_attributes or {}).items()
    }

  def allowed_attributes(self, object_type: str) -> typing.FrozenSet[str]:
    """Returns the approved attribute names for an object type."""
    return self._allowed.get(object_type, frozenset())

  def _filter_value(
      self,
      value: typing.Any,
      audit: typing.List[SkippedField],
  ) -> typing.Any:
    """Recursively filters a value, isolating a failing branch locally."""
    if isinstance(value, Object):
      return self._build_object_view(
          value, audit, include_relationships=False
      )
    if isinstance(value, collections.abc.Mapping):
      filtered = {}
      for key, item in value.items():
        try:
          filtered[key] = self._filter_value(item, audit)
        except Exception as exc:  # pylint: disable=broad-except
          audit.append(SkippedField(type(exc).__name__))
      return dict(filtered)
    if isinstance(value, (list, tuple)):
      filtered = []
      for item in value:
        try:
          filtered.append(self._filter_value(item, audit))
        except Exception as exc:  # pylint: disable=broad-except
          audit.append(SkippedField(type(exc).__name__))
      return filtered
    return value

  def _build_object_view(
      self,
      obj: Object,
      audit: typing.List[SkippedField],
      include_relationships: bool,
  ) -> typing.Dict:
    """Builds either the public or privileged view of a single object."""
    view: typing.Dict[str, typing.Any] = {"type": obj.type}
    if obj.id is not None:
      view["id"] = obj.id

    approved = self.allowed_attributes(obj.type)
    attributes: typing.Dict[str, typing.Any] = {}
    for name in approved:
      value = obj.get(name)
      if value is None:
        continue
      try:
        attributes[name] = self._filter_value(value, audit)
      except Exception as exc:  # pylint: disable=broad-except
        audit.append(SkippedField(type(exc).__name__))
    if attributes:
      view["attributes"] = attributes

    # Relationships are internal diagnostics: the public view omits them
    # entirely instead of echoing any internal data. The privileged view
    # keeps the raw graph for local, authorized checks.
    if include_relationships:
      try:
        relationships = obj.relationships
        if relationships:
          view["relationships"] = self._filter_relationships(
              relationships, audit
          )
      except Exception as exc:  # pylint: disable=broad-except
        audit.append(SkippedField(type(exc).__name__))
    return view

  def _filter_relationships(
      self,
      relationships: collections.abc.Mapping,
      audit: typing.List[SkippedField],
  ) -> typing.Dict:
    safe: typing.Dict[str, typing.Any] = {}
    for name, relationship in relationships.items():
      try:
        safe[name] = self._filter_value(relationship, audit)
      except Exception as exc:  # pylint: disable=broad-except
        audit.append(SkippedField(type(exc).__name__))
    return safe

  def build_public_view(
      self, obj: Object, audit: _AuditList = None
  ) -> typing.Dict:
    """Returns the partner-safe view with diagnostics replaced."""
    audit = audit if audit is not None else []
    return self._build_object_view(
        obj, audit, include_relationships=False
    )

  def build_privileged_view(
      self, obj: Object, audit: _AuditList = None
  ) -> typing.Dict:
    """Returns the internal view, including the relationship graph."""
    audit = audit if audit is not None else []
    return self._build_object_view(
        obj, audit, include_relationships=True
    )


class ReportBuilder:
  """Turns objects or object collections into budgeted report documents.

  The builder never raises for an individual bad item. Failures are recorded
  on :attr:`skipped_fields` and :attr:`skipped_objects`, which contain no
  field names or values.
  """

  def __init__(self, budget: FieldBudget):
    self._budget = budget
    self.skipped_fields: typing.List[SkippedField] = []
    self.skipped_objects: typing.List[SkippedObject] = []

  @property
  def skipped_field_count(self) -> int:
    """Number of fields dropped while building the current report."""
    return len(self.skipped_fields)

  @property
  def skipped_object_count(self) -> int:
    """Number of objects dropped while building the current report."""
    return len(self.skipped_objects)

  def _convert(
      self,
      obj: Object,
      index: int,
      include_relationships: bool,
  ) -> typing.Optional[typing.Dict]:
    try:
      if include_relationships:
        return self._budget.build_privileged_view(
            obj, audit=self.skipped_fields
        )
      return self._budget.build_public_view(
          obj, audit=self.skipped_fields
      )
    except Exception as exc:  # pylint: disable=broad-except
      self.skipped_objects.append(
          SkippedObject(index, type(exc).__name__)
      )
      return None

  def build(
      self,
      objects: typing.Union[Object, typing.Iterable[Object]],
      include_relationships: bool = False,
  ) -> typing.Dict:
    """Builds a report document from one object or an iterable of objects."""
    self.skipped_fields = []
    self.skipped_objects = []

    if isinstance(objects, Object):
      view = self._convert(objects, 0, include_relationships)
      data = view if view is not None else None
    else:
      data = []
      for index, obj in enumerate(objects):
        view = self._convert(obj, index, include_relationships)
        if view is not None:
          data.append(view)

    return {
        "data": data,
        "audit": {
            "skipped_fields": self.skipped_field_count,
            "skipped_objects": self.skipped_object_count,
            "field_reasons": [
                entry.reason for entry in self.skipped_fields
            ],
            "object_reasons": [
                entry.reason for entry in self.skipped_objects
            ],
        },
    }
