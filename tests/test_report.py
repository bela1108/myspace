# Copyright 2026 The vt-py authors. All Rights Reserved.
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

"""Tests for strict field budgeting of partner-facing reports.

These tests use the in-process transport doubles in ``tests.local_transport``
and never open a socket, so they run under sandboxes that forbid binding one.
"""

import json

import pytest
import vt

from vt.report import FieldBudget, ReportBuilder
from tests.local_transport import CollectionTransport, LocalTransportClient


INTERNAL_FIELD_NAMES = (
    "internal_debug",
    "stack_trace",
    "contacted_domains",
    "graph",
    "context_attributes",
    "ticket",
    "INTERNAL-42",
)


class ExplodingMapping(dict):
  """Mapping whose iteration raises to emulate a broken attribute branch."""

  def items(self):
    raise RuntimeError("branch exploded")

  def __iter__(self):
    raise RuntimeError("branch exploded")

  def keys(self):
    raise RuntimeError("branch exploded")


class ExplodingObject(vt.Object):
  """Object whose attribute access always fails, emulating a corrupt item."""

  def get(self, attr_name, default=None):
    raise ValueError("attribute access exploded")


class ExplodingRelationshipsObject(vt.Object):
  """Object whose relationship graph raises when traversed."""

  @property
  def relationships(self):
    raise KeyError("relationship lookup exploded")


def make_file_object(object_id="h1", *, explode=False):
  attributes = {
      "meaningful_name": "sample.exe",
      "type_tag": "peexe",
      "internal_debug": {"stack_trace": ["frame-a", "frame-b"]},
  }
  obj = vt.Object.from_dict(
      {
          "type": "file",
          "id": object_id,
          "attributes": attributes,
          "context_attributes": {"ticket": "INTERNAL-42"},
          "relationships": {
              "contacted_domains": {
                  "data": [{"type": "domain", "id": "d1"}]
              },
              "graph": {"data": {"type": "graph", "id": "g1"}},
          },
      }
  )
  if explode:
    # Bypass WhistleBlowerDict wrapping so the error is raised lazily while
    # the report is built, not while the API payload is parsed.
    obj.__dict__["broken_branch"] = ExplodingMapping({"a": 1})
  return obj


def make_budget():
  return FieldBudget(
      {
          "file": ("meaningful_name", "type_tag"),
          "domain": ("meaningful_name",),
      }
  )


def test_public_view_contains_only_budgeted_attributes():
  builder = ReportBuilder(make_budget())
  report = builder.build(make_file_object())

  assert report["data"] == {
      "type": "file",
      "id": "h1",
      "attributes": {
          "meaningful_name": "sample.exe",
          "type_tag": "peexe",
      },
  }
  assert builder.skipped_field_count == 0
  assert builder.skipped_object_count == 0


def test_public_report_replaces_internal_diagnostics():
  builder = ReportBuilder(make_budget())
  report = builder.build(make_file_object())
  serialized = json.dumps(report)

  # No relationship/context field name or internal value may leak.
  for secret in INTERNAL_FIELD_NAMES:
    assert secret not in serialized
  assert "relationships" not in report["data"]
  assert "context_attributes" not in report["data"]


def test_privileged_view_keeps_relationship_graph():
  builder = ReportBuilder(make_budget())
  privileged = builder.build(
      make_file_object(), include_relationships=True
  )

  relationships = privileged["data"]["relationships"]
  assert set(relationships) == {"contacted_domains", "graph"}
  assert relationships["contacted_domains"]["data"][0]["id"] == "d1"
  assert relationships["graph"]["data"]["id"] == "g1"
  # Budgeting still applies to the attributes.
  assert set(privileged["data"]["attributes"]) == {
      "meaningful_name",
      "type_tag",
  }


def test_failing_relationship_is_isolated_without_naming_it():
  obj = ExplodingRelationshipsObject("file", "h9")
  obj.meaningful_name = "sample.exe"
  builder = ReportBuilder(make_budget())
  privileged = builder.build(obj, include_relationships=True)

  # The object and its approved attributes survive the relationship failure.
  assert privileged["data"]["id"] == "h9"
  assert privileged["data"]["attributes"] == {
      "meaningful_name": "sample.exe"
  }
  assert "relationships" not in privileged["data"]
  assert builder.skipped_field_count == 1
  assert privileged["audit"]["field_reasons"] == ["KeyError"]
  assert "relationship" not in json.dumps(privileged["audit"]).lower()


def test_public_and_privileged_views_share_the_same_public_payload():
  budget = make_budget()
  obj = make_file_object()

  public = ReportBuilder(budget).build(obj)["data"]
  privileged = ReportBuilder(budget).build(
      obj, include_relationships=True
  )["data"]

  # Removing the privileged-only section must yield an identical document.
  privileged.pop("relationships")
  assert public == privileged


def test_failing_attribute_branch_is_isolated_locally():
  obj = make_file_object(explode=True)
  # The broken branch is not budgeted, force it into the budget to exercise
  # the defensive path.
  budget = FieldBudget(
      {
          "file": ("meaningful_name", "type_tag", "broken_branch"),
      }
  )
  builder = ReportBuilder(budget)
  report = builder.build(obj)

  # Approved siblings survive the local failure.
  assert report["data"]["attributes"] == {
      "meaningful_name": "sample.exe",
      "type_tag": "peexe",
  }
  assert builder.skipped_field_count == 1
  assert report["audit"]["skipped_fields"] == 1
  assert report["audit"]["field_reasons"] == ["RuntimeError"]
  # The audit must not name the dropped field or echo its value.
  assert "broken_branch" not in json.dumps(report["audit"])
  assert "branch exploded" not in json.dumps(report)


def test_iteration_continues_after_a_bad_object():
  good_one = make_file_object("h1")
  good_two = make_file_object("h2")
  broken = ExplodingObject("file", "h-broken")

  builder = ReportBuilder(make_budget())
  report = builder.build(iter([good_one, broken, good_two]))

  assert [item["id"] for item in report["data"]] == ["h1", "h2"]
  assert builder.skipped_object_count == 1
  assert report["audit"]["skipped_objects"] == 1
  assert report["audit"]["object_reasons"] == ["ValueError"]
  assert "h-broken" not in json.dumps(report["audit"])


def test_unknown_object_type_gets_an_empty_attribute_budget():
  obj = vt.Object.from_dict(
      {
          "type": "mystery",
          "id": "m1",
          "attributes": {"secret": "value", "name": "thing"},
      }
  )
  report = ReportBuilder(make_budget()).build(obj)
  assert report["data"] == {"type": "mystery", "id": "m1"}
  assert "secret" not in json.dumps(report)


def test_nested_object_in_attribute_is_filtered_recursively():
  parent = vt.Object("file", "parent")
  child = make_file_object("child")
  parent.embedded = child
  budget = FieldBudget({"file": ("embedded",)})

  report = ReportBuilder(budget).build(parent)
  nested = report["data"]["attributes"]["embedded"]
  assert nested["id"] == "child"
  assert "relationships" not in nested
  serialized = json.dumps(report)
  for secret in INTERNAL_FIELD_NAMES:
    assert secret not in serialized


def test_collection_transport_iterator_is_budgeted():
  transport = CollectionTransport(
      [
          {
              "data": [
                  {
                      "type": "file",
                      "id": "h1",
                      "attributes": {
                          "meaningful_name": "a.exe",
                          "internal_debug": {"stack_trace": ["x"]},
                      },
                      "relationships": {
                          "graph": {"data": {"type": "graph", "id": "g"}}
                      },
                  }
              ],
              "meta": {"cursor": "next"},
          },
          {
              "data": [
                  {
                      "type": "file",
                      "id": "h2",
                      "attributes": {"meaningful_name": "b.exe"},
                  }
              ]
          },
      ]
  )
  iterator = vt.Iterator(
      transport,
      "http://local.test/api/v3/files",
      limit=10,
      batch_size=1,
  )
  report = ReportBuilder(make_budget()).build(iterator)

  assert [item["id"] for item in report["data"]] == ["h1", "h2"]
  assert all(
      set(item["attributes"]) <= {"meaningful_name", "type_tag"}
      for item in report["data"]
  )
  serialized = json.dumps(report)
  for secret in INTERNAL_FIELD_NAMES:
    assert secret not in serialized
  assert transport.calls == 2


def test_local_transport_client_end_to_end_public_report():
  routes = {
      "http://local.test/api/v3/files/h1": {
          "data": {
              "type": "file",
              "id": "h1",
              "attributes": {
                  "meaningful_name": "sample.exe",
                  "type_tag": "peexe",
                  "internal_debug": {"stack_trace": ["frame-a"]},
              },
              "context_attributes": {"ticket": "INTERNAL-42"},
              "relationships": {
                  "contacted_domains": {
                      "data": [{"type": "domain", "id": "d1"}]
                  }
              },
          }
      }
  }
  client = LocalTransportClient(routes)
  obj = client.get_object("/files/h1")
  report = ReportBuilder(make_budget()).build(obj)

  assert report["data"]["attributes"] == {
      "meaningful_name": "sample.exe",
      "type_tag": "peexe",
  }
  serialized = json.dumps(report)
  for secret in INTERNAL_FIELD_NAMES:
    assert secret not in serialized
  # The transport recorded the request without performing any network I/O.
  assert client.fake_session.requests == [
      ("GET", "http://local.test/api/v3/files/h1")
  ]


@pytest.mark.asyncio
async def test_local_transport_client_async_object_and_privileged_graph():
  routes = {
      "http://local.test/api/v3/files/h1": {
          "data": {
              "type": "file",
              "id": "h1",
              "attributes": {"meaningful_name": "sample.exe"},
              "relationships": {
                  "graph": {"data": {"type": "graph", "id": "g1"}}
              },
          }
      }
  }
  client = LocalTransportClient(routes)
  obj = await client.get_object_async("/files/h1")
  builder = ReportBuilder(make_budget())
  privileged = builder.build(obj, include_relationships=True)

  assert privileged["data"]["relationships"]["graph"]["data"]["id"] == "g1"


def test_audit_never_carries_skipped_field_names_or_values():
  obj = make_file_object(explode=True)
  budget = FieldBudget({"file": ("meaningful_name", "broken_branch")})
  report = ReportBuilder(budget).build(obj)

  audit_blob = json.dumps(report["audit"])
  assert "broken_branch" not in audit_blob
  assert "frame-a" not in audit_blob
  assert report["audit"]["skipped_fields"] >= 1
