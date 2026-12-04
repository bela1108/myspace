# Copyright 2024 The vt-py authors. All Rights Reserved.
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

"""Tests features defined in vt/plan.py."""

import pytest
import vt


def new_client():
  return vt.Client("dummy_api_key")


def virtual_objects(count):
  return [
      {"type": "file", "id": f"dummy_id_{i}", "attributes": {}}
      for i in range(count)
  ]


def test_plan_check_is_offline():
  """Plan checks must not create a session nor perform requests."""
  with new_client() as client:
    checker = client.plan_checker(
        [vt.ApprovalScope("search", path_prefixes=("/intelligence/search",))]
    )
    it = client.iterator(
        "/intelligence/search",
        params={"query": "type:peexe"},
        batch_size=10,
    )
    report = it.plan_check(checker, virtual_items=virtual_objects(20))
    assert report.ok
    # The plan phase never opens a connection.
    assert client._session is None  # pylint: disable=protected-access


def test_plan_check_records_approval_configuration():
  """The report records the approval configuration it checked against."""
  with new_client() as client:
    checker = client.plan_checker([
        vt.ApprovalScope(
            "file-lookups",
            path_prefixes=("/files/",),
            max_requests=5,
            allow_file_summary=True,
        ),
    ])
    report = checker.report()
    assert report.ok
    assert report.approvals == [
        {
            "name": "file-lookups",
            "methods": ["GET"],
            "path_prefixes": ["/files/"],
            "max_requests": 5,
            "max_pages": None,
            "allow_file_summary": True,
            "allow_local_file_paths": False,
        }
    ]


def test_plan_check_pagination_attribution():
  """Planned pages are attributed to the iterator and its path."""
  with new_client() as client:
    checker = client.plan_checker(
        [vt.ApprovalScope("search", path_prefixes=("/intelligence/search",))]
    )
    it = client.iterator("/intelligence/search", batch_size=10)
    report = it.plan_check(checker, virtual_items=virtual_objects(20))
    assert report.ok
    assert len(report.entries) == 2
    for page, entry in enumerate(report.entries, start=1):
      assert entry.method == "GET"
      assert entry.path == "/intelligence/search"
      assert entry.source == "iterator"
      assert entry.page == page


def test_plan_check_two_local_checks_budget_detail():
  """Two local checks over a virtual object list.

  The first check fits the approved page budget, the second one
  additionally requires one page and the budget details must point out
  which approval is insufficient.
  """
  with new_client() as client:
    checker = client.plan_checker([
        vt.ApprovalScope(
            "search",
            path_prefixes=("/intelligence/search",),
            max_pages=4,
        ),
    ])
    it = client.iterator("/intelligence/search", batch_size=10)

    # First local check: 20 virtual objects in batches of 10 take 2 pages.
    first = it.plan_check(checker, virtual_items=virtual_objects(20))
    assert first.ok
    assert len(first.entries) == 2

    # Second local check: one additional page is required.
    second = it.plan_check(
        checker, virtual_items=virtual_objects(20), extra_pages=1
    )
    assert not second.ok

    # The budget details point out which approval is insufficient.
    insufficient = second.insufficient_budgets()
    assert len(insufficient) == 1
    detail = insufficient[0]
    assert detail.scope == "search"
    assert detail.kind == "pages"
    assert detail.used == 5  # 2 pages + 3 pages, cumulative consumption.
    assert detail.limit == 4
    assert any(
        violation.scope == "search" and "page budget" in violation.message
        for violation in second.violations
    )


def test_plan_check_request_budget_detail():
  """Request budgets are also tracked per approval scope."""
  with new_client() as client:
    checker = client.plan_checker([
        vt.ApprovalScope(
            "file-lookups",
            path_prefixes=("/files/",),
            max_requests=1,
            allow_file_summary=True,
        ),
    ])
    checker.check_file_submission(file_summary="a" * 64)
    report = checker.report()
    assert report.ok
    checker.check_file_submission(file_summary="b" * 64)
    report = checker.report()
    assert not report.ok
    insufficient = report.insufficient_budgets()
    assert len(insufficient) == 1
    assert insufficient[0].scope == "file-lookups"
    assert insufficient[0].kind == "requests"
    assert insufficient[0].used == 2
    assert insufficient[0].limit == 1


def test_plan_check_file_summary_vs_local_path():
  """File summaries and local private file paths are distinct."""
  with new_client() as client:
    checker = client.plan_checker([
        vt.ApprovalScope(
            "file-lookups",
            path_prefixes=("/files/",),
            allow_file_summary=True,
        ),
    ])
    # Submitting a file summary (hash) for lookup is approved.
    entry = checker.check_file_submission(file_summary="a" * 64)
    assert entry.method == "GET"
    assert entry.path == "/files/" + "a" * 64
    assert checker.report().ok

    # Reading a local private file path for upload is not approved.
    entry = checker.check_file_submission(local_path="/private/evil.exe")
    assert entry.method == "LOCAL"
    report = checker.report()
    assert not report.ok
    assert any(
        "local private file path" in violation.message
        and "/private/evil.exe" in violation.message
        for violation in report.violations
    )

    # With an explicit approval for local file paths the check passes.
    checker = client.plan_checker([
        vt.ApprovalScope(
            "local-scans",
            methods=("GET", "POST", "LOCAL"),
            allow_local_file_paths=True,
        ),
    ])
    checker.check_file_submission(local_path="/private/evil.exe")
    assert checker.report().ok


def test_plan_check_file_summary_not_approved():
  """File summaries require an explicit allow_file_summary approval."""
  with new_client() as client:
    checker = client.plan_checker(
        [vt.ApprovalScope("search", path_prefixes=("/intelligence/search",))]
    )
    checker.check_file_submission(file_summary="a" * 64)
    report = checker.report()
    assert not report.ok
    assert any(
        "file summaries" in violation.message
        for violation in report.violations
    )


def test_plan_check_file_submission_arguments():
  """Exactly one of file_summary or local_path must be provided."""
  with new_client() as client:
    checker = client.plan_checker([])
    with pytest.raises(ValueError):
      checker.check_file_submission()
    with pytest.raises(ValueError):
      checker.check_file_submission(
          file_summary="a" * 64, local_path="/private/evil.exe"
      )


def test_plan_check_unapproved_scope():
  """Requests outside every approved scope are flagged."""
  with new_client() as client:
    checker = client.plan_checker(
        [vt.ApprovalScope("search", path_prefixes=("/intelligence/search",))]
    )
    checker.check_request("GET", "/comments")
    report = checker.report()
    assert not report.ok
    assert any(
        "no approval covers GET /comments" in violation.message
        for violation in report.violations
    )


def test_plan_check_read_only_methods():
  """Approvals are read-only by default, other methods are flagged."""
  with new_client() as client:
    checker = client.plan_checker(
        [vt.ApprovalScope("files", path_prefixes=("/files/",))]
    )
    checker.check_request("POST", "/files/upload_url")
    report = checker.report()
    assert not report.ok
    assert any(
        "no approval covers POST /files/upload_url" in violation.message
        for violation in report.violations
    )


def test_plan_check_limit_caps_pages():
  """The iterator's limit caps the number of planned pages."""
  with new_client() as client:
    checker = client.plan_checker(
        [vt.ApprovalScope("search", path_prefixes=("/intelligence/search",))]
    )
    it = client.iterator("/intelligence/search", limit=15, batch_size=10)
    report = it.plan_check(checker, virtual_items=virtual_objects(100))
    assert report.ok
    assert len(report.entries) == 2


def test_plan_check_reset():
  """Resetting the checker starts a fresh budget period."""
  with new_client() as client:
    checker = client.plan_checker([
        vt.ApprovalScope(
            "search", path_prefixes=("/intelligence/search",), max_pages=1
        ),
    ])
    it = client.iterator("/intelligence/search", batch_size=10)
    first = it.plan_check(checker, virtual_items=virtual_objects(20))
    assert not first.ok
    checker.reset()
    second = it.plan_check(checker, virtual_items=virtual_objects(10))
    assert second.ok
    assert len(second.entries) == 1
