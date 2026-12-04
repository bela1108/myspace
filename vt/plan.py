# Copyright © 2024 The vt-py authors. All Rights Reserved.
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

"""Offline plan checking for read-only investigations.

This module implements an optional, fully offline plan checker that security
teams can use before running an investigation. The checker records the
approval configuration (which request scopes are approved and their
budgets), attributes paginated requests to the iterator that would produce
them, and tracks budget consumption. The plan phase never performs HTTP
requests: it only simulates which requests the investigation would make and
validates them against the approved scopes.

File submissions are classified in two distinct categories:

* File summaries (hashes): submitting a file's digest for lookup may be
  approved via :class:`ApprovalScope` with ``allow_file_summary=True``.
* Local private file paths: reading a local file for upload requires an
  explicit approval with ``allow_local_file_paths=True``.
"""

import typing


__all__ = [
    "ApprovalScope",
    "BudgetDetail",
    "PlanChecker",
    "PlanReport",
    "PlanViolation",
    "PlannedRequest",
]


class ApprovalScope:
  """One approved request scope with its own budget.

  :param name: Human-readable name identifying this approval.
  :param methods: HTTP methods covered by this approval, read-only
    ``("GET",)`` by default.
  :param path_prefixes: API path prefixes covered by this approval, for
    example ``("/files/",)``.
  :param max_requests: Maximum number of requests allowed in this scope,
    None means unlimited.
  :param max_pages: Maximum number of paginated requests (iterator pages)
    allowed in this scope, None means unlimited.
  :param allow_file_summary: Whether submitting file summaries (hashes) is
    approved under this scope.
  :param allow_local_file_paths: Whether reading local private file paths
    for submission is approved under this scope.
  """

  def __init__(
      self,
      name: str,
      methods: typing.Tuple[str, ...] = ("GET",),
      path_prefixes: typing.Tuple[str, ...] = (),
      max_requests: typing.Optional[int] = None,
      max_pages: typing.Optional[int] = None,
      allow_file_summary: bool = False,
      allow_local_file_paths: bool = False,
  ):
    if not name:
      raise ValueError("approval scope name can not be empty")
    self.name = name
    self.methods = tuple(methods)
    self.path_prefixes = tuple(path_prefixes)
    self.max_requests = max_requests
    self.max_pages = max_pages
    self.allow_file_summary = allow_file_summary
    self.allow_local_file_paths = allow_local_file_paths
    self.used_requests = 0
    self.used_pages = 0

  def covers(self, method: str, path: str) -> bool:
    """Returns True if this scope covers the given method and path."""
    return method in self.methods and any(
        path.startswith(prefix) for prefix in self.path_prefixes
    )

  def describe(self) -> typing.Dict:
    """Returns the approval configuration of this scope as a dictionary."""
    return {
        "name": self.name,
        "methods": list(self.methods),
        "path_prefixes": list(self.path_prefixes),
        "max_requests": self.max_requests,
        "max_pages": self.max_pages,
        "allow_file_summary": self.allow_file_summary,
        "allow_local_file_paths": self.allow_local_file_paths,
    }


class PlannedRequest:
  """A single request recorded during the plan phase.

  :param method: HTTP method of the planned request.
  :param path: API path of the planned request, normalized to exclude the
    host and endpoint prefix.
  :param source: Origin of the request, for example ``"client"`` or
    ``"iterator"``.
  :param page: For paginated requests, the 1-based page number attributed
    to the iterator that would produce the request, None otherwise.
  """

  def __init__(
      self,
      method: str,
      path: str,
      source: str = "client",
      page: typing.Optional[int] = None,
  ):
    self.method = method
    self.path = path
    self.source = source
    self.page = page

  def __repr__(self) -> str:
    page = f", page={self.page}" if self.page is not None else ""
    return (
        f"PlannedRequest({self.method} {self.path}, "
        f"source={self.source!r}{page})"
    )


class BudgetDetail:
  """Budget consumption of one approval scope for one budget kind.

  :param scope: Name of the approval scope.
  :param kind: Budget kind, either ``"requests"`` or ``"pages"``.
  :param used: Amount of budget consumed so far.
  :param limit: Approved budget, None means unlimited.
  """

  def __init__(
      self,
      scope: str,
      kind: str,
      used: int,
      limit: typing.Optional[int],
  ):
    self.scope = scope
    self.kind = kind
    self.used = used
    self.limit = limit

  @property
  def ok(self) -> bool:
    """True if the consumed budget is within the approved limit."""
    return self.limit is None or self.used <= self.limit

  def __repr__(self) -> str:
    limit = "unlimited" if self.limit is None else str(self.limit)
    return (
        f"BudgetDetail(scope={self.scope!r}, kind={self.kind!r}, "
        f"used={self.used}, limit={limit})"
    )


class PlanViolation:
  """A planned request that falls outside the approved scopes.

  :param message: Human-readable description of the violation.
  :param scope: Name of the approval scope whose budget is insufficient,
    None if no scope covers the request at all.
  """

  def __init__(self, message: str, scope: typing.Optional[str] = None):
    self.message = message
    self.scope = scope

  def __repr__(self) -> str:
    return f"PlanViolation({self.message!r}, scope={self.scope!r})"


class PlanReport:
  """Result of an offline plan check.

  Instances of this class are returned by
  :func:`PlanChecker.report` and :func:`vt.Iterator.plan_check`. They
  include the approval configuration, every planned request recorded so
  far (with its pagination attribution), the budget consumption per
  approval scope, and the violations found.
  """

  def __init__(
      self,
      approvals: typing.List[typing.Dict],
      entries: typing.List[PlannedRequest],
      violations: typing.List[PlanViolation],
      budget_details: typing.List[BudgetDetail],
  ):
    self.approvals = approvals
    self.entries = entries
    self.violations = violations
    self.budget_details = budget_details

  @property
  def ok(self) -> bool:
    """True if every planned request is within the approved scopes."""
    return not self.violations

  def insufficient_budgets(self) -> typing.List[BudgetDetail]:
    """Budget details pointing out which approvals are insufficient."""
    return [detail for detail in self.budget_details if not detail.ok]


class PlanChecker:
  """Records and validates planned requests against approved scopes.

  The checker is purely offline: recording a request never triggers any
  network activity. Budget consumption accumulates across checks so that
  the approved budgets can not be exceeded by running multiple checks;
  use :func:`reset` to start a fresh budget period.

  :param scopes: The approved scopes the investigation must stay within.
  :param endpoint_prefix: URL prefix (host plus API prefix) stripped from
    planned paths before matching them against the scopes. Created
    automatically when using :func:`vt.Client.plan_checker`.
  """

  def __init__(
      self,
      scopes: typing.Iterable[ApprovalScope],
      endpoint_prefix: str = "",
  ):
    self._scopes = list(scopes)
    self._endpoint_prefix = endpoint_prefix
    self._entries: typing.List[PlannedRequest] = []
    self._violations: typing.List[PlanViolation] = []

  @property
  def scopes(self) -> typing.List[ApprovalScope]:
    return list(self._scopes)

  def reset(self) -> None:
    """Clears recorded entries, violations and budget consumption."""
    self._entries = []
    self._violations = []
    for scope in self._scopes:
      scope.used_requests = 0
      scope.used_pages = 0

  def _normalize_path(self, path: str) -> str:
    if self._endpoint_prefix and path.startswith(self._endpoint_prefix):
      return path[len(self._endpoint_prefix):]
    return path

  def _consume(self, scope: ApprovalScope, entry: PlannedRequest) -> None:
    scope.used_requests += 1
    if (
        scope.max_requests is not None
        and scope.used_requests > scope.max_requests
    ):
      self._violations.append(PlanViolation(
          f"approval '{scope.name}' request budget exceeded: "
          f"{scope.used_requests}/{scope.max_requests} requests",
          scope=scope.name,
      ))
    if entry.page is not None:
      scope.used_pages += 1
      if (
          scope.max_pages is not None
          and scope.used_pages > scope.max_pages
      ):
        self._violations.append(PlanViolation(
            f"approval '{scope.name}' page budget exceeded: "
            f"{scope.used_pages}/{scope.max_pages} pages",
            scope=scope.name,
        ))

  def check_request(
      self,
      method: str,
      path: str,
      source: str = "client",
      page: typing.Optional[int] = None,
  ) -> PlannedRequest:
    """Records a planned request and validates it against the scopes.

    This function only records the request, it never performs it.

    :param method: HTTP method of the planned request.
    :param path: Path of the planned request, with or without the host and
    API endpoint prefix.
    :param source: Origin of the request, for example ``"client"`` or
      ``"iterator"``.
    :param page: For paginated requests, the 1-based page number.
    :returns: The recorded :class:`PlannedRequest`.
    """
    entry = PlannedRequest(
        method, self._normalize_path(path), source=source, page=page
    )
    self._entries.append(entry)
    for scope in self._scopes:
      if scope.covers(entry.method, entry.path):
        self._consume(scope, entry)
        break
    else:
      self._violations.append(PlanViolation(
          f"no approval covers {entry.method} {entry.path}"
      ))
    return entry

  def check_file_submission(
      self,
      file_summary: typing.Optional[str] = None,
      local_path: typing.Optional[str] = None,
      source: str = "client",
  ) -> PlannedRequest:
    """Records a planned file submission, classifying its nature.

    Submitting a file summary (hash) for lookup and reading a local
    private file path for upload are distinct categories that require
    distinct approvals: ``allow_file_summary`` and
    ``allow_local_file_paths`` respectively.

    :param file_summary: A file hash (SHA-256, SHA-1 or MD5) whose summary
      would be submitted for lookup.
    :param local_path: A local private file path whose content would be
      read and uploaded.
    :param source: Origin of the submission.
    :returns: The recorded :class:`PlannedRequest`.
    """
    if (file_summary is None) == (local_path is None):
      raise ValueError(
          "provide exactly one of file_summary or local_path"
      )
    if file_summary is not None:
      if not any(scope.allow_file_summary for scope in self._scopes):
        entry = PlannedRequest(
            "GET", f"/files/{file_summary}", source=source
        )
        self._entries.append(entry)
        self._violations.append(PlanViolation(
            "no approval allows submitting file summaries"
        ))
        return entry
      return self.check_request(
          "GET", f"/files/{file_summary}", source=source
      )
    entry = PlannedRequest("LOCAL", local_path, source=source)
    self._entries.append(entry)
    scope = next(
        (s for s in self._scopes if s.allow_local_file_paths), None
    )
    if scope is None:
      self._violations.append(PlanViolation(
          f"local private file path '{local_path}' is not covered by any "
          "approval; only file summaries may be submitted"
      ))
    else:
      self._consume(scope, entry)
    return entry

  def budget_details(self) -> typing.List[BudgetDetail]:
    """Budget consumption per approval scope and budget kind."""
    details = []
    for scope in self._scopes:
      details.append(BudgetDetail(
          scope.name, "requests", scope.used_requests, scope.max_requests
      ))
      details.append(BudgetDetail(
          scope.name, "pages", scope.used_pages, scope.max_pages
      ))
    return details

  def report(self) -> PlanReport:
    """Returns a report with the current state of the plan check."""
    return PlanReport(
        approvals=[scope.describe() for scope in self._scopes],
        entries=list(self._entries),
        violations=list(self._violations),
        budget_details=self.budget_details(),
    )
