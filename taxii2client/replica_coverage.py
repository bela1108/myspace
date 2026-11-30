"""Coverage bookkeeping for replicated TAXII feeds."""
from __future__ import unicode_literals

import copy

from .exceptions import TAXIIServiceException, ValidationError


class MirrorUnavailableError(TAXIIServiceException):
    """Raised when a simulated mirror is temporarily unavailable."""


class CoverageGap(object):
    """A boundary that cannot be proven to be continuously covered."""

    def __init__(self, start, end, reason, source_link=None,
                 target_link=None, source_basis=None, target_basis=None):
        self.start = start
        self.end = end
        self.reason = reason
        self.source_link = source_link
        self.target_link = target_link
        self.source_basis = source_basis
        self.target_basis = target_basis

    def as_dict(self):
        return {
            "start": self.start,
            "end": self.end,
            "reason": self.reason,
            "source_link": self.source_link,
            "target_link": self.target_link,
            "source_basis": self.source_basis,
            "target_basis": self.target_basis,
        }

    def __eq__(self, other):
        return isinstance(other, CoverageGap) and \
            self.as_dict() == other.as_dict()

    def __repr__(self):
        return "CoverageGap({!r})" % self.as_dict()


class PageEvidence(object):
    """Evidence that one mirror completely returned one page interval."""

    def __init__(self, link, start, end, object_count, empty,
                 server_time=None, time_basis=None):
        self.link = link
        self.start = start
        self.end = end
        self.object_count = object_count
        self.empty = empty
        self.server_time = server_time
        self.time_basis = time_basis

    def as_dict(self):
        return {
            "link": self.link,
            "start": self.start,
            "end": self.end,
            "object_count": self.object_count,
            "empty": self.empty,
            "server_time": self.server_time,
            "time_basis": self.time_basis,
        }

    def __eq__(self, other):
        return isinstance(other, PageEvidence) and \
            self.as_dict() == other.as_dict()

    def __repr__(self):
        return "PageEvidence({!r})" % self.as_dict()


class IncomparableServerTime(object):
    """A server timestamp whose basis is not confirmed by another mirror."""

    def __init__(self, link, server_time, time_basis):
        self.link = link
        self.server_time = server_time
        self.time_basis = time_basis

    def as_dict(self):
        return {
            "link": self.link,
            "server_time": self.server_time,
            "time_basis": self.time_basis,
        }

    def __eq__(self, other):
        return isinstance(other, IncomparableServerTime) and \
            self.as_dict() == other.as_dict()

    def __repr__(self):
        return "IncomparableServerTime({!r})" % self.as_dict()


class SwitchAcceptance(object):
    """Result of moving the recovery position from one mirror to another."""

    def __init__(self, position, gaps, target_position=None):
        self.position = position
        self.gaps = gaps
        self.target_position = target_position


class SimulatedTAXIITransport(object):
    """In-memory transport used to exercise mirror failover and recovery."""

    def __init__(self):
        self._pages = {}
        self._unavailable = set()

    def add_page(self, link, start, end, objects=None, server_time=None,
                 time_basis=None):
        if objects is None:
            objects = []
        if not isinstance(objects, (list, tuple)):
            raise ValidationError("Simulated page objects must be a list")

        response = {
            "more": False,
            "objects": list(objects),
            "page_interval": {
                "start": start,
                "end": end,
            },
        }
        if server_time is not None:
            response["server_time"] = server_time
        if time_basis is not None:
            response["time_basis"] = time_basis

        self._pages[(link, start, end)] = response
        return copy.deepcopy(response)

    def set_available(self, link, available):
        if available:
            self._unavailable.discard(link)
        else:
            self._unavailable.add(link)

    def get_page(self, link, start, end):
        if link in self._unavailable:
            raise MirrorUnavailableError(
                "Mirror '{}' is unavailable".format(link))

        try:
            return copy.deepcopy(self._pages[(link, start, end)])
        except KeyError:
            raise ValidationError(
                "No simulated page for link='{}', start={!r}, end={!r}".format(
                    link, start, end))


class ReplicaCoveragePlan(object):
    """Track page evidence separately for each replicated TAXII link."""

    def __init__(self, starts_at=None):
        self.starts_at = starts_at
        self.complete_pages = {}
        self.empty_pages = {}
        self.incomparable_server_times = []
        self.gaps = []
        self.switch_acceptances = []
        self._basis_aliases = {}

    def confirm_time_basis(self, left_basis, right_basis):
        if left_basis == right_basis:
            return
        self._basis_aliases.setdefault(left_basis, set()).add(right_basis)
        self._basis_aliases.setdefault(right_basis, set()).add(left_basis)
        self._refresh_incomparable_server_times()

    def is_comparable(self, left_basis, right_basis):
        if left_basis is None or right_basis is None:
            return False
        if left_basis == right_basis:
            return True

        seen = set()
        pending = [left_basis]
        while pending:
            basis = pending.pop()
            if basis == right_basis:
                return True
            if basis in seen:
                continue
            seen.add(basis)
            pending.extend(self._basis_aliases.get(basis, set()))
        return False

    def record_transport_page(self, link, response, start, end, basis=None):
        return self.record_page(
            link=link,
            response=response,
            start=start,
            end=end,
            basis=basis,
        )

    def record_page(self, link, response, start, end, basis=None):
        if not isinstance(response, dict):
            raise ValidationError("TAXII page response must be a mapping")
        if "more" not in response:
            raise ValidationError(
                "A complete page must explicitly include 'more'")
        if response["more"] is not False:
            raise ValidationError(
                "Only a response with more=false is complete evidence")
        if not self._comparable_values(start, end):
            raise ValidationError(
                "Page start and end use incomparable value types")
        if not start < end:
            raise ValidationError("Page start must be earlier than end")

        if "objects" not in response:
            raise ValidationError(
                "A complete page must explicitly include objects")
        objects = response["objects"]
        if not isinstance(objects, (list, tuple)):
            raise ValidationError("TAXII page objects must be a list")

        server_time = response.get("server_time")
        time_basis = basis if basis is not None else \
            response.get("time_basis", link)
        if server_time is not None and not time_basis:
            raise ValidationError("Server time requires a time basis")

        evidence = PageEvidence(
            link=link,
            start=start,
            end=end,
            object_count=len(objects),
            empty=not objects,
            server_time=server_time,
            time_basis=time_basis,
        )

        link_pages = self.complete_pages.setdefault(link, [])
        if evidence not in link_pages:
            link_pages.append(evidence)
            link_pages.sort(key=lambda page: (page.start, page.end))

        if evidence.empty:
            empty_pages = self.empty_pages.setdefault(link, [])
            interval = (start, end)
            if interval not in empty_pages:
                empty_pages.append(interval)
                empty_pages.sort()

        if server_time is not None:
            observed = IncomparableServerTime(link, server_time, time_basis)
            self._remember_incomparable_server_time(observed)

        return evidence

    def recovery_position(self, link=None):
        if link is None:
            if not self.switch_acceptances:
                return self.starts_at
            return self.switch_acceptances[-1].position

        return self.continuous_prefix(link, self.starts_at)

    def continuous_prefix(self, link, start=None):
        if start is None:
            start = self.starts_at
        pages = self.complete_pages.get(link, [])
        if start is None or not pages:
            return start

        cursor = start
        basis = None
        advanced = True
        while advanced:
            advanced = False
            for page in pages:
                if page.end <= cursor:
                    continue
                same_basis = basis is None or \
                    self.is_comparable(basis, page.time_basis)
                if same_basis and page.start <= cursor and \
                        self._comparable_values(page.start, cursor):
                    cursor = page.end
                    basis = page.time_basis
                    advanced = True
        return cursor

    def covered_intervals(self, link):
        intervals = [(page.start, page.end)
                     for page in self.complete_pages.get(link, [])]
        return self._merge_intervals(intervals)

    def accept_switch(self, source_link, target_link, position=None,
                      source_basis=None, target_basis=None):
        if position is None:
            position = self.recovery_position(source_link)

        target_page = self._next_target_page(
            target_link, position, target_basis)
        if target_page is None:
            raise ValidationError(
                "Target link '{}' has no evidence after {!r}".format(
                    target_link, position))

        actual_source_basis = source_basis or self._basis_for_link(
            source_link, position)
        actual_target_basis = target_basis or target_page.time_basis
        gaps = []

        if not self.is_comparable(actual_source_basis, actual_target_basis):
            gap = CoverageGap(
                start=position,
                end=target_page.end,
                reason="incomparable_server_time",
                source_link=source_link,
                target_link=target_link,
                source_basis=actual_source_basis,
                target_basis=actual_target_basis,
            )
            gaps.append(gap)
            self.gaps.append(gap)
        elif target_page.start > position:
            gap = CoverageGap(
                start=position,
                end=target_page.start,
                reason="uncovered_interval",
                source_link=source_link,
                target_link=target_link,
                source_basis=actual_source_basis,
                target_basis=actual_target_basis,
            )
            gaps.append(gap)
            self.gaps.append(gap)

        accepted_position = position if gaps else target_page.end
        acceptance = SwitchAcceptance(
            accepted_position, gaps, target_position=target_page.end)
        self.switch_acceptances.append(acceptance)
        return acceptance

    def _page_covering(self, link, position, basis=None):
        for page in self.complete_pages.get(link, []):
            if basis is not None and page.time_basis != basis:
                continue
            if self._comparable_values(page.start, position) and \
                    page.start <= position < page.end:
                return page
        return None

    def _next_target_page(self, link, position, basis=None):
        candidates = []
        for page in self.complete_pages.get(link, []):
            if basis is not None and page.time_basis != basis:
                continue
            if self._comparable_values(page.end, position) and \
                    page.end > position:
                candidates.append(page)
        if not candidates:
            return None
        return min(candidates, key=lambda page: (page.start, page.end))

    def _basis_for_link(self, link, position):
        page = self._page_covering(link, position)
        if page is not None:
            return page.time_basis
        pages = self.complete_pages.get(link, [])
        return pages[-1].time_basis if pages else link

    def _remember_incomparable_server_time(self, observed):
        if observed in self.incomparable_server_times:
            return
        self.incomparable_server_times.append(observed)
        self._refresh_incomparable_server_times()

    def _refresh_incomparable_server_times(self):
        retained = []
        for observed in self.incomparable_server_times:
            confirmed = False
            for other in self.incomparable_server_times:
                if other is observed or other.link == observed.link:
                    continue
                if self.is_comparable(observed.time_basis, other.time_basis):
                    confirmed = True
                    break
            if not confirmed:
                retained.append(observed)
        self.incomparable_server_times = retained

    @staticmethod
    def _comparable_values(left, right):
        if left is None or right is None:
            return False
        return type(left) is type(right)

    @staticmethod
    def _merge_intervals(intervals):
        if not intervals:
            return []

        ordered = sorted(intervals)
        merged = [ordered[0]]
        for start, end in ordered[1:]:
            current_start, current_end = merged[-1]
            if start <= current_end:
                merged[-1] = (current_start, max(current_end, end))
            else:
                merged.append((start, end))
        return merged
