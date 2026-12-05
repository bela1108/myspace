from __future__ import annotations

import contextvars
import threading
import typing
from dataclasses import dataclass, field
from enum import Enum


class TicketState(str, Enum):
    HELD = "held"
    RETURNED = "returned"
    UNCERTAIN = "uncertain"


class RequestNotSent(Exception):
    """Raised before any part of the HTTP request has been sent."""


class RequestCancelled(RequestNotSent):
    """Raised when a request is cancelled before it is sent."""


class TicketQuotaExhausted(Exception):
    """Raised when an approver has no available local ticket quota."""


class _UnsetType:
    pass


UNSET = _UnsetType()


@dataclass(frozen=True)
class Ticket:
    contract_id: str
    approver: str
    task_id: str
    state: TicketState = TicketState.HELD


@dataclass(frozen=True)
class _QuotaKey:
    contract_id: str
    approver: str


@dataclass
class _ApproverQuota:
    remaining: int
    tickets: dict[Ticket, None] = field(default_factory=dict)


class TicketRegistry:
    """Thread-safe local quota for approver tickets."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._quotas: dict[_QuotaKey, _ApproverQuota] = {}

    def configure(self, contract_id: str, approver: str, available_shares: int) -> None:
        if available_shares < 0:
            raise ValueError("available_shares must be non-negative")

        key = _QuotaKey(contract_id, approver)
        with self._lock:
            quota = self._quotas.get(key)
            if quota is None:
                self._quotas[key] = _ApproverQuota(available_shares)
            else:
                quota.remaining = available_shares

    def acquire(self, contract_id: str, approver: str, task_id: str) -> Ticket:
        key = _QuotaKey(contract_id, approver)
        with self._lock:
            quota = self._quotas.get(key)
            if quota is None or quota.remaining <= 0:
                raise TicketQuotaExhausted(
                    f"No ticket quota available for approver {approver!r}"
                )

            quota.remaining -= 1
            ticket = Ticket(contract_id, approver, task_id)
            quota.tickets[ticket] = None
            return ticket

    def release_before_send(self, ticket: Ticket) -> Ticket:
        return self._transition(ticket, TicketState.RETURNED, restore_quota=True)

    def mark_uncertain(self, ticket: Ticket) -> Ticket:
        return self._transition(ticket, TicketState.UNCERTAIN, restore_quota=False)

    def release(self, ticket: Ticket) -> Ticket:
        return self._transition(ticket, TicketState.RETURNED, restore_quota=True)

    def state(self, ticket: Ticket) -> TicketState:
        key = _QuotaKey(ticket.contract_id, ticket.approver)
        with self._lock:
            return self._ticket_locked(self._quotas[key], ticket).state

    def tickets(self, contract_id: str, approver: str) -> tuple[Ticket, ...]:
        key = _QuotaKey(contract_id, approver)
        with self._lock:
            quota = self._quotas.get(key)
            if quota is None:
                return ()
            return tuple(quota.tickets)

    def remaining(self, contract_id: str, approver: str) -> int:
        key = _QuotaKey(contract_id, approver)
        with self._lock:
            quota = self._quotas.get(key)
            return quota.remaining if quota is not None else 0

    def reacquire_if_returned(self, ticket: Ticket) -> Ticket:
        key = _QuotaKey(ticket.contract_id, ticket.approver)
        with self._lock:
            quota = self._quotas[key]
            try:
                current = self._ticket_locked(quota, ticket)
            except StopIteration:
                return ticket
            if current.state is not TicketState.RETURNED:
                return current
            if quota.remaining <= 0:
                raise TicketQuotaExhausted(
                    f"No ticket quota available for approver {ticket.approver!r}"
                )
            quota.remaining -= 1
            renewed = Ticket(
                ticket.contract_id,
                ticket.approver,
                ticket.task_id,
            )
            del quota.tickets[current]
            quota.tickets[renewed] = None
            return renewed

    def _transition(
        self, ticket: Ticket, state: TicketState, *, restore_quota: bool
    ) -> Ticket:
        key = _QuotaKey(ticket.contract_id, ticket.approver)
        with self._lock:
            quota = self._quotas[key]
            current = self._ticket_locked(quota, ticket)
            updated = Ticket(
                ticket.contract_id,
                ticket.approver,
                ticket.task_id,
                state,
            )
            del quota.tickets[current]
            quota.tickets[updated] = None
            if restore_quota:
                quota.remaining += 1
            return updated

    @staticmethod
    def _ticket_locked(quota: _ApproverQuota, ticket: Ticket) -> Ticket:
        return next(item for item in quota.tickets if item == ticket)


_current_ticket_registry: contextvars.ContextVar[TicketRegistry | None] = (
    contextvars.ContextVar("urllib3_ticket_registry", default=None)
)


def get_ticket_registry() -> TicketRegistry | None:
    return _current_ticket_registry.get()


def set_ticket_registry(
    registry: TicketRegistry | None,
) -> contextvars.Token[TicketRegistry | None]:
    return _current_ticket_registry.set(registry)


def reset_ticket_registry(token: contextvars.Token[TicketRegistry | None]) -> None:
    _current_ticket_registry.reset(token)


def acquire_ticket(contract_id: str, approver: str, task_id: str) -> Ticket | None:
    registry = get_ticket_registry()
    if registry is None:
        return None
    return registry.acquire(contract_id, approver, task_id)


def reacquire_ticket_if_returned(ticket: Ticket | None) -> Ticket | None:
    registry = get_ticket_registry()
    if registry is None or ticket is None:
        return ticket
    return registry.reacquire_if_returned(ticket)


class TicketSession:
    def __init__(self, ticket: Ticket | None) -> None:
        self.ticket = ticket
        self.request_started = False
        self.request_failed = False
        self.response_received = False

    def __enter__(self) -> TicketSession:
        return self

    def mark_request_started(self) -> None:
        self.request_started = True

    def mark_response_received(self) -> None:
        self.response_received = True

    def mark_request_failed(self) -> None:
        self.request_failed = True

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: typing.Any,
    ) -> bool:
        ticket = self.ticket
        registry = get_ticket_registry() if ticket is not None else None

        if ticket is not None and registry is not None:
            try:
                current_state = registry.state(ticket)
            except (KeyError, StopIteration):
                return False
            if current_state is TicketState.UNCERTAIN:
                return False

        if exc is not None and not self.request_started:
            if ticket is not None and registry is not None:
                registry.release_before_send(ticket)
            return False

        if exc is not None:
            if ticket is not None and registry is not None:
                registry.mark_uncertain(ticket)
            return False

        if ticket is not None and registry is not None:
            if self.response_received and not self.request_failed:
                registry.release(ticket)
            elif self.request_started:
                registry.mark_uncertain(ticket)
            else:
                registry.release(ticket)
        return False
