"""Synthetic business functions for B901 return confirmation checks."""
import logging

logger = logging.getLogger(__name__)


class TicketStore:
    def __init__(self):
        self.status = "new"

    def update_status(self, status):
        self.status = status

    def save_result(self, result):
        self.status = result["status"]

    def enqueue(self, ticket):
        logger.info("queued ticket %s", ticket)


def confirmed_before_return(store, ticket):
    store.update_status("completed")
    return "completed"


def missing_confirmation_branch(store, ticket, allowed):
    if allowed:
        store.update_status("completed")
    return "completed"


def finally_confirm_success(store, ticket):
    try:
        store.enqueue(ticket)
    except RuntimeError:
        raise
    finally:
        store.update_status("completed")
    return "completed"


def handler_returns_without_confirmation(store, ticket):
    try:
        store.enqueue(ticket)
    except RuntimeError:
        return "completed"
    store.update_status("completed")
    return "completed"


def loop_early_return_missing_confirmation(store, tickets):
    for ticket in tickets:
        if ticket == "priority":
            return "completed"
    store.update_status("completed")
    return "completed"


def loop_break_path_missing_confirmation(store, tickets):
    for ticket in tickets:
        if ticket == "stop":
            break
        store.update_status("completed")
    return "completed"


def re_raise_is_terminal(store, ticket):
    try:
        store.enqueue(ticket)
    except RuntimeError:
        raise
    store.update_status("completed")
    return "completed"


def legacy_state_is_not_silently_passed(store, ticket):
    return "unchanged"


def logged_value_is_not_a_confirmation(store, ticket):
    result = "completed"
    logger.info("finished with result %s", result)
    return result


def unknown_context_manager_needs_review(store, ticket, lock):
    with lock:
        store.enqueue(ticket)
    return "completed"


def constructed_completed_result_missing_confirmation(store, ticket):
    return {"status": "completed", "ticket": ticket}
