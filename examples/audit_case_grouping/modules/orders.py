"""Order workflow calling the shared audit entry."""

from examples.audit_case_grouping.shared_entry import audit_touch


def record_order(order_id):
    """Record an order event through one shared call entry."""
    return audit_touch(f"order:{order_id}")
