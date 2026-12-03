"""Billing workflow calling the shared audit entry."""

from examples.audit_case_grouping.shared_entry import audit_touch


def record_billing(invoice_id):
    """Record a billing event through one shared call entry."""
    return audit_touch(f"billing:{invoice_id}")
