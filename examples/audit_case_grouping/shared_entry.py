"""Shared harmless audit entry used by several modules."""


def audit_touch(scope):
    """Return an in-memory audit marker without performing side effects."""
    return {"audit_scope": scope, "status": "recorded"}
