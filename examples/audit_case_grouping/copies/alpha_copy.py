"""First copied local audit helper."""


def audit_touch(scope):
    """Return the alpha copy marker."""
    return {"audit_scope": scope, "copy": "alpha"}


def record_alpha(case_id):
    """Call the alpha-local copied entry."""
    return audit_touch(f"alpha:{case_id}")
