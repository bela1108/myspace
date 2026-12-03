"""Second copied local audit helper."""


def audit_touch(scope):
    """Return the beta copy marker."""
    return {"audit_scope": scope, "copy": "beta"}


def record_beta(case_id):
    """Call the beta-local copied entry."""
    return audit_touch(f"beta:{case_id}")
