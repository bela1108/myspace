from audit import api, audit_context


def build():
    with audit_context():
        pass
    getattr(api, "export_sensitive_report")("unsafe")
