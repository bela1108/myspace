from audit import async_audit_context, export_report


def build():
    with async_audit_context():
        export_report("wrong protocol")
