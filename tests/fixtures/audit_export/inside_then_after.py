from audit import audit_context, export_report


def build():
    with audit_context():
        export_report("safe")
    export_report("unsafe")
