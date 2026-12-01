from audit import audit_context, export_report


def build():
    with audit_context():
        with audit_context():
            export_report("inner")
        export_report("outer")
