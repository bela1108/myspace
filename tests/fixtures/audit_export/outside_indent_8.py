from audit import audit_context, export_report

def build():
        with audit_context():
                pass
        export_report("unsafe")
