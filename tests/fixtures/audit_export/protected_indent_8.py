from audit import audit_context, export_report

with audit_context():
        export_report("safe")
