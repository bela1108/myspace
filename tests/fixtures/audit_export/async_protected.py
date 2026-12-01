from audit import async_audit_context, export_sensitive_report


async def build():
    async with async_audit_context():
        await export_sensitive_report("safe")
