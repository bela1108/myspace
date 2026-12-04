package com.acme.app;

import com.acme.policy.audit.LogRoute;
import static com.acme.policy.audit.LogDestinations.LOG_DEST;

/**
 * Bare LOG_DEST resolved through a single static import from the audit package.
 * Same simple member name as StaticImportFileReporter, different declaration.
 */
@LogRoute(destination = LOG_DEST)
public class StaticImportAuditReporter {
}
