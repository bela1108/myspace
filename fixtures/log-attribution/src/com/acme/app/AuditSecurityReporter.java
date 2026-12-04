package com.acme.app;

import com.acme.policy.audit.LogDestinations;
import com.acme.policy.audit.LogRoute;

/**
 * Uses the audit-package annotation and the audit-package same-named constant.
 * The trace must land in com.acme.policy.audit.LogDestinations.LOG_DEST with
 * the Kafka destination value.
 */
@LogRoute(destination = LogDestinations.LOG_DEST)
public class AuditSecurityReporter {

    public String describeDestination() {
        return "audit security reporter";
    }
}
