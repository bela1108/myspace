package com.acme.app;

import com.acme.policy.file.LogDestinations;
import com.acme.policy.file.LogRoute;

/**
 * Uses the file-package annotation and the file-package same-named constant.
 * The parameter text is identical in shape to AuditSecurityReporter but the
 * trace must land in com.acme.policy.file.LogDestinations.LOG_DEST.
 */
@LogRoute(destination = LogDestinations.LOG_DEST)
public class FileSecurityReporter {

    public String describeDestination() {
        return "file security reporter";
    }
}
