package com.acme.app;

import com.acme.policy.audit.LogRoute;

/**
 * References a private static final constant declared in the same class.
 */
public class LocalConstantReporter {

    private static final String LOCAL_LOG_DEST = "/var/log/acme/local-constant.log";

    @LogRoute(destination = LOCAL_LOG_DEST)
    public void reportSecurityEvent(String event) {
        // No target Java code is executed by the attribution tooling.
    }
}
