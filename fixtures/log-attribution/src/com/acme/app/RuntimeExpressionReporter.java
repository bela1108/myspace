package com.acme.app;

import com.acme.policy.file.LogRoute;

/**
 * The destination is read from a system property at runtime. The attribution
 * tool must not execute Java code; this parameter is reported as
 * unresolvable rather than inventing a value.
 */
@LogRoute(destination = System.getProperty("acme.log.destination",
        "/var/log/acme/runtime-fallback.log"))
public class RuntimeExpressionReporter {
}
