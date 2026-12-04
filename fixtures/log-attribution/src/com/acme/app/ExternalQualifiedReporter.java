package com.acme.app;

import com.acme.policy.file.LogRoute;

/**
 * The destination constant is fully qualified but its package is not part of
 * the local fixture sources (a third-party observability library). The checker
 * must classify it as external_unresolved and keep the full symbol.
 */
@LogRoute(destination = com.thirdparty.observability.LogSinks.CLOUD_SECURITY)
public class ExternalQualifiedReporter {
}
