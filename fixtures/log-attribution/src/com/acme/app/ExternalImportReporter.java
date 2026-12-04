package com.acme.app;

import com.acme.policy.audit.LogRoute;
import com.thirdparty.observability.LogSinks;

/**
 * The qualifier LogSinks comes from an explicit single-type import that points
 * outside the indexed local sources.
 */
@LogRoute(destination = LogSinks.CLOUD_AUDIT)
public class ExternalImportReporter {
}
