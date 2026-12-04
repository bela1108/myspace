package com.acme.app;

import com.acme.policy.audit.LogRoute;

/**
 * Omits destination; the annotation default points at the audit package chain.
 */
@LogRoute
public class AnnotationDefaultAuditReporter {
}
