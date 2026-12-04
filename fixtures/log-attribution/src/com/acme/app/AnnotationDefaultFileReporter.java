package com.acme.app;

import com.acme.policy.file.LogRoute;

/**
 * Omits destination; the annotation default points at the file package chain.
 */
@LogRoute
public class AnnotationDefaultFileReporter {
}
