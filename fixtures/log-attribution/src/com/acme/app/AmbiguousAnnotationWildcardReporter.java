package com.acme.app;

import com.acme.policy.file.*;
import com.acme.policy.audit.*;

/**
 * Intentional annotation-name ambiguity: the simple name LogRoute is imported
 * via two wildcard package imports and denotes two different annotation types.
 * The parameter itself is a literal, so its value is still decidable while
 * the annotation attribution must list both declarations.
 */
@LogRoute(destination = "/var/log/acme/wildcard-annotation.log")
public class AmbiguousAnnotationWildcardReporter {
}
