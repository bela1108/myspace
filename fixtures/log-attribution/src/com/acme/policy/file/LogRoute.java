package com.acme.policy.file;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Security log routing policy for the file-backed package.
 *
 * This annotation has the same simple name as
 * {@code com.acme.policy.audit.LogRoute}; the two annotation types live in
 * different packages and must be distinguished through imports.
 */
@Target({ElementType.TYPE, ElementType.METHOD, ElementType.FIELD})
@Retention(RetentionPolicy.RUNTIME)
public @interface LogRoute {

    /** Log destination recorded by the security policy. */
    String destination() default LogDestinations.DEFAULT_SINK;
}
