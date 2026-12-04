package com.acme.policy.audit;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Security log routing policy for the audit-bus package.
 *
 * Same simple annotation name as {@code com.acme.policy.file.LogRoute} but a
 * different fully-qualified declaration and a different destination family.
 */
@Target({ElementType.TYPE, ElementType.METHOD, ElementType.FIELD})
@Retention(RetentionPolicy.RUNTIME)
public @interface LogRoute {

    /** Log destination recorded by the security policy. */
    String destination() default LogDestinations.DEFAULT_SINK;
}
