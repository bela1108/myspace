package com.acme.policy.audit;

/**
 * Constant sources for the audit-bus policy package.
 *
 * The member name {@code LOG_DEST} is intentionally identical to the one in
 * {@link com.acme.policy.file.LogDestinations}, but its resolved value is a
 * Kafka topic endpoint.
 */
public final class LogDestinations {

    /** Leaf literal of the audit-package constant chain. */
    public static final String AUDIT_TOPIC = "kafka://audit-bus.acme.internal:9092/security-events";

    /** Intermediate constant in the chain. */
    public static final String DEFAULT_SINK = AUDIT_TOPIC;

    /** Same-named final value as the file package's LOG_DEST. */
    public static final String LOG_DEST = DEFAULT_SINK;

    private LogDestinations() {
    }
}
