package com.acme.policy.file;

/**
 * Constant sources for the file-backed policy package.
 *
 * The member name {@code LOG_DEST} is intentionally identical to the one in
 * {@link com.acme.policy.audit.LogDestinations}, but its resolved value is a
 * local file path.
 */
public final class LogDestinations {

    /** Leaf literal of the file-package constant chain. */
    public static final String FILE_LOG_PATH = "/var/log/acme/file-security.log";

    /** Intermediate constant in the chain. */
    public static final String DEFAULT_SINK = FILE_LOG_PATH;

    /** Same-named final value as the audit package's LOG_DEST. */
    public static final String LOG_DEST = DEFAULT_SINK;

    private LogDestinations() {
    }
}
