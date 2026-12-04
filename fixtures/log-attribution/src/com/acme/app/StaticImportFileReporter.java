package com.acme.app;

import com.acme.policy.file.LogRoute;
import static com.acme.policy.file.LogDestinations.LOG_DEST;

/**
 * Bare LOG_DEST resolved through a single static import from the file package.
 */
@LogRoute(destination = LOG_DEST)
public class StaticImportFileReporter {
}
