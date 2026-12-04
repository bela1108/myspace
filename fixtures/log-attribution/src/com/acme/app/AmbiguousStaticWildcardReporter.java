package com.acme.app;

import com.acme.policy.file.LogRoute;
import static com.acme.policy.file.LogDestinations.*;
import static com.acme.policy.audit.LogDestinations.*;

/**
 * Intentional import ambiguity: the bare name LOG_DEST is imported on demand
 * from both local packages, each declaring a same-named final value.
 * A real javac build would reject this reference; the offline checker must
 * report both candidate declarations instead of guessing.
 */
@LogRoute(destination = LOG_DEST)
public class AmbiguousStaticWildcardReporter {
}
