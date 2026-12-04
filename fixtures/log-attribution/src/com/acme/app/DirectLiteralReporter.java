package com.acme.app;

import com.acme.policy.file.LogRoute;

/**
 * Some call sites write the destination directly as a literal constant.
 */
@LogRoute(destination = "/var/log/acme/direct-literal.log")
public class DirectLiteralReporter {
}
