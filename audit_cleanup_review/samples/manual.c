/*
 * Sample 2: manual release with a retained manual teardown (人工释放).
 *
 * The interim refactor registered audit_sink.release for the temporary audit
 * buffer, but the legacy direct free(audit_buffer) calls were kept. One exit
 * releases through both paths (multiple cleanup), one exit keeps manual
 * release only (exactly one), one exit drops cleanup entirely (zero), and
 * the common exit performs delegated plus manual release (multiple).
 *
 * AUDIT_CLEANUP_CONTRACT: audit_sink.release is a cleanup entry that frees the
 * buffer bound to audit_sink.buf exactly once. Reaching both
 * free(audit_buffer) and audit_sink.release(...) on one exit releases the
 * same buffer twice.
 */
#include <stdlib.h>

struct audit_sink {
    void (*release)(void *buffer);
    void *buf;
};

static void audit_buf_release(void *buffer)
{
    free(buffer);
}

int audit_manual_run(int mode)
{
    char *audit_buffer = malloc(256);
    if (audit_buffer == NULL) {
        return -1;
    }

    struct audit_sink sink;
    sink.release = audit_buf_release;
    sink.buf = audit_buffer;

    if (mode == 1) {
        free(audit_buffer);
        sink.release(sink.buf);
        return 1;
    }

    if (mode == 2) {
        free(audit_buffer);
        return 2;
    }

    if (mode == 3) {
        return 3;
    }

    sink.release(sink.buf);
    free(audit_buffer);
    return 0;
}
