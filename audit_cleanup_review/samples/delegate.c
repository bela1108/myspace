/*
 * Sample 1: delegation (委托).
 *
 * The temporary audit buffer is owned by audit_delegate_run and is handed to
 * the cleanup callback registered in struct audit_sink. Inside the reviewed
 * procedure the callback field is bound to the concrete function
 * audit_buf_release by an explicit assignment, and the buffer is bound to
 * sink.buf. Every successful exit invokes the registered callback exactly
 * once; the allocation-failure exit owns no buffer.
 *
 * AUDIT_CLEANUP_CONTRACT: audit_sink.release is the single cleanup entry for
 * the buffer bound to audit_sink.buf. The registered function releases that
 * buffer exactly once (its body calls free). The owner must invoke release
 * exactly once on every exit after allocation succeeds.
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

int audit_delegate_run(int mode)
{
    char *audit_buffer = malloc(256);
    if (audit_buffer == NULL) {
        return -1;
    }

    struct audit_sink sink;
    sink.release = audit_buf_release;
    sink.buf = audit_buffer;

    if (mode == 1) {
        sink.release(sink.buf);
        return 1;
    }

    if (mode == 2) {
        sink.release(audit_buffer);
        return 2;
    }

    sink.release(sink.buf);
    return 0;
}
