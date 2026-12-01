/*
 * Sample 3: unknown binding (未知绑定 -> 缺证).
 *
 * The audit_sink instance is supplied by the caller through a pointer
 * parameter, so its release field is not bound within this procedure. One
 * branch assigns the field from an opaque provider call whose target cannot
 * be resolved, and another branch merges a known binding with an unknown
 * provider binding. Exits through those targets must be reported as missing
 * evidence instead of a zero/one/multiple count. The direct free exit is
 * the provable contrast case.
 *
 * AUDIT_CLEANUP_CONTRACT: audit_sink.release is the cleanup entry that frees
 * the buffer bound to audit_sink.buf exactly once. The contract states what
 * the callback must do; it cannot prove which function the field points at.
 */
#include <stdlib.h>

struct audit_sink {
    void (*release)(void *buffer);
    void *buf;
};

typedef void (*audit_cleanup_fn)(void *buffer);

extern audit_cleanup_fn audit_cleanup_provider(int flavor);

static void audit_buf_release(void *buffer)
{
    free(buffer);
}

extern int audit_external_flag(void);

int audit_unknown_run(struct audit_sink *sink, int mode)
{
    char *audit_buffer = malloc(256);
    if (audit_buffer == NULL) {
        return -1;
    }

    sink->buf = audit_buffer;

    if (mode == 1) {
        sink->release(sink->buf);
        return 1;
    }

    if (mode == 2) {
        free(audit_buffer);
        return 2;
    }

    if (mode == 3) {
        sink->release = audit_cleanup_provider(7);
        sink->release(sink->buf);
        return 3;
    }

    if (mode == 4) {
        if (audit_external_flag()) {
            sink->release = audit_buf_release;
        } else {
            sink->release = audit_cleanup_provider(1);
        }
        sink->release(sink->buf);
        return 4;
    }

    sink->release(sink->buf);
    return 0;
}
