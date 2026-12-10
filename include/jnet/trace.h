#ifndef JNET_TRACE_H
#define JNET_TRACE_H

/*
 * Event trace for multi-hop debugging. Off by default; enable with
 * JNET_RTRACE=1. Events carry an absolute monotonic millisecond timestamp so
 * logs from several processes/nodes can be merged into one timeline.
 *
 * Output goes to stderr as: "[RTRACE] <ms> <tag> <detail>".
 */

#include <stdint.h>

#include "jnet/export.h"
#include "jnet/types.h"

#ifdef __cplusplus
extern "C" {
#endif

JNET_API void jnet_trace_init(void);
JNET_API int jnet_trace_on(void);
JNET_API uint64_t jnet_trace_now_ms(void);
JNET_API void jnet_trace_at(uint64_t ms, const char *tag, const char *detail);
JNET_API void jnet_trace_id_at(uint64_t ms, const char *tag,
                               const jnet_node_id *id);

#define JNET_TRACE_AT(ms, tag, detail)                                        \
    do {                                                                      \
        if (jnet_trace_on()) {                                                \
            jnet_trace_at((ms), (tag), (detail));                             \
        }                                                                     \
    } while (0)

#define JNET_TRACE_ID_AT(ms, tag, id)                                         \
    do {                                                                      \
        if (jnet_trace_on()) {                                                \
            jnet_trace_id_at((ms), (tag), (id));                              \
        }                                                                     \
    } while (0)

#ifdef __cplusplus
}
#endif

#endif /* JNET_TRACE_H */
