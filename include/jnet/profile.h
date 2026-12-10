#ifndef JNET_PROFILE_H
#define JNET_PROFILE_H

/*
 * Lightweight in-process profiler.
 *
 * Off by default (a single global flag, branch-predicted). When enabled with
 * JNET_PROFILE=1 it accumulates per-layer call counts, bytes and nanoseconds
 * so a run can show where time goes (TUN, E2E, crypto, route, link, netstack).
 */

#include <stdint.h>

#include "jnet/export.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum jnet_prof_id {
    JNET_PROF_TICK = 0,
    JNET_PROF_ROUTE_SEND,
    JNET_PROF_E2E_ENQUEUE,
    JNET_PROF_E2E_FLUSH,
    JNET_PROF_FRAG_SEND,
    JNET_PROF_SESSION_ENC,
    JNET_PROF_SESSION_DEC,
    JNET_PROF_LINK_ENC,
    JNET_PROF_LINK_DEC,
    JNET_PROF_ASSEMBLY,
    JNET_PROF_NETSTACK_IN,
    JNET_PROF_NETSTACK_OUT,
    JNET_PROF_NETSTACK_DROP,
    JNET_PROF_SOCKS_IO,
    JNET_PROF_SOCKS_DROP,
    JNET_PROF_TUN_IO,
    JNET_PROF_REACTOR,
    JNET_PROF_LOOP,
    JNET_PROF_COUNT
} jnet_prof_id;

/* Global switch; tools may set it directly after init. */
JNET_API extern int jnet_profile_flag;

JNET_API void jnet_profile_init(void);
JNET_API uint64_t jnet_profile_now_ns(void);
JNET_API void jnet_profile_add(int id, uint64_t calls, uint64_t bytes);
JNET_API void jnet_profile_time(int id, uint64_t ns);
/* Print a table to stderr. Safe to call periodically. */
JNET_API void jnet_profile_dump(const char *tag);
JNET_API void jnet_profile_reset(void);

#define JNET_PROF_ENABLED (jnet_profile_flag != 0)
#define JNET_PROF_T0() (jnet_profile_flag ? jnet_profile_now_ns() : 0)
#define JNET_PROF_ADD(id, n, b) \
    do { if (jnet_profile_flag) jnet_profile_add((id), (n), (b)); } while (0)
#define JNET_PROF_TIME(id, t0) \
    do { if ((t0) != 0) jnet_profile_time((id), jnet_profile_now_ns() - (t0)); } while (0)

#ifdef __cplusplus
}
#endif

#endif /* JNET_PROFILE_H */
