#include "jnet/profile.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

int jnet_profile_flag = 0;

typedef struct prof_slot {
    uint64_t calls;
    uint64_t bytes;
    uint64_t ns;
} prof_slot;

static prof_slot slots[JNET_PROF_COUNT];

static const char *const prof_names[JNET_PROF_COUNT] = {
    "tick",
    "route_send",
    "e2e_enqueue",
    "e2e_flush",
    "frag_send",
    "session_enc",
    "session_dec",
    "link_enc",
    "link_dec",
    "assembly",
    "netstack_in",
    "netstack_out",
    "netstack_drop",
    "socks_io",
    "socks_drop",
    "tun_io",
    "reactor_wait",
    "loop"
};

void jnet_profile_init(void)
{
    const char *env = getenv("JNET_PROFILE");

    jnet_profile_flag = (env != NULL && env[0] == '1');
}

uint64_t jnet_profile_now_ns(void)
{
#ifdef _WIN32
    static LARGE_INTEGER freq;
    LARGE_INTEGER now;

    if (freq.QuadPart == 0) {
        QueryPerformanceFrequency(&freq);
    }
    QueryPerformanceCounter(&now);
    if (freq.QuadPart == 0) {
        return 0;
    }
    return (uint64_t)((double)now.QuadPart * 1e9 / (double)freq.QuadPart);
#else
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
#endif
}

void jnet_profile_add(int id, uint64_t calls, uint64_t bytes)
{
    if (id < 0 || id >= JNET_PROF_COUNT) {
        return;
    }
    slots[id].calls += calls;
    slots[id].bytes += bytes;
}

void jnet_profile_time(int id, uint64_t ns)
{
    if (id < 0 || id >= JNET_PROF_COUNT) {
        return;
    }
    slots[id].ns += ns;
}

void jnet_profile_reset(void)
{
    memset(slots, 0, sizeof(slots));
}

void jnet_profile_dump(const char *tag)
{
    int i;
    uint64_t total_ns = 0;

    for (i = 0; i < JNET_PROF_COUNT; ++i) {
        total_ns += slots[i].ns;
    }
    fprintf(stderr,
            "=== jnet profile %s (total timed %.3f s) ===\n",
            tag != NULL ? tag : "", (double)total_ns / 1e9);
    fprintf(stderr, "%-14s %12s %14s %12s %10s\n",
            "layer", "calls", "bytes", "time_ms", "avg_us");
    for (i = 0; i < JNET_PROF_COUNT; ++i) {
        const prof_slot *p = &slots[i];
        double avg_us = p->calls != 0
                            ? (double)p->ns / 1000.0 / (double)p->calls
                            : 0.0;

        if (p->calls == 0 && p->ns == 0 && p->bytes == 0) {
            continue;
        }
        fprintf(stderr, "%-14s %12llu %14llu %12.3f %10.2f\n",
                prof_names[i],
                (unsigned long long)p->calls,
                (unsigned long long)p->bytes,
                (double)p->ns / 1e6,
                avg_us);
    }
    fflush(stderr);
}
