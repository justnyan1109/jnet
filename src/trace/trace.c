#include "jnet/trace.h"

#include <stdio.h>
#include <stdlib.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

static int trace_on = 0;

void jnet_trace_init(void)
{
    const char *env = getenv("JNET_RTRACE");

    trace_on = (env != NULL && env[0] == '1');
}

int jnet_trace_on(void)
{
    return trace_on;
}

uint64_t jnet_trace_now_ms(void)
{
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000);
#endif
}

void jnet_trace_at(uint64_t ms, const char *tag, const char *detail)
{
    fprintf(stderr, "[RTRACE] %llu %s %s\n", (unsigned long long)ms,
            tag != NULL ? tag : "-", detail != NULL ? detail : "");
    fflush(stderr);
}

void jnet_trace_id_at(uint64_t ms, const char *tag, const jnet_node_id *id)
{
    static const char hex[] = "0123456789abcdef";
    char text[JNET_NODE_ID_SIZE * 2u + 1u];
    size_t i;

    if (id == NULL) {
        jnet_trace_at(ms, tag, "-");
        return;
    }
    for (i = 0; i < JNET_NODE_ID_SIZE; ++i) {
        text[i * 2u] = hex[id->bytes[i] >> 4];
        text[i * 2u + 1u] = hex[id->bytes[i] & 0x0fu];
    }
    text[JNET_NODE_ID_SIZE * 2u] = '\0';
    jnet_trace_at(ms, tag, text);
}
