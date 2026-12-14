#include "jnet/reactor.h"

#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
typedef WSAPOLLFD jnet_pollfd;
#define JNET_POLL_FD(s) ((SOCKET)(s))
#else
#ifdef JNET_ESP32
#include <sys/poll.h>
#include "esp_timer.h"
#else
#include <poll.h>
#include <time.h>
#endif
typedef struct pollfd jnet_pollfd;
#define JNET_POLL_FD(s) ((int)(s))
#endif

typedef struct reactor_entry {
    int used;
    jnet_socket socket;
    int events;
    jnet_reactor_cb cb;
    void *ctx;
    jnet_reactor_handle handle;
} reactor_entry;

typedef struct reactor_timer {
    int used;
    jnet_reactor_handle handle;
    jnet_time_ms deadline;
    jnet_reactor_timer_cb cb;
    void *ctx;
} reactor_timer;

struct jnet_reactor {
    jnet_reactor_config config;
    reactor_entry *entries;
    reactor_timer *timers;
    uint64_t next_handle;
};

static jnet_time_ms reactor_now_ms(void)
{
#ifdef _WIN32
    return (jnet_time_ms)GetTickCount64();
#elif defined(JNET_ESP32)
    return (jnet_time_ms)(esp_timer_get_time() / 1000);
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (jnet_time_ms)ts.tv_sec * 1000u + (jnet_time_ms)(ts.tv_nsec / 1000000);
#endif
}

static reactor_entry *reactor_find_entry(jnet_reactor *r,
                                         jnet_reactor_handle handle)
{
    uint32_t i;
    for (i = 0; i < r->config.max_handles; ++i) {
        if (r->entries[i].used && r->entries[i].handle == handle) {
            return &r->entries[i];
        }
    }
    return NULL;
}

jnet_reactor_config jnet_reactor_config_default(void)
{
    jnet_reactor_config c;
    c.max_handles = 64;
    c.max_timers = 64;
    c.backend = "poll";
    return c;
}

jnet_status jnet_reactor_create(const jnet_reactor_config *config,
                                jnet_reactor **out)
{
    jnet_reactor *r;
    jnet_reactor_config cfg;

    if (out == NULL) {
        return JNET_ERR_INVALID;
    }
    (void)jnet_net_init();
    cfg = config != NULL ? *config : jnet_reactor_config_default();
    if (cfg.backend != NULL && strcmp(cfg.backend, "poll") != 0) {
        return JNET_ERR_UNSUPPORTED;
    }
    if (cfg.max_handles == 0 || cfg.max_timers == 0) {
        return JNET_ERR_INVALID;
    }
    r = (jnet_reactor *)calloc(1, sizeof(*r));
    if (r == NULL) {
        return JNET_ERR_NOMEM;
    }
    r->entries = (reactor_entry *)calloc(cfg.max_handles, sizeof(*r->entries));
    r->timers = (reactor_timer *)calloc(cfg.max_timers, sizeof(*r->timers));
    if (r->entries == NULL || r->timers == NULL) {
        free(r->entries);
        free(r->timers);
        free(r);
        return JNET_ERR_NOMEM;
    }
    r->config = cfg;
    r->next_handle = 1;
    *out = r;
    return JNET_OK;
}

void jnet_reactor_destroy(jnet_reactor *reactor)
{
    if (reactor == NULL) {
        return;
    }
    free(reactor->entries);
    free(reactor->timers);
    free(reactor);
}

jnet_status jnet_reactor_add(jnet_reactor *reactor, jnet_socket socket_fd,
                             int events, jnet_reactor_cb cb, void *ctx,
                             jnet_reactor_handle *handle)
{
    uint32_t i;
    reactor_entry *slot = NULL;

    if (reactor == NULL || socket_fd == JNET_SOCKET_INVALID ||
        cb == NULL || handle == NULL) {
        return JNET_ERR_INVALID;
    }
    for (i = 0; i < reactor->config.max_handles; ++i) {
        if (!reactor->entries[i].used) {
            slot = &reactor->entries[i];
            break;
        }
    }
    if (slot == NULL) {
        return JNET_ERR_FULL;
    }
    slot->used = 1;
    slot->socket = socket_fd;
    slot->events = events;
    slot->cb = cb;
    slot->ctx = ctx;
    slot->handle = reactor->next_handle++;
    *handle = slot->handle;
    return JNET_OK;
}

jnet_status jnet_reactor_update(jnet_reactor *reactor,
                                jnet_reactor_handle handle, int events)
{
    reactor_entry *entry;
    if (reactor == NULL) {
        return JNET_ERR_INVALID;
    }
    entry = reactor_find_entry(reactor, handle);
    if (entry == NULL) {
        return JNET_ERR_NOT_FOUND;
    }
    entry->events = events;
    return JNET_OK;
}

jnet_status jnet_reactor_remove(jnet_reactor *reactor,
                                jnet_reactor_handle handle)
{
    reactor_entry *entry;
    if (reactor == NULL) {
        return JNET_ERR_INVALID;
    }
    entry = reactor_find_entry(reactor, handle);
    if (entry == NULL) {
        return JNET_ERR_NOT_FOUND;
    }
    entry->used = 0;
    return JNET_OK;
}

jnet_status jnet_reactor_add_timer(jnet_reactor *reactor, jnet_time_ms delay_ms,
                                   jnet_reactor_timer_cb cb, void *ctx,
                                   jnet_reactor_handle *handle)
{
    uint32_t i;
    reactor_timer *slot = NULL;

    if (reactor == NULL || cb == NULL || handle == NULL) {
        return JNET_ERR_INVALID;
    }
    for (i = 0; i < reactor->config.max_timers; ++i) {
        if (!reactor->timers[i].used) {
            slot = &reactor->timers[i];
            break;
        }
    }
    if (slot == NULL) {
        return JNET_ERR_FULL;
    }
    slot->used = 1;
    slot->handle = reactor->next_handle++;
    slot->deadline = reactor_now_ms() + delay_ms;
    slot->cb = cb;
    slot->ctx = ctx;
    *handle = slot->handle;
    return JNET_OK;
}

jnet_status jnet_reactor_cancel_timer(jnet_reactor *reactor,
                                      jnet_reactor_handle handle)
{
    uint32_t i;
    if (reactor == NULL) {
        return JNET_ERR_INVALID;
    }
    for (i = 0; i < reactor->config.max_timers; ++i) {
        if (reactor->timers[i].used && reactor->timers[i].handle == handle) {
            reactor->timers[i].used = 0;
            return JNET_OK;
        }
    }
    return JNET_ERR_NOT_FOUND;
}

jnet_status jnet_reactor_run_once(jnet_reactor *reactor, int timeout_ms)
{    jnet_pollfd *pfds;
    uint32_t *mapping;
    uint32_t count = 0;
    uint32_t i;
    jnet_time_ms now;
    jnet_time_ms earliest = 0;
    int wait_ms;

    if (reactor == NULL) {
        return JNET_ERR_INVALID;
    }
    pfds = (jnet_pollfd *)calloc(reactor->config.max_handles, sizeof(*pfds));
    mapping = (uint32_t *)calloc(reactor->config.max_handles, sizeof(*mapping));
    if (pfds == NULL || mapping == NULL) {
        free(pfds);
        free(mapping);
        return JNET_ERR_NOMEM;
    }

    now = reactor_now_ms();
    for (i = 0; i < reactor->config.max_handles; ++i) {
        if (!reactor->entries[i].used) {
            continue;
        }
        pfds[count].fd = JNET_POLL_FD(reactor->entries[i].socket);
        pfds[count].events = 0;
        if (reactor->entries[i].events & JNET_REACTOR_READ) {
            pfds[count].events |= POLLIN;
        }
        if (reactor->entries[i].events & JNET_REACTOR_WRITE) {
            pfds[count].events |= POLLOUT;
        }
        mapping[count] = i;
        ++count;
    }

    for (i = 0; i < reactor->config.max_timers; ++i) {
        if (reactor->timers[i].used &&
            (earliest == 0 || reactor->timers[i].deadline < earliest)) {
            earliest = reactor->timers[i].deadline;
        }
    }
    wait_ms = timeout_ms;
    if (earliest != 0) {
        jnet_time_ms delta = earliest > now ? earliest - now : 0;
        if (delta <= 0x7FFFFFFFu && (wait_ms < 0 || (int)delta < wait_ms)) {
            wait_ms = (int)delta;
        }
    }
    if (wait_ms < 0) {
        wait_ms = 0;
    }
    if (count == 0 && earliest == 0) {
        free(pfds);
        free(mapping);
        return JNET_OK;
    }
    if (count == 0) {
        /* Timer-only iteration (e.g. a completion pump): WSAPoll rejects
         * a zero descriptor set, so just wait for the timer deadline. */
#ifdef _WIN32
        Sleep((DWORD)wait_ms);
#else
        (void)poll(NULL, 0, wait_ms);
#endif
    } else {
#ifdef _WIN32
        if (WSAPoll(pfds, count, wait_ms) < 0) {
            free(pfds);
            free(mapping);
            return JNET_ERR_IO;
        }
#else
        if (poll(pfds, count, wait_ms) < 0) {
            free(pfds);
            free(mapping);
            return JNET_ERR_IO;
        }
#endif
    }

    for (i = 0; i < count; ++i) {
        int events = 0;
        reactor_entry *entry;
        if (pfds[i].revents == 0) {
            continue;
        }
        if (pfds[i].revents & (POLLERR | POLLHUP | POLLNVAL)) {
            events |= JNET_REACTOR_ERROR;
        }
        if (pfds[i].revents & (POLLIN | POLLRDNORM)) {
            events |= JNET_REACTOR_READ;
        }
        if (pfds[i].revents & (POLLOUT | POLLWRNORM)) {
            events |= JNET_REACTOR_WRITE;
        }
        entry = &reactor->entries[mapping[i]];
        if (entry->used && events != 0) {
            jnet_reactor_cb cb = entry->cb;
            void *ctx = entry->ctx;
            jnet_reactor_handle handle = entry->handle;
            cb(ctx, handle, events);
        }
    }

    now = reactor_now_ms();
    for (i = 0; i < reactor->config.max_timers; ++i) {
        reactor_timer *timer = &reactor->timers[i];
        if (timer->used && timer->deadline <= now) {
            jnet_reactor_timer_cb cb = timer->cb;
            void *ctx = timer->ctx;
            jnet_reactor_handle handle = timer->handle;
            timer->used = 0;
            cb(ctx, handle);
        }
    }

    free(pfds);
    free(mapping);
    return JNET_OK;
}

const char *jnet_reactor_backend_name(const jnet_reactor *reactor)
{
    (void)reactor;
    return "poll";
}
