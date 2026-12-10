#ifndef JNET_REACTOR_H
#define JNET_REACTOR_H

#include <stdint.h>

#include "jnet/export.h"
#include "jnet/net.h"
#include "jnet/status.h"
#include "jnet/types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define JNET_REACTOR_READ  1
#define JNET_REACTOR_WRITE 2
#define JNET_REACTOR_ERROR 4

typedef struct jnet_reactor jnet_reactor;
typedef uint64_t jnet_reactor_handle;

typedef void (*jnet_reactor_cb)(void *ctx, jnet_reactor_handle handle,
                                int events);
typedef void (*jnet_reactor_timer_cb)(void *ctx, jnet_reactor_handle handle);

typedef struct jnet_reactor_config {
    uint32_t max_handles;
    uint32_t max_timers;
    const char *backend; /* NULL or "poll"; "iocp"/"io_uring" later */
} jnet_reactor_config;

JNET_API jnet_reactor_config jnet_reactor_config_default(void);
JNET_API jnet_status jnet_reactor_create(const jnet_reactor_config *config,
                                         jnet_reactor **out);
JNET_API void jnet_reactor_destroy(jnet_reactor *reactor);

JNET_API jnet_status jnet_reactor_add(jnet_reactor *reactor, jnet_socket socket,
                                      int events, jnet_reactor_cb cb, void *ctx,
                                      jnet_reactor_handle *handle);
JNET_API jnet_status jnet_reactor_update(jnet_reactor *reactor,
                                         jnet_reactor_handle handle, int events);
JNET_API jnet_status jnet_reactor_remove(jnet_reactor *reactor,
                                         jnet_reactor_handle handle);

JNET_API jnet_status jnet_reactor_add_timer(jnet_reactor *reactor,
                                            jnet_time_ms delay_ms,
                                            jnet_reactor_timer_cb cb, void *ctx,
                                            jnet_reactor_handle *handle);
JNET_API jnet_status jnet_reactor_cancel_timer(jnet_reactor *reactor,
                                               jnet_reactor_handle handle);

JNET_API jnet_status jnet_reactor_run_once(jnet_reactor *reactor,
                                           int timeout_ms);
JNET_API const char *jnet_reactor_backend_name(const jnet_reactor *reactor);

#ifdef __cplusplus
}
#endif

#endif /* JNET_REACTOR_H */
