#ifndef JNET_IO_H
#define JNET_IO_H

#include <stddef.h>
#include <stdint.h>

#include "jnet/completion.h"
#include "jnet/export.h"
#include "jnet/net.h"
#include "jnet/status.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct jnet_io jnet_io;

typedef struct jnet_io_ops {
    const char *name;
    jnet_status (*submit_read)(void *state, jnet_socket fd, uint8_t *buf,
                               size_t cap, uint64_t id, void *user);
    jnet_status (*submit_write)(void *state, jnet_socket fd,
                                const uint8_t *buf, size_t len,
                                uint64_t id, void *user);
    jnet_status (*submit_accept)(void *state, jnet_socket listener,
                                 jnet_socket *accepted,
                                 uint64_t id, void *user);
    jnet_status (*submit_connect)(void *state, jnet_socket fd,
                                  const char *ip, uint16_t port,
                                  uint64_t id, void *user);
    jnet_status (*poll)(void *state, jnet_completion *out, size_t max,
                        size_t *count, int timeout_ms);
    void (*destroy)(void *state);
} jnet_io_ops;

JNET_API jnet_status jnet_io_poll_create(jnet_io **out);
JNET_API jnet_status jnet_io_iocp_create(jnet_io **out);
JNET_API jnet_status jnet_io_uring_create(jnet_io **out);
JNET_API jnet_status jnet_io_create(const char *backend, jnet_io **out);
JNET_API const jnet_io_ops *jnet_io_get_ops(jnet_io *io);
JNET_API jnet_status jnet_io_submit_read(jnet_io *io, jnet_socket fd,
                                         uint8_t *buf, size_t cap,
                                         uint64_t id, void *user);
JNET_API jnet_status jnet_io_submit_write(jnet_io *io, jnet_socket fd,
                                          const uint8_t *buf, size_t len,
                                          uint64_t id, void *user);
JNET_API jnet_status jnet_io_submit_accept(jnet_io *io, jnet_socket listener,
                                           jnet_socket *accepted,
                                           uint64_t id, void *user);
JNET_API jnet_status jnet_io_submit_connect(jnet_io *io, jnet_socket fd,
                                            const char *ip, uint16_t port,
                                            uint64_t id, void *user);
JNET_API jnet_status jnet_io_poll(jnet_io *io, jnet_completion *out,
                                  size_t max, size_t *count, int timeout_ms);
JNET_API void jnet_io_destroy(jnet_io *io);

#ifdef __cplusplus
}
#endif

#endif /* JNET_IO_H */
