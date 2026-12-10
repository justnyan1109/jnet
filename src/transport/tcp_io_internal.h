#ifndef JNET_TCP_IO_INTERNAL_H
#define JNET_TCP_IO_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "jnet/completion.h"
#include "jnet/io.h"
#include "jnet/net.h"
#include "jnet/reactor.h"
#include "jnet/status.h"

/*
 * Internal completion-pump helper shared by tcp.c and tcp_client.c.
 *
 * Every TCP object on the completion path owns one context. The context
 * registers a short reactor timer which polls the jnet_io completion queue
 * and dispatches results back to the object. Results carry an opaque op
 * descriptor so buffers and accepted sockets stay alive until completion.
 *
 * When no backend is supplied the helper transparently creates a poll
 * jnet_io owned by the object; use_readiness=1 (or JNET_TCP_USE_READINESS=1)
 * restores the legacy readiness-reactor path instead.
 */
typedef struct jnet_tcp_io_ctx jnet_tcp_io_ctx;

typedef struct jnet_tcp_io_op {
    jnet_completion_op type;
    void *user;
    uint8_t *buf;       /* read buffer, owned by the pump */
    size_t cap;
    jnet_socket accepted;
} jnet_tcp_io_op;

typedef void (*jnet_tcp_io_complete_cb)(void *object,
                                        const jnet_completion *c,
                                        const jnet_tcp_io_op *op);
typedef void (*jnet_tcp_io_rearm_cb)(void *object, unsigned flags);

#define JNET_TCP_IO_REARM_READ   1u
#define JNET_TCP_IO_REARM_WRITE  2u
#define JNET_TCP_IO_REARM_ACCEPT 4u
#define JNET_TCP_IO_REARM_CONNECT 8u

/* Resolve the configured backend into an effective one. When configured is
 * NULL and the readiness path is not requested, a poll jnet_io is created and
 * returned as owned (the caller must release it with jnet_tcp_io_release).
 * use_readiness: 0 = env/default, 1 = readiness, -1 = completion. */
jnet_status jnet_tcp_io_acquire(int use_readiness, jnet_io *configured,
                                int *completion, int *owned, jnet_io **out);
/* Drain pending completions before destroying an owned backend so op
 * descriptors and read buffers are not leaked with the queue. */
void jnet_tcp_io_release(jnet_io *io);

jnet_status jnet_tcp_io_ctx_create(jnet_reactor *reactor, jnet_io *io,
                                   void *object,
                                   jnet_tcp_io_complete_cb on_complete,
                                   jnet_tcp_io_rearm_cb on_rearm,
                                   jnet_tcp_io_ctx **out);
/* Marks the context dead; memory is released when the last op completes. */
void jnet_tcp_io_ctx_destroy(jnet_tcp_io_ctx *ctx);
void jnet_tcp_io_request_rearm(jnet_tcp_io_ctx *ctx, unsigned flags);

jnet_status jnet_tcp_io_submit_read(jnet_tcp_io_ctx *ctx, jnet_socket fd,
                                    size_t cap, void *user);
jnet_status jnet_tcp_io_submit_write(jnet_tcp_io_ctx *ctx, jnet_socket fd,
                                     const uint8_t *buf, size_t len,
                                     void *user);
jnet_status jnet_tcp_io_submit_accept(jnet_tcp_io_ctx *ctx,
                                      jnet_socket listener, void *user);
jnet_status jnet_tcp_io_submit_connect(jnet_tcp_io_ctx *ctx, jnet_socket fd,
                                       const char *ip, uint16_t port,
                                       void *user);

#endif /* JNET_TCP_IO_INTERNAL_H */
