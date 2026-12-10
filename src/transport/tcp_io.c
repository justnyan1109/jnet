#include "tcp_io_internal.h"

#include <stdlib.h>
#include <string.h>

#define JNET_TCP_IO_BATCH 32
#define JNET_TCP_IO_TICK_MS 1

typedef struct tcp_io_pending {
    jnet_tcp_io_ctx *ctx;
    jnet_tcp_io_op op;
    int own_buf;
} tcp_io_pending;

struct jnet_tcp_io_ctx {
    jnet_reactor *reactor;
    jnet_io *io;
    jnet_reactor_handle pump;
    void *object;
    jnet_tcp_io_complete_cb on_complete;
    jnet_tcp_io_rearm_cb on_rearm;
    int alive;
    unsigned refs; /* owner + pump + one per submitted operation */
    unsigned rearm;
};

static void tcp_io_unref(jnet_tcp_io_ctx *ctx)
{
    if (--ctx->refs == 0 && !ctx->alive) {
        free(ctx);
    }
}

static void tcp_io_pending_free(tcp_io_pending *p)
{
    if (p->own_buf) {
        free(p->op.buf);
    }
    tcp_io_unref(p->ctx);
    free(p);
}

/* One completion may destroy the owning TCP object, so keep the target
 * context alive across the callback just like the pump keeps itself alive. */
static void tcp_io_dispatch(const jnet_completion *c)
{
    tcp_io_pending *p = (tcp_io_pending *)c->user;
    jnet_tcp_io_ctx *target;

    if (p == NULL) {
        return;
    }
    target = p->ctx;
    if (target != NULL && target->alive && target->on_complete != NULL) {
        ++target->refs;
        target->on_complete(target->object, c, &p->op);
        tcp_io_unref(target);
    }
    tcp_io_pending_free(p);
}

jnet_status jnet_tcp_io_acquire(int use_readiness, jnet_io *configured,
                                int *completion, int *owned, jnet_io **out)
{
    const char *env;

    if (completion == NULL || owned == NULL || out == NULL) {
        return JNET_ERR_INVALID;
    }
    if (configured != NULL) {
        /* An explicitly supplied backend always selects completion. */
        *completion = 1;
        *owned = 0;
        *out = configured;
        return JNET_OK;
    }
    if (use_readiness > 0) {
        *completion = 0;
        *owned = 0;
        *out = NULL;
        return JNET_OK;
    }
    if (use_readiness == 0) {
        env = getenv("JNET_TCP_USE_READINESS");
        if (env != NULL && (strcmp(env, "1") == 0 || strcmp(env, "true") == 0 ||
                            strcmp(env, "yes") == 0)) {
            *completion = 0;
            *owned = 0;
            *out = NULL;
            return JNET_OK;
        }
    }
    /* use_readiness < 0 explicitly selects completion even when the
     * environment variable is set (used by the parity test). */
    {
        jnet_status status = jnet_io_poll_create(out);
        if (status != JNET_OK) {
            return status;
        }
    }
    *completion = 1;
    *owned = 1;
    return JNET_OK;
}

void jnet_tcp_io_release(jnet_io *io)
{
    jnet_completion completions[JNET_TCP_IO_BATCH];
    size_t count;
    size_t i;

    if (io == NULL) {
        return;
    }
    while (jnet_io_poll(io, completions, JNET_TCP_IO_BATCH, &count, 0)
           == JNET_OK) {
        for (i = 0; i < count; ++i) {
            tcp_io_dispatch(&completions[i]);
        }
    }
    jnet_io_destroy(io);
}

static void tcp_io_pump(void *arg, jnet_reactor_handle handle)
{
    jnet_tcp_io_ctx *ctx = (jnet_tcp_io_ctx *)arg;
    jnet_completion completions[JNET_TCP_IO_BATCH];
    size_t count = 0;
    size_t i;
    unsigned flags;

    (void)handle;
    if (ctx == NULL) {
        return;
    }
    /* Keep the context alive for the whole callback: a completion may
     * destroy the owning TCP object. */
    ++ctx->refs;
    if (ctx->alive) {
        if (jnet_io_poll(ctx->io, completions, JNET_TCP_IO_BATCH, &count, 0)
            == JNET_OK) {
            for (i = 0; i < count; ++i) {
                tcp_io_dispatch(&completions[i]);
            }
        }
    }
    if (!ctx->alive) {
        tcp_io_unref(ctx);
        return;
    }
    flags = ctx->rearm;
    ctx->rearm = 0;
    if (flags != 0 && ctx->on_rearm != NULL) {
        ctx->on_rearm(ctx->object, flags);
    }
    if (ctx->alive) {
        (void)jnet_reactor_add_timer(ctx->reactor, JNET_TCP_IO_TICK_MS,
                                     tcp_io_pump, ctx, &ctx->pump);
    }
    tcp_io_unref(ctx);
}

jnet_status jnet_tcp_io_ctx_create(jnet_reactor *reactor, jnet_io *io,
                                   void *object,
                                   jnet_tcp_io_complete_cb on_complete,
                                   jnet_tcp_io_rearm_cb on_rearm,
                                   jnet_tcp_io_ctx **out)
{
    jnet_tcp_io_ctx *ctx;

    if (reactor == NULL || io == NULL || out == NULL) {
        return JNET_ERR_INVALID;
    }
    ctx = (jnet_tcp_io_ctx *)calloc(1, sizeof(*ctx));
    if (ctx == NULL) {
        return JNET_ERR_NOMEM;
    }
    ctx->reactor = reactor;
    ctx->io = io;
    ctx->object = object;
    ctx->on_complete = on_complete;
    ctx->on_rearm = on_rearm;
    ctx->alive = 1;
    ctx->refs = 1;
    if (jnet_reactor_add_timer(reactor, JNET_TCP_IO_TICK_MS, tcp_io_pump,
                               ctx, &ctx->pump) != JNET_OK) {
        free(ctx);
        return JNET_ERR_FULL;
    }
    *out = ctx;
    return JNET_OK;
}

void jnet_tcp_io_ctx_destroy(jnet_tcp_io_ctx *ctx)
{
    if (ctx == NULL) {
        return;
    }
    ctx->alive = 0;
    if (ctx->pump != 0) {
        (void)jnet_reactor_cancel_timer(ctx->reactor, ctx->pump);
        ctx->pump = 0;
    }
    tcp_io_unref(ctx);
}

void jnet_tcp_io_request_rearm(jnet_tcp_io_ctx *ctx, unsigned flags)
{
    if (ctx != NULL && ctx->alive) {
        ctx->rearm |= flags;
    }
}

static tcp_io_pending *tcp_io_pending_new(jnet_tcp_io_ctx *ctx,
                                          jnet_completion_op type,
                                          size_t cap, void *user)
{
    tcp_io_pending *p;

    if (ctx == NULL || !ctx->alive) {
        return NULL;
    }
    p = (tcp_io_pending *)calloc(1, sizeof(*p));
    if (p == NULL) {
        return NULL;
    }
    if (type == JNET_COMPLETION_READ) {
        p->op.buf = (uint8_t *)malloc(cap);
        if (p->op.buf == NULL) {
            free(p);
            return NULL;
        }
        p->op.cap = cap;
        p->own_buf = 1;
    }
    p->ctx = ctx;
    p->op.type = type;
    p->op.user = user;
    p->op.accepted = JNET_SOCKET_INVALID;
    ++ctx->refs;
    return p;
}

static jnet_status tcp_io_submit(tcp_io_pending *p, jnet_status status)
{
    if (p == NULL) {
        return JNET_ERR_NOMEM;
    }
    if (status != JNET_OK) {
        tcp_io_pending_free(p);
    }
    return status;
}

jnet_status jnet_tcp_io_submit_read(jnet_tcp_io_ctx *ctx, jnet_socket fd,
                                    size_t cap, void *user)
{
    tcp_io_pending *p = tcp_io_pending_new(ctx, JNET_COMPLETION_READ, cap, user);

    if (p == NULL) {
        return JNET_ERR_NOMEM;
    }
    return tcp_io_submit(p, jnet_io_submit_read(ctx->io, fd, p->op.buf,
                                                p->op.cap, 0, p));
}

jnet_status jnet_tcp_io_submit_write(jnet_tcp_io_ctx *ctx, jnet_socket fd,
                                     const uint8_t *buf, size_t len,
                                     void *user)
{
    tcp_io_pending *p = tcp_io_pending_new(ctx, JNET_COMPLETION_WRITE, 0, user);

    if (p == NULL) {
        return JNET_ERR_NOMEM;
    }
    return tcp_io_submit(p, jnet_io_submit_write(ctx->io, fd, buf, len, 0, p));
}

jnet_status jnet_tcp_io_submit_accept(jnet_tcp_io_ctx *ctx,
                                      jnet_socket listener, void *user)
{
    tcp_io_pending *p = tcp_io_pending_new(ctx, JNET_COMPLETION_ACCEPT, 0, user);

    if (p == NULL) {
        return JNET_ERR_NOMEM;
    }
    return tcp_io_submit(p, jnet_io_submit_accept(ctx->io, listener,
                                                  &p->op.accepted, 0, p));
}

jnet_status jnet_tcp_io_submit_connect(jnet_tcp_io_ctx *ctx, jnet_socket fd,
                                       const char *ip, uint16_t port,
                                       void *user)
{
    tcp_io_pending *p = tcp_io_pending_new(ctx, JNET_COMPLETION_CONNECT, 0, user);

    if (p == NULL) {
        return JNET_ERR_NOMEM;
    }
    return tcp_io_submit(p, jnet_io_submit_connect(ctx->io, fd, ip, port, 0, p));
}
