#include "jnet/tcp.h"

#include <stdlib.h>
#include <string.h>

#include "jnet/link.h"
#include "jnet/stream.h"
#include "jnet/wire.h"

#include "tcp_io_internal.h"

#ifdef JNET_MCU
/* 64 KiB on the stack and in every stream buffer is too much for an MCU.
 * Link frames are 2 KiB there, so a 4 KiB read cap is plenty. */
#define TCP_IO_READ_CAP 4096
#else
#define TCP_IO_READ_CAP 65536
#endif
/* Retransmit an unanswered REKEY_INIT without waiting a full rekey interval. */
#define TCP_REKEY_RETRY_MS 1000u

struct jnet_tcp_listener {
    jnet_reactor *reactor;
    jnet_io *io;
    jnet_tcp_io_ctx *io_ctx;
    int completion;
    int owns_io;
    jnet_socket socket;
    jnet_reactor_handle handle;
    jnet_tcp_accept_cb cb;
    void *ctx;
};

#define TCP_MAX_STREAM_CAPACITY (1024u * 1024u)
#define TCP_MAX_OUTPUT_CAPACITY (1024u * 1024u)

struct jnet_tcp_conn {
    jnet_reactor *reactor;
    jnet_io *io;
    jnet_tcp_io_ctx *io_ctx;
    int completion;
    int owns_io;
    jnet_socket socket;
    jnet_reactor_handle handle;
    jnet_reactor_handle idle_timer;
    jnet_time_ms idle_timeout_ms;
    jnet_reactor_handle handshake_timer;
    jnet_time_ms handshake_timeout_ms;
    jnet_reactor_handle rekey_timer;
    jnet_time_ms rekey_interval_ms;
    int rekey_inflight;
    int initiator;
    jnet_link *link;
    jnet_stream stream;
    uint8_t *out;
    size_t out_cap;
    size_t out_len;
    size_t out_off;
    jnet_tcp_msg_cb on_message;
    jnet_tcp_state_cb on_state;
    jnet_tcp_close_cb on_close;
    void *ctx;
    int established;
    int write_inflight;
};

static void tcp_conn_arm_idle(jnet_tcp_conn *conn);
static void tcp_conn_disarm_idle(jnet_tcp_conn *conn);
static void tcp_conn_arm_handshake(jnet_tcp_conn *conn);
static void tcp_conn_disarm_handshake(jnet_tcp_conn *conn);
static void tcp_conn_arm_rekey(jnet_tcp_conn *conn);
static void tcp_conn_arm_rekey_retry(jnet_tcp_conn *conn);
static void tcp_conn_disarm_rekey(jnet_tcp_conn *conn);
static jnet_status tcp_conn_io_start_write(jnet_tcp_conn *conn);

static void tcp_conn_update_events(jnet_tcp_conn *conn)
{
    int events = JNET_REACTOR_READ;
    if (conn->out_off < conn->out_len) {
        events |= JNET_REACTOR_WRITE;
    }
    (void)jnet_reactor_update(conn->reactor, conn->handle, events);
}

static jnet_status tcp_conn_flush(jnet_tcp_conn *conn)
{
    while (conn->out_off < conn->out_len) {
        size_t written = 0;
        jnet_status status = jnet_socket_write(conn->socket,
                                               conn->out + conn->out_off,
                                               conn->out_len - conn->out_off,
                                               &written);
        if (status == JNET_ERR_AGAIN) {
            break;
        }
        if (status != JNET_OK || written == 0) {
            return JNET_ERR_IO;
        }
        conn->out_off += written;
    }
    if (conn->out_off == conn->out_len) {
        conn->out_off = 0;
        conn->out_len = 0;
    }
    tcp_conn_update_events(conn);
    return JNET_OK;
}

static jnet_status tcp_conn_enqueue(jnet_tcp_conn *conn, const uint8_t *data,
                                    size_t len)
{
    if (conn->out_len > conn->out_cap || len > conn->out_cap - conn->out_len) {
        return JNET_ERR_LIMIT;
    }
    if (len != 0) {
        memcpy(conn->out + conn->out_len, data, len);
    }
    conn->out_len += len;
    if (conn->io != NULL) {
        return tcp_conn_io_start_write(conn);
    }
    tcp_conn_update_events(conn);
    return tcp_conn_flush(conn);
}

static void tcp_conn_mark_established(jnet_tcp_conn *conn)
{
    if (!conn->established &&
        jnet_link_get_state(conn->link) == JNET_LINK_ESTABLISHED) {
        conn->established = 1;
        tcp_conn_disarm_handshake(conn);
        tcp_conn_arm_rekey(conn);
        tcp_conn_arm_idle(conn);
        if (conn->on_state != NULL) {
            conn->on_state(conn->ctx, jnet_link_peer_id(conn->link), 1);
        }
    }
}

static jnet_status tcp_conn_process_frames(jnet_tcp_conn *conn)
{
    for (;;) {
        const uint8_t *frame;
        size_t frame_len;
        jnet_status status = jnet_stream_next(&conn->stream, &frame, &frame_len);
        if (status == JNET_ERR_AGAIN) {
            return JNET_OK;
        }
        if (status != JNET_OK) {
            return status;
        }
        if (conn->established) {
            uint8_t plaintext[JNET_LINK_MAX_PAYLOAD];
            size_t plaintext_len = sizeof(plaintext);
            status = jnet_link_open(conn->link, frame, frame_len,
                                    plaintext, &plaintext_len);
            if (status == JNET_OK) {
                uint8_t control[JNET_LINK_MAX_FRAME];
                size_t control_len = sizeof(control);

                if (jnet_link_take_control(conn->link, control,
                                           &control_len) == JNET_OK &&
                    control_len != 0) {
                    status = tcp_conn_enqueue(conn, control, control_len);
                }
            }
            if (status == JNET_OK && plaintext_len != 0 &&
                conn->on_message != NULL) {
                conn->on_message(conn->ctx, jnet_link_peer_id(conn->link),
                                 plaintext, plaintext_len);
            }
        } else {
            uint8_t reply[JNET_LINK_MAX_HANDSHAKE];
            size_t reply_len = sizeof(reply);
            status = jnet_link_receive(conn->link, frame, frame_len,
                                       reply, &reply_len);
            if (status == JNET_OK && reply_len != 0) {
                status = tcp_conn_enqueue(conn, reply, reply_len);
            }
            if (status == JNET_OK) {
                tcp_conn_mark_established(conn);
            }
        }
        if (status != JNET_OK) {
            return status;
        }
        tcp_conn_arm_idle(conn);
        (void)jnet_stream_consume(&conn->stream, frame_len);
    }
}

static void tcp_conn_fail(jnet_tcp_conn *conn, int error);

static void tcp_conn_disarm_idle(jnet_tcp_conn *conn)
{
    if (conn->idle_timer != 0) {
        (void)jnet_reactor_cancel_timer(conn->reactor, conn->idle_timer);
        conn->idle_timer = 0;
    }
}

static void tcp_conn_idle_event(void *ctx, jnet_reactor_handle handle)
{
    jnet_tcp_conn *conn = (jnet_tcp_conn *)ctx;
    (void)handle;
    conn->idle_timer = 0;
    tcp_conn_fail(conn, JNET_ERR_TIMEOUT);
}

static void tcp_conn_arm_idle(jnet_tcp_conn *conn)
{
    if (conn->idle_timeout_ms == 0) {
        return;
    }
    tcp_conn_disarm_idle(conn);
    (void)jnet_reactor_add_timer(conn->reactor, conn->idle_timeout_ms,
                                 tcp_conn_idle_event, conn, &conn->idle_timer);
}

static void tcp_conn_disarm_handshake(jnet_tcp_conn *conn)
{
    if (conn->handshake_timer != 0) {
        (void)jnet_reactor_cancel_timer(conn->reactor, conn->handshake_timer);
        conn->handshake_timer = 0;
    }
}

static void tcp_conn_handshake_event(void *ctx, jnet_reactor_handle handle)
{
    jnet_tcp_conn *conn = (jnet_tcp_conn *)ctx;
    (void)handle;
    conn->handshake_timer = 0;
    if (!conn->established) {
        tcp_conn_fail(conn, JNET_ERR_TIMEOUT);
    }
}

static void tcp_conn_arm_handshake(jnet_tcp_conn *conn)
{
    if (conn->handshake_timeout_ms == 0) {
        return;
    }
    tcp_conn_disarm_handshake(conn);
    (void)jnet_reactor_add_timer(conn->reactor, conn->handshake_timeout_ms,
                                 tcp_conn_handshake_event, conn,
                                 &conn->handshake_timer);
}

static void tcp_conn_disarm_rekey(jnet_tcp_conn *conn)
{
    if (conn->rekey_timer != 0) {
        (void)jnet_reactor_cancel_timer(conn->reactor, conn->rekey_timer);
        conn->rekey_timer = 0;
    }
}

static void tcp_conn_rekey_event(void *ctx, jnet_reactor_handle handle)
{
    jnet_tcp_conn *conn = (jnet_tcp_conn *)ctx;
    uint8_t frame[JNET_LINK_MAX_FRAME];
    size_t frame_len = sizeof(frame);
    jnet_status status;

    (void)handle;
    conn->rekey_timer = 0;
    if (!conn->established || !conn->initiator) {
        return;
    }
    /*
     * The previous INIT was answered (the link cleared its pending flag)
     * between retries: do not immediately start another rekey, go back to
     * the normal interval.
     */
    if (conn->rekey_inflight && !jnet_link_rekey_pending(conn->link)) {
        conn->rekey_inflight = 0;
        tcp_conn_arm_rekey(conn);
        return;
    }
    status = jnet_link_rekey_start(conn->link, frame, &frame_len);
    if (status == JNET_OK) {
        if (tcp_conn_enqueue(conn, frame, frame_len) != JNET_OK) {
            tcp_conn_fail(conn, JNET_ERR_IO);
            return;
        }
        tcp_conn_flush(conn);
    } else if (status != JNET_ERR_AGAIN) {
        return;
    }
    conn->rekey_inflight = jnet_link_rekey_pending(conn->link);
    if (conn->rekey_inflight) {
        tcp_conn_arm_rekey_retry(conn);
    } else {
        tcp_conn_arm_rekey(conn);
    }
}

static void tcp_conn_arm_rekey_retry(jnet_tcp_conn *conn)
{
    if (!conn->initiator) {
        return;
    }
    tcp_conn_disarm_rekey(conn);
    (void)jnet_reactor_add_timer(conn->reactor, TCP_REKEY_RETRY_MS,
                                 tcp_conn_rekey_event, conn,
                                 &conn->rekey_timer);
}

static void tcp_conn_arm_rekey(jnet_tcp_conn *conn)
{
    if (conn->rekey_interval_ms == 0 || !conn->initiator) {
        return;
    }
    tcp_conn_disarm_rekey(conn);
    (void)jnet_reactor_add_timer(conn->reactor, conn->rekey_interval_ms,
                                 tcp_conn_rekey_event, conn,
                                 &conn->rekey_timer);
}

static void tcp_conn_fail(jnet_tcp_conn *conn, int error)
{
    if (conn->on_close != NULL) {
        conn->on_close(conn->ctx, jnet_link_peer_id(conn->link), error);
    }
    jnet_tcp_conn_destroy(conn);
}

static void tcp_conn_read(jnet_tcp_conn *conn)
{
    /* The readiness path is used by the POSIX tools. A 4 KB buffer here
     * made every 64 KB overlay frame take 16 recv syscalls; use the same
     * cap as the completion backend instead. */
    uint8_t buf[TCP_IO_READ_CAP];
    for (;;) {
        size_t len = 0;
        jnet_status status = jnet_socket_read(conn->socket, buf, sizeof(buf), &len);
        if (status == JNET_ERR_AGAIN) {
            break;
        }
        if (status != JNET_OK || len == 0) {
            tcp_conn_fail(conn, JNET_ERR_IO);
            return;
        }
        if (jnet_stream_append(&conn->stream, buf, len) != JNET_OK) {
            tcp_conn_fail(conn, JNET_ERR_LIMIT);
            return;
        }
        if (tcp_conn_process_frames(conn) != JNET_OK) {
            tcp_conn_fail(conn, JNET_ERR_PROTOCOL);
            return;
        }
    }
}

static void tcp_conn_event(void *ctx, jnet_reactor_handle handle, int events)
{
    jnet_tcp_conn *conn = (jnet_tcp_conn *)ctx;
    (void)handle;
    if (events & JNET_REACTOR_ERROR) {
        tcp_conn_fail(conn, JNET_ERR_IO);
        return;
    }
    if (events & JNET_REACTOR_WRITE) {
        if (tcp_conn_flush(conn) != JNET_OK) {
            tcp_conn_fail(conn, JNET_ERR_IO);
            return;
        }
    }
    if (events & JNET_REACTOR_READ) {
        tcp_conn_read(conn);
    }
}

static void tcp_conn_io_start_read(jnet_tcp_conn *conn)
{
    jnet_status status = jnet_tcp_io_submit_read(conn->io_ctx, conn->socket,
                                                 TCP_IO_READ_CAP, conn);
    if (status != JNET_OK) {
        jnet_tcp_io_request_rearm(conn->io_ctx, JNET_TCP_IO_REARM_READ);
    }
}

static jnet_status tcp_conn_io_start_write(jnet_tcp_conn *conn)
{
    if (conn->write_inflight || conn->out_off >= conn->out_len) {
        return JNET_OK;
    }
    conn->write_inflight = 1;
    if (jnet_tcp_io_submit_write(conn->io_ctx, conn->socket,
                                 conn->out + conn->out_off,
                                 conn->out_len - conn->out_off,
                                 conn) != JNET_OK) {
        conn->write_inflight = 0;
        jnet_tcp_io_request_rearm(conn->io_ctx, JNET_TCP_IO_REARM_WRITE);
    }
    return JNET_OK;
}

static void tcp_conn_io_complete(void *object, const jnet_completion *c,
                                 const jnet_tcp_io_op *op)
{
    jnet_tcp_conn *conn = (jnet_tcp_conn *)object;

    if (c->op == JNET_COMPLETION_READ) {
        if (c->status == JNET_OK && c->bytes != 0) {
            if (jnet_stream_append(&conn->stream, op->buf, c->bytes) != JNET_OK) {
                tcp_conn_fail(conn, JNET_ERR_LIMIT);
                return;
            }
            if (tcp_conn_process_frames(conn) != JNET_OK) {
                tcp_conn_fail(conn, JNET_ERR_PROTOCOL);
                return;
            }
        } else if (c->status != JNET_ERR_AGAIN) {
            tcp_conn_fail(conn, JNET_ERR_IO);
            return;
        }
        jnet_tcp_io_request_rearm(conn->io_ctx, JNET_TCP_IO_REARM_READ);
    } else if (c->op == JNET_COMPLETION_WRITE) {
        conn->write_inflight = 0;
        if (c->status == JNET_OK && c->bytes != 0) {
            conn->out_off += c->bytes;
            if (conn->out_off >= conn->out_len) {
                conn->out_off = 0;
                conn->out_len = 0;
            }
            if (conn->out_off < conn->out_len) {
                jnet_tcp_io_request_rearm(conn->io_ctx,
                                          JNET_TCP_IO_REARM_WRITE);
            }
        } else if (c->status == JNET_ERR_AGAIN) {
            jnet_tcp_io_request_rearm(conn->io_ctx, JNET_TCP_IO_REARM_WRITE);
        } else {
            tcp_conn_fail(conn, JNET_ERR_IO);
        }
    }
}

static void tcp_conn_io_rearm(void *object, unsigned flags)
{
    jnet_tcp_conn *conn = (jnet_tcp_conn *)object;

    if (flags & JNET_TCP_IO_REARM_READ) {
        tcp_conn_io_start_read(conn);
    }
    if (flags & JNET_TCP_IO_REARM_WRITE) {
        tcp_conn_io_start_write(conn);
    }
}

static void tcp_listener_event(void *ctx, jnet_reactor_handle handle, int events)
{
    jnet_tcp_listener *listener = (jnet_tcp_listener *)ctx;
    (void)handle;
    if (events & JNET_REACTOR_ERROR) {
        return;
    }
    for (;;) {
        jnet_socket accepted = JNET_SOCKET_INVALID;
        if (jnet_socket_accept(listener->socket, &accepted) != JNET_OK) {
            break;
        }
        if (jnet_socket_set_nonblock(accepted, 1) != JNET_OK) {
            jnet_socket_close(accepted);
            continue;
        }
        listener->cb(listener->ctx, accepted);
    }
}

static void tcp_listener_io_start_accept(jnet_tcp_listener *listener)
{
    if (jnet_tcp_io_submit_accept(listener->io_ctx, listener->socket,
                                  listener) != JNET_OK) {
        jnet_tcp_io_request_rearm(listener->io_ctx,
                                  JNET_TCP_IO_REARM_ACCEPT);
    }
}

static void tcp_listener_io_complete(void *object, const jnet_completion *c,
                                     const jnet_tcp_io_op *op)
{
    jnet_tcp_listener *listener = (jnet_tcp_listener *)object;

    if (c->op != JNET_COMPLETION_ACCEPT) {
        return;
    }
    if (c->status == JNET_OK && op->accepted != JNET_SOCKET_INVALID) {
        if (jnet_socket_set_nonblock(op->accepted, 1) != JNET_OK) {
            jnet_socket_close(op->accepted);
        } else {
            listener->cb(listener->ctx, op->accepted);
        }
    }
    /* poll backend reports AGAIN when no peer is pending; re-arm either way
     * so the listener keeps accepting. Re-arming is deferred to the next
     * pump tick to avoid a tight loop on that backend. */
    jnet_tcp_io_request_rearm(listener->io_ctx, JNET_TCP_IO_REARM_ACCEPT);
}

static void tcp_listener_io_rearm(void *object, unsigned flags)
{
    jnet_tcp_listener *listener = (jnet_tcp_listener *)object;

    if (flags & JNET_TCP_IO_REARM_ACCEPT) {
        tcp_listener_io_start_accept(listener);
    }
}

jnet_status jnet_tcp_listen(jnet_reactor *reactor, uint16_t port,
                            jnet_tcp_accept_cb cb, void *ctx,
                            jnet_tcp_listener **out, uint16_t *bound_port)
{
    jnet_tcp_listener_config config;

    /* The simple wrapper keeps the default path: an owned poll backend
     * drives accept completions. Pass a config with use_readiness=1 to
     * select the legacy readiness reactor instead. */
    memset(&config, 0, sizeof(config));
    config.reactor = reactor;
    config.port = port;
    config.backlog = 16;
    config.on_accept = cb;
    config.ctx = ctx;
    return jnet_tcp_listen_config(&config, out, bound_port);
}

static void tcp_listener_free(jnet_tcp_listener *listener)
{
    jnet_tcp_io_ctx_destroy(listener->io_ctx);
    if (listener->owns_io) {
        jnet_tcp_io_release(listener->io);
    }
    jnet_socket_close(listener->socket);
    free(listener);
}

jnet_status jnet_tcp_listen_config(const jnet_tcp_listener_config *config,
                                   jnet_tcp_listener **out,
                                   uint16_t *bound_port)
{
    jnet_tcp_listener *listener;
    jnet_status status;

    if (config == NULL || config->reactor == NULL ||
        config->on_accept == NULL || out == NULL) {
        return JNET_ERR_INVALID;
    }
    listener = (jnet_tcp_listener *)calloc(1, sizeof(*listener));
    if (listener == NULL) {
        return JNET_ERR_NOMEM;
    }
    listener->reactor = config->reactor;
    listener->cb = config->on_accept;
    listener->ctx = config->ctx;
    status = jnet_tcp_io_acquire(config->use_readiness, config->io,
                                 &listener->completion, &listener->owns_io,
                                 &listener->io);
    if (status != JNET_OK) {
        free(listener);
        return status;
    }
    listener->socket = jnet_socket_create_tcp();
    if (listener->socket == JNET_SOCKET_INVALID) {
        tcp_listener_free(listener);
        return JNET_ERR_IO;
    }
    if ((config->bind_any
             ? jnet_socket_bind_any(listener->socket, config->port, bound_port)
             : jnet_socket_bind_loopback(listener->socket, config->port,
                                         bound_port)) != JNET_OK ||
        jnet_socket_listen(listener->socket, config->backlog != 0
                                                 ? config->backlog
                                                 : 16) != JNET_OK ||
        jnet_socket_set_nonblock(listener->socket, 1) != JNET_OK) {
        tcp_listener_free(listener);
        return JNET_ERR_IO;
    }
    if (listener->completion) {
        status = jnet_tcp_io_ctx_create(listener->reactor, listener->io,
                                        listener, tcp_listener_io_complete,
                                        tcp_listener_io_rearm,
                                        &listener->io_ctx);
        if (status != JNET_OK) {
            tcp_listener_free(listener);
            return status;
        }
        tcp_listener_io_start_accept(listener);
    } else {
        status = jnet_reactor_add(listener->reactor, listener->socket,
                                  JNET_REACTOR_READ, tcp_listener_event,
                                  listener, &listener->handle);
        if (status != JNET_OK) {
            tcp_listener_free(listener);
            return status;
        }
    }
    *out = listener;
    return JNET_OK;
}

void jnet_tcp_listener_destroy(jnet_tcp_listener *listener)
{
    if (listener == NULL) {
        return;
    }
    if (listener->handle != 0) {
        (void)jnet_reactor_remove(listener->reactor, listener->handle);
    }
    tcp_listener_free(listener);
}

static void tcp_conn_free(jnet_tcp_conn *conn)
{
    jnet_tcp_io_ctx_destroy(conn->io_ctx);
    if (conn->owns_io) {
        jnet_tcp_io_release(conn->io);
    }
    jnet_socket_close(conn->socket);
    jnet_link_destroy(conn->link);
    jnet_stream_free(&conn->stream);
    free(conn->out);
    free(conn);
}

jnet_status jnet_tcp_conn_create(const jnet_tcp_conn_config *config,
                                 jnet_socket socket_fd, jnet_tcp_conn **out)
{
    jnet_link_config lc;
    jnet_tcp_conn *conn;
    uint8_t hello[JNET_LINK_MAX_HANDSHAKE];
    size_t hello_len = sizeof(hello);
    jnet_status status;

    if (config == NULL || config->reactor == NULL || config->identity == NULL ||
        socket_fd == JNET_SOCKET_INVALID || out == NULL) {
        return JNET_ERR_INVALID;
    }
    if (config->stream_capacity > TCP_MAX_STREAM_CAPACITY ||
        config->output_capacity > TCP_MAX_OUTPUT_CAPACITY) {
        return JNET_ERR_LIMIT;
    }
    conn = (jnet_tcp_conn *)calloc(1, sizeof(*conn));
    if (conn == NULL) {
        return JNET_ERR_NOMEM;
    }
    conn->reactor = config->reactor;
    conn->socket = socket_fd;
    conn->on_message = config->on_message;
    conn->on_state = config->on_state;
    conn->on_close = config->on_close;
    conn->ctx = config->ctx;
    conn->idle_timeout_ms = config->idle_timeout_ms;
    conn->handshake_timeout_ms = config->handshake_timeout_ms != 0
                                     ? config->handshake_timeout_ms
                                     : 10000u;
    conn->rekey_interval_ms = config->rekey_interval_ms;
    conn->initiator = config->initiator ? 1 : 0;
    conn->out_cap = config->output_capacity != 0
                        ? config->output_capacity
                        : (size_t)JNET_LINK_MAX_FRAME * 2u;
    status = jnet_tcp_io_acquire(config->use_readiness, config->io,
                                 &conn->completion, &conn->owns_io,
                                 &conn->io);
    if (status != JNET_OK) {
        free(conn);
        return status;
    }
    conn->out = (uint8_t *)malloc(conn->out_cap);
    if (conn->out == NULL) {
        conn->socket = JNET_SOCKET_INVALID;
        tcp_conn_free(conn);
        return JNET_ERR_NOMEM;
    }
    if (jnet_stream_init(&conn->stream, config->stream_capacity != 0
                                           ? config->stream_capacity
                                           : (size_t)TCP_IO_READ_CAP +
                                                 2u * JNET_LINK_MAX_FRAME) !=
        JNET_OK) {
        conn->socket = JNET_SOCKET_INVALID;
        tcp_conn_free(conn);
        return JNET_ERR_NOMEM;
    }
    lc = jnet_link_config_default(config->identity, config->initiator);
    if (config->kem_alg != JNET_ALG_NONE) {
        lc.kem_alg = config->kem_alg;
    }
    if (config->aead_alg != JNET_ALG_NONE) {
        lc.aead_alg = config->aead_alg;
    }
    if (config->hash_alg != JNET_ALG_NONE) {
        lc.hash_alg = config->hash_alg;
    }
    if (config->kdf_alg != JNET_ALG_NONE) {
        lc.kdf_alg = config->kdf_alg;
    }
    status = jnet_link_create(&lc, &conn->link);
    if (status != JNET_OK) {
        conn->socket = JNET_SOCKET_INVALID;
        tcp_conn_free(conn);
        return status;
    }
    if (conn->completion) {
        status = jnet_tcp_io_ctx_create(conn->reactor, conn->io, conn,
                                        tcp_conn_io_complete,
                                        tcp_conn_io_rearm, &conn->io_ctx);
        if (status != JNET_OK) {
            conn->socket = JNET_SOCKET_INVALID;
            tcp_conn_free(conn);
            return status;
        }
    }
    if (config->initiator) {
        status = jnet_link_start(conn->link, hello, &hello_len);
        if (status != JNET_OK) {
            conn->socket = JNET_SOCKET_INVALID;
            tcp_conn_free(conn);
            return status;
        }
        status = tcp_conn_enqueue(conn, hello, hello_len);
        if (status != JNET_OK) {
            conn->socket = JNET_SOCKET_INVALID;
            tcp_conn_free(conn);
            return status;
        }
    }
    if (conn->completion) {
        tcp_conn_io_start_read(conn);
    } else {
        status = jnet_reactor_add(conn->reactor, conn->socket, JNET_REACTOR_READ,
                                  tcp_conn_event, conn, &conn->handle);
        if (status != JNET_OK) {
            conn->socket = JNET_SOCKET_INVALID;
            tcp_conn_free(conn);
            return status;
        }
        tcp_conn_update_events(conn);
    }
    tcp_conn_arm_handshake(conn);
    *out = conn;
    return JNET_OK;
}

void jnet_tcp_conn_destroy(jnet_tcp_conn *conn)
{
    if (conn == NULL) {
        return;
    }
    if (conn->handle != 0) {
        (void)jnet_reactor_remove(conn->reactor, conn->handle);
    }
    tcp_conn_disarm_idle(conn);
    tcp_conn_disarm_handshake(conn);
    tcp_conn_disarm_rekey(conn);
    tcp_conn_free(conn);
}

jnet_status jnet_tcp_conn_send(jnet_tcp_conn *conn, const uint8_t *data,
                               size_t len)
{
    uint8_t frame[JNET_LINK_MAX_FRAME];
    const uint8_t *cursor = data;
    size_t limit;
    size_t frames;
    size_t remaining;
    jnet_status status;

    if (conn == NULL || !conn->established ||
        (data == NULL && len != 0)) {
        return JNET_ERR_INVALID;
    }
    limit = jnet_link_max_send(conn->link);
    if (limit == 0) {
        return JNET_ERR_INVALID;
    }
    /* Split into frames the peer can accept (the ESP advertises 2 KiB). */
    frames = len == 0 ? 1u : (len + limit - 1u) / limit;
    /*
     * Never call jnet_link_send unless the ciphertext can be buffered: it
     * increments the link send counter. Dropping the frame afterwards would
     * leave a counter gap and the peer would (correctly) tear the link down
     * with JNET_ERR_PROTOCOL.
     */
    if (frames > (conn->out_cap - conn->out_len) / JNET_LINK_MAX_FRAME) {
        return JNET_ERR_AGAIN;
    }
    remaining = len;
    do {
        size_t chunk = remaining < limit ? remaining : limit;
        size_t frame_len = sizeof(frame);

        status = jnet_link_send(conn->link, cursor, chunk, frame, &frame_len);
        if (status != JNET_OK) {
            return status;
        }
        status = tcp_conn_enqueue(conn, frame, frame_len);
        if (status != JNET_OK) {
            return status;
        }
        cursor += chunk;
        remaining -= chunk;
    } while (remaining != 0);
    return JNET_OK;
}

const jnet_node_id *jnet_tcp_conn_peer_id(const jnet_tcp_conn *conn)
{
    return conn != NULL ? jnet_link_peer_id(conn->link) : NULL;
}

uint16_t jnet_tcp_conn_epoch(const jnet_tcp_conn *conn)
{
    return conn != NULL ? jnet_link_epoch(conn->link) : 0;
}

jnet_status jnet_tcp_conn_remote_addr(const jnet_tcp_conn *conn, char *ip,
                                      size_t ip_cap, uint16_t *port)
{
    if (conn == NULL) {
        return JNET_ERR_INVALID;
    }
    return jnet_socket_remote_addr(conn->socket, ip, ip_cap, port);
}

jnet_status jnet_tcp_conn_peer_key(const jnet_tcp_conn *conn, uint8_t *sig_pk,
                                   size_t *sig_len, uint8_t *pq_pk,
                                   size_t *pq_len)
{
    if (conn == NULL) {
        return JNET_ERR_INVALID;
    }
    return jnet_link_peer_key(conn->link, sig_pk, sig_len, pq_pk, pq_len);
}

jnet_status jnet_tcp_conn_keepalive(jnet_tcp_conn *conn)
{
    uint8_t frame[JNET_LINK_MAX_FRAME];
    size_t frame_len = sizeof(frame);
    jnet_status status;

    if (conn == NULL || !conn->established) {
        return JNET_ERR_INVALID;
    }
    if (conn->out_len + JNET_LINK_MAX_FRAME > conn->out_cap) {
        return JNET_ERR_AGAIN;
    }
    status = jnet_link_send(conn->link, NULL, 0, frame, &frame_len);
    if (status != JNET_OK) {
        return status;
    }
    return tcp_conn_enqueue(conn, frame, frame_len);
}
