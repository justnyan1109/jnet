#include "jnet/io.h"

#include <stdlib.h>
#include <string.h>

struct jnet_io {
    const jnet_io_ops *ops;
    void *state;
};

typedef struct poll_state {
    jnet_completion_queue queue;
} poll_state;

static jnet_status push_result(poll_state *ps, jnet_completion_op op,
                               jnet_status status, size_t bytes,
                               uint64_t id, void *user)
{
    jnet_completion c;
    c.id = id;
    c.op = op;
    c.status = status;
    c.bytes = bytes;
    c.user = user;
    return jnet_completion_queue_push(&ps->queue, &c);
}

static jnet_status poll_read(void *state, jnet_socket fd, uint8_t *buf,
                             size_t cap, uint64_t id, void *user)
{
    poll_state *ps = (poll_state *)state;
    size_t len = 0;
    jnet_status status = jnet_socket_read(fd, buf, cap, &len);
    return push_result(ps, JNET_COMPLETION_READ, status, len, id, user);
}

static jnet_status poll_write(void *state, jnet_socket fd,
                              const uint8_t *buf, size_t len,
                              uint64_t id, void *user)
{
    poll_state *ps = (poll_state *)state;
    size_t written = 0;
    jnet_status status = jnet_socket_write(fd, buf, len, &written);
    return push_result(ps, JNET_COMPLETION_WRITE, status, written, id, user);
}

static jnet_status poll_accept(void *state, jnet_socket listener,
                               jnet_socket *accepted,
                               uint64_t id, void *user)
{
    poll_state *ps = (poll_state *)state;
    jnet_status status = jnet_socket_accept(listener, accepted);
    return push_result(ps, JNET_COMPLETION_ACCEPT, status, 0, id, user);
}

static jnet_status poll_connect(void *state, jnet_socket fd,
                                const char *ip, uint16_t port,
                                uint64_t id, void *user)
{
    poll_state *ps = (poll_state *)state;
    jnet_status status = jnet_socket_connect(fd, ip, port);
    return push_result(ps, JNET_COMPLETION_CONNECT, status, 0, id, user);
}

static jnet_status poll_poll(void *state, jnet_completion *out, size_t max,
                             size_t *count, int timeout_ms)
{
    poll_state *ps = (poll_state *)state;
    size_t n = 0;
    (void)timeout_ms;
    if (out == NULL || count == NULL) {
        return JNET_ERR_INVALID;
    }
    while (n < max) {
        jnet_status status = jnet_completion_queue_pop(&ps->queue, &out[n]);
        if (status == JNET_ERR_AGAIN) {
            break;
        }
        if (status != JNET_OK) {
            return status;
        }
        ++n;
    }
    *count = n;
    return n != 0 ? JNET_OK : JNET_ERR_AGAIN;
}

static void poll_destroy(void *state)
{
    poll_state *ps = (poll_state *)state;
    if (ps != NULL) {
        jnet_completion_queue_free(&ps->queue);
        free(ps);
    }
}

static const jnet_io_ops poll_ops = {
    "poll",
    poll_read,
    poll_write,
    poll_accept,
    poll_connect,
    poll_poll,
    poll_destroy
};

jnet_status jnet_io_poll_create(jnet_io **out)
{
    jnet_io *io;
    poll_state *ps;
    jnet_status status;

    if (out == NULL) {
        return JNET_ERR_INVALID;
    }
    io = (jnet_io *)calloc(1, sizeof(*io));
    ps = (poll_state *)calloc(1, sizeof(*ps));
    if (io == NULL || ps == NULL) {
        free(io);
        free(ps);
        return JNET_ERR_NOMEM;
    }
    status = jnet_completion_queue_init(&ps->queue, 256);
    if (status != JNET_OK) {
        free(io);
        free(ps);
        return status;
    }
    io->ops = &poll_ops;
    io->state = ps;
    *out = io;
    return JNET_OK;
}

const jnet_io_ops *jnet_io_get_ops(jnet_io *io)
{
    return io != NULL ? io->ops : NULL;
}

jnet_status jnet_io_create(const char *backend, jnet_io **out)
{
    if (out == NULL) {
        return JNET_ERR_INVALID;
    }
    if (backend == NULL || strcmp(backend, "poll") == 0) {
        return jnet_io_poll_create(out);
    }
    if (strcmp(backend, "iocp") == 0) {
        extern jnet_status jnet_io_iocp_create(jnet_io **out);
        return jnet_io_iocp_create(out);
    }
    if (strcmp(backend, "io_uring") == 0) {
        extern jnet_status jnet_io_uring_create(jnet_io **out);
        extern int jnet_io_uring_compiled(void);
        jnet_status status = jnet_io_uring_create(out);
        if (status == JNET_ERR_UNSUPPORTED && jnet_io_uring_compiled()) {
            /* The backend was built but the kernel/liburing refused a ring
             * (seccomp, old kernel). The documented fallback is poll. */
            return jnet_io_poll_create(out);
        }
        return status;
    }
    return JNET_ERR_UNSUPPORTED;
}

#define IO_DISPATCH(fn, ...) \
    (io != NULL && io->ops != NULL && io->ops->fn != NULL \
         ? io->ops->fn(io->state, __VA_ARGS__) \
         : JNET_ERR_UNSUPPORTED)

jnet_status jnet_io_submit_read(jnet_io *io, jnet_socket fd, uint8_t *buf,
                                size_t cap, uint64_t id, void *user)
{
    return IO_DISPATCH(submit_read, fd, buf, cap, id, user);
}

jnet_status jnet_io_submit_write(jnet_io *io, jnet_socket fd,
                                 const uint8_t *buf, size_t len,
                                 uint64_t id, void *user)
{
    return IO_DISPATCH(submit_write, fd, buf, len, id, user);
}

jnet_status jnet_io_submit_accept(jnet_io *io, jnet_socket listener,
                                  jnet_socket *accepted, uint64_t id, void *user)
{
    return IO_DISPATCH(submit_accept, listener, accepted, id, user);
}

jnet_status jnet_io_submit_connect(jnet_io *io, jnet_socket fd,
                                   const char *ip, uint16_t port,
                                   uint64_t id, void *user)
{
    return IO_DISPATCH(submit_connect, fd, ip, port, id, user);
}

jnet_status jnet_io_poll(jnet_io *io, jnet_completion *out, size_t max,
                         size_t *count, int timeout_ms)
{
    return IO_DISPATCH(poll, out, max, count, timeout_ms);
}

void jnet_io_destroy(jnet_io *io)
{
    if (io == NULL) {
        return;
    }
    if (io->ops != NULL && io->ops->destroy != NULL) {
        io->ops->destroy(io->state);
    }
    free(io);
}
