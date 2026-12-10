/*
 * io_uring completion backend (Linux, optional liburing).
 *
 * This backend is deliberately small: one ring per jnet_io, one request
 * context per submitted operation, and a thin poll() wrapper around the
 * completion queue. It is compiled only when both __linux__ and
 * JNET_IO_URING are defined (see CMakeLists.txt). Elsewhere the file
 * provides a stub so jnet_io_create("io_uring") can return
 * JNET_ERR_UNSUPPORTED instead of failing at link time.
 *
 * The backend is experimental: io_uring may be blocked by seccomp or
 * missing kernel features in containers/CI. jnet_io_create() falls back
 * to the poll backend when a ring cannot be created at runtime.
 */

#include "jnet/io.h"

#include <stdlib.h>
#include <string.h>

/* Non-static entry points used by io_poll.c. */
int jnet_io_uring_compiled(void);
jnet_status jnet_io_uring_create(jnet_io **out);

#if defined(__linux__) && defined(JNET_IO_URING)

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <liburing.h>

struct jnet_io {
    const jnet_io_ops *ops;
    void *state;
};

typedef struct uring_req {
    struct uring_req *next;
    jnet_completion_op op;
    uint64_t id;
    void *user;
    jnet_socket *accepted;      /* submit_accept result slot */
    struct sockaddr_in addr;    /* submit_connect destination */
} uring_req;

typedef struct uring_state {
    struct io_uring ring;
    uring_req *pending;
    int broken;
} uring_state;

int jnet_io_uring_compiled(void)
{
    return 1;
}

static void req_add(uring_state *st, uring_req *req)
{
    req->next = st->pending;
    st->pending = req;
}

static void req_remove(uring_state *st, uring_req *req)
{
    uring_req **link = &st->pending;

    while (*link != NULL) {
        if (*link == req) {
            *link = req->next;
            return;
        }
        link = &(*link)->next;
    }
}

static struct io_uring_sqe *uring_get_sqe(uring_state *st)
{
    struct io_uring_sqe *sqe;

    if (st->broken) {
        return NULL;
    }
    sqe = io_uring_get_sqe(&st->ring);
    if (sqe == NULL) {
        /* The SQ ring is full: flush it and try once more. */
        if (io_uring_submit(&st->ring) < 0) {
            st->broken = 1;
            return NULL;
        }
        sqe = io_uring_get_sqe(&st->ring);
    }
    return sqe;
}

static jnet_status uring_submit(uring_state *st, uring_req *req,
                                struct io_uring_sqe *sqe)
{
    io_uring_sqe_set_data(sqe, req);
    if (io_uring_submit(&st->ring) < 0) {
        /* Keep req tracked: the SQE may still be queued, so freeing it
         * here would leave a dangling user_data pointer. Mark the backend
         * broken so no further SQE is flushed with this request; destroy()
         * frees all tracked requests after io_uring_queue_exit(). */
        st->broken = 1;
        return JNET_ERR_IO;
    }
    return JNET_OK;
}

static jnet_status status_from_res(int res)
{
    if (res >= 0) {
        return JNET_OK;
    }
    switch (-res) {
    case EAGAIN:
        return JNET_ERR_AGAIN;
    case EINTR:
        return JNET_ERR_AGAIN;
    case ETIMEDOUT:
        return JNET_ERR_TIMEOUT;
    case ENOMEM:
        return JNET_ERR_NOMEM;
    default:
        return JNET_ERR_IO;
    }
}

static jnet_status uring_read(void *state, jnet_socket fd, uint8_t *buf,
                              size_t cap, uint64_t id, void *user)
{
    uring_state *st = (uring_state *)state;
    uring_req *req;
    struct io_uring_sqe *sqe;

    if (st == NULL) {
        return JNET_ERR_INVALID;
    }
    if (st->broken) {
        return JNET_ERR_IO;
    }
    req = (uring_req *)calloc(1, sizeof(*req));
    if (req == NULL) {
        return JNET_ERR_NOMEM;
    }
    req->op = JNET_COMPLETION_READ;
    req->id = id;
    req->user = user;
    sqe = uring_get_sqe(st);
    if (sqe == NULL) {
        free(req);
        return st->broken ? JNET_ERR_IO : JNET_ERR_FULL;
    }
    req_add(st, req);
    io_uring_prep_recv(sqe, (int)fd, buf, cap, 0);
    return uring_submit(st, req, sqe);
}

static jnet_status uring_write(void *state, jnet_socket fd,
                               const uint8_t *buf, size_t len,
                               uint64_t id, void *user)
{
    uring_state *st = (uring_state *)state;
    uring_req *req;
    struct io_uring_sqe *sqe;

    if (st == NULL) {
        return JNET_ERR_INVALID;
    }
    if (st->broken) {
        return JNET_ERR_IO;
    }
    req = (uring_req *)calloc(1, sizeof(*req));
    if (req == NULL) {
        return JNET_ERR_NOMEM;
    }
    req->op = JNET_COMPLETION_WRITE;
    req->id = id;
    req->user = user;
    sqe = uring_get_sqe(st);
    if (sqe == NULL) {
        free(req);
        return st->broken ? JNET_ERR_IO : JNET_ERR_FULL;
    }
    req_add(st, req);
    /* MSG_NOSIGNAL keeps a peer reset from raising SIGPIPE. */
    io_uring_prep_send(sqe, (int)fd, buf, len, MSG_NOSIGNAL);
    return uring_submit(st, req, sqe);
}

static jnet_status uring_accept(void *state, jnet_socket listener,
                                jnet_socket *accepted, uint64_t id, void *user)
{
    uring_state *st = (uring_state *)state;
    uring_req *req;
    struct io_uring_sqe *sqe;

    if (st == NULL || accepted == NULL) {
        return JNET_ERR_INVALID;
    }
    if (st->broken) {
        return JNET_ERR_IO;
    }
    *accepted = JNET_SOCKET_INVALID;
    req = (uring_req *)calloc(1, sizeof(*req));
    if (req == NULL) {
        return JNET_ERR_NOMEM;
    }
    req->op = JNET_COMPLETION_ACCEPT;
    req->id = id;
    req->user = user;
    req->accepted = accepted;
    sqe = uring_get_sqe(st);
    if (sqe == NULL) {
        free(req);
        return st->broken ? JNET_ERR_IO : JNET_ERR_FULL;
    }
    req_add(st, req);
    io_uring_prep_accept(sqe, (int)listener, NULL, NULL, 0);
    return uring_submit(st, req, sqe);
}

static jnet_status uring_connect(void *state, jnet_socket fd,
                                 const char *ip, uint16_t port,
                                 uint64_t id, void *user)
{
    uring_state *st = (uring_state *)state;
    uring_req *req;
    struct io_uring_sqe *sqe;

    if (st == NULL || ip == NULL) {
        return JNET_ERR_INVALID;
    }
    if (st->broken) {
        return JNET_ERR_IO;
    }
    req = (uring_req *)calloc(1, sizeof(*req));
    if (req == NULL) {
        return JNET_ERR_NOMEM;
    }
    req->op = JNET_COMPLETION_CONNECT;
    req->id = id;
    req->user = user;
    req->addr.sin_family = AF_INET;
    req->addr.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &req->addr.sin_addr) != 1) {
        free(req);
        return JNET_ERR_INVALID;
    }
    sqe = uring_get_sqe(st);
    if (sqe == NULL) {
        free(req);
        return st->broken ? JNET_ERR_IO : JNET_ERR_FULL;
    }
    req_add(st, req);
    /* req owns addr for the lifetime of the request. */
    io_uring_prep_connect(sqe, (int)fd,
                          (const struct sockaddr *)&req->addr,
                          (socklen_t)sizeof(req->addr));
    return uring_submit(st, req, sqe);
}

static void uring_complete(uring_state *st, struct io_uring_cqe *cqe,
                           jnet_completion *out)
{
    uring_req *req = (uring_req *)io_uring_cqe_get_data(cqe);
    int res = cqe->res;

    if (req == NULL) {
        out->id = 0;
        out->op = JNET_COMPLETION_READ;
        out->status = JNET_ERR_IO;
        out->bytes = 0;
        out->user = NULL;
        return;
    }
    out->id = req->id;
    out->op = req->op;
    out->status = status_from_res(res);
    out->user = req->user;
    out->bytes = 0;
    if (res >= 0 && (req->op == JNET_COMPLETION_READ ||
                     req->op == JNET_COMPLETION_WRITE)) {
        out->bytes = (size_t)res;
    }
    if (req->op == JNET_COMPLETION_ACCEPT && req->accepted != NULL) {
        *req->accepted = res >= 0 ? (jnet_socket)res : JNET_SOCKET_INVALID;
    }
    req_remove(st, req);
    free(req);
}

static int uring_wait_timeout(uring_state *st, struct io_uring_cqe **cqe,
                              int timeout_ms)
{
    struct __kernel_timespec ts;
    int ret;

    ts.tv_sec = (long long)(timeout_ms / 1000);
    ts.tv_nsec = (long long)(timeout_ms % 1000) * 1000000LL;
    do {
        ret = io_uring_wait_cqe_timeout(&st->ring, cqe, &ts);
    } while (ret == -EINTR);
    return ret;
}

static jnet_status uring_poll(void *state, jnet_completion *out, size_t max,
                              size_t *count, int timeout_ms)
{
    uring_state *st = (uring_state *)state;
    size_t n = 0;

    if (st == NULL || out == NULL || count == NULL) {
        return JNET_ERR_INVALID;
    }
    while (n < max) {
        struct io_uring_cqe *cqe = NULL;
        int ret = io_uring_peek_cqe(&st->ring, &cqe);

        if (ret == -EAGAIN) {
            if (n != 0 || timeout_ms <= 0) {
                break;
            }
            ret = uring_wait_timeout(st, &cqe, timeout_ms);
            if (ret != 0) {
                break;
            }
        } else if (ret != 0) {
            break;
        }
        if (cqe == NULL) {
            break;
        }
        uring_complete(st, cqe, &out[n]);
        io_uring_cqe_seen(&st->ring, cqe);
        ++n;
    }
    *count = n;
    return n != 0 ? JNET_OK : JNET_ERR_AGAIN;
}

static void uring_destroy(void *state)
{
    uring_state *st = (uring_state *)state;

    if (st == NULL) {
        return;
    }
    /* Closing the ring cancels in-flight requests. Their request contexts
     * are not freed by the kernel, so release the tracking list after the
     * ring is gone. */
    io_uring_queue_exit(&st->ring);
    while (st->pending != NULL) {
        uring_req *req = st->pending;

        st->pending = req->next;
        free(req);
    }
    free(st);
}

static const jnet_io_ops uring_ops = {
    "io_uring",
    uring_read,
    uring_write,
    uring_accept,
    uring_connect,
    uring_poll,
    uring_destroy
};

jnet_status jnet_io_uring_create(jnet_io **out)
{
    jnet_io *io;
    uring_state *st;
    int ret;

    if (out == NULL) {
        return JNET_ERR_INVALID;
    }
    io = (jnet_io *)calloc(1, sizeof(*io));
    st = (uring_state *)calloc(1, sizeof(*st));
    if (io == NULL || st == NULL) {
        free(io);
        free(st);
        return JNET_ERR_NOMEM;
    }
    ret = io_uring_queue_init(256, &st->ring, 0);
    if (ret < 0) {
        /* Most commonly EPERM in a seccomp sandbox or ENOSYS on an old
         * kernel. Report UNSUPPORTED so jnet_io_create() can fall back
         * to poll. */
        free(io);
        free(st);
        return JNET_ERR_UNSUPPORTED;
    }
    io->ops = &uring_ops;
    io->state = st;
    *out = io;
    return JNET_OK;
}

#else /* !(__linux__ && JNET_IO_URING) */

int jnet_io_uring_compiled(void)
{
    return 0;
}

jnet_status jnet_io_uring_create(jnet_io **out)
{
    (void)out;
    return JNET_ERR_UNSUPPORTED;
}

#endif
