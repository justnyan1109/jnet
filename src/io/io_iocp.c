#include "jnet/io.h"

#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <mswsock.h>

jnet_status jnet_io_iocp_create(jnet_io **out);

struct jnet_io {
    const jnet_io_ops *ops;
    void *state;
};

typedef struct iocp_op {
    OVERLAPPED ov;
    WSABUF buf;
    DWORD bytes;
    uint64_t id;
    void *user;
    jnet_completion_op op;
    SOCKET socket;
    SOCKET listener;
    char *accept_buf;
    struct iocp_op *next;
} iocp_op;

typedef struct iocp_state {
    HANDLE port;
    jnet_completion_queue queue;
    LPFN_ACCEPTEX accept_ex;
    LPFN_CONNECTEX connect_ex;
    iocp_op *pending;
} iocp_state;

static void op_add(iocp_state *st, iocp_op *op)
{
    op->next = st->pending;
    st->pending = op;
}

static void op_remove(iocp_state *st, iocp_op *op)
{
    iocp_op **p = &st->pending;
    while (*p != NULL) {
        if (*p == op) {
            *p = op->next;
            return;
        }
        p = &(*p)->next;
    }
}

static jnet_status iocp_push(iocp_state *st, jnet_completion_op op,                             jnet_status status, size_t bytes,
                             uint64_t id, void *user)
{
    jnet_completion c;
    c.id = id;
    c.op = op;
    c.status = status;
    c.bytes = bytes;
    c.user = user;
    return jnet_completion_queue_push(&st->queue, &c);
}

static int iocp_associate(iocp_state *st, jnet_socket fd)
{
    HANDLE h = CreateIoCompletionPort((HANDLE)fd, st->port, 0, 0);
    if (h != NULL) {
        return 1;
    }
    /* Re-associating an already associated handle is not an error for us:
     * repeated accept/connect submissions reuse the same socket. */
    return GetLastError() == ERROR_INVALID_PARAMETER;
}

static jnet_status iocp_read(void *state, jnet_socket fd, uint8_t *buf,
                             size_t cap, uint64_t id, void *user)
{
    iocp_state *st = (iocp_state *)state;
    iocp_op *op;
    DWORD flags = 0;
    int rc;

    op = (iocp_op *)calloc(1, sizeof(*op));
    if (op == NULL) {
        return JNET_ERR_NOMEM;
    }
    /* WSABUF is non-const; route through an integer to avoid -Wcast-qual. */
    op->buf.buf = (char *)(uintptr_t)buf;
    op->buf.len = (ULONG)cap;    op->id = id;
    op->user = user;
    op->op = JNET_COMPLETION_READ;
    rc = WSARecv((SOCKET)fd, &op->buf, 1, &op->bytes, &flags,
                 &op->ov, NULL);
    if (rc == SOCKET_ERROR && WSAGetLastError() != WSA_IO_PENDING) {
        jnet_status status = JNET_ERR_IO;
        free(op);
        return iocp_push(st, JNET_COMPLETION_READ, status, 0, id, user);
    }
    op_add(st, op);
    return JNET_OK;
}

static jnet_status iocp_write(void *state, jnet_socket fd,
                              const uint8_t *buf, size_t len,
                              uint64_t id, void *user)
{
    iocp_state *st = (iocp_state *)state;
    iocp_op *op;
    int rc;

    op = (iocp_op *)calloc(1, sizeof(*op));
    if (op == NULL) {
        return JNET_ERR_NOMEM;
    }
    /* WSABUF is non-const; route through an integer to avoid -Wcast-qual. */
    op->buf.buf = (char *)(uintptr_t)buf;
    op->buf.len = (ULONG)len;
    op->id = id;
    op->user = user;
    op->op = JNET_COMPLETION_WRITE;
    rc = WSASend((SOCKET)fd, &op->buf, 1, &op->bytes, 0, &op->ov, NULL);
    if (rc == SOCKET_ERROR && WSAGetLastError() != WSA_IO_PENDING) {
        free(op);
        return iocp_push(st, JNET_COMPLETION_WRITE, JNET_ERR_IO, 0, id, user);
    }
    op_add(st, op);
    return JNET_OK;
}

static jnet_status iocp_accept(void *state, jnet_socket listener,
                               jnet_socket *accepted, uint64_t id, void *user)
{
    iocp_state *st = (iocp_state *)state;
    iocp_op *op;
    SOCKET s;
    DWORD bytes = 0;
    int rc;

    if (st->accept_ex == NULL || accepted == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    if (!iocp_associate(st, listener)) {
        return JNET_ERR_IO;
    }
    s = WSASocket(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0,
                  WSA_FLAG_OVERLAPPED);
    if (s == INVALID_SOCKET) {
        return JNET_ERR_IO;
    }
    op = (iocp_op *)calloc(1, sizeof(*op));
    op->accept_buf = (char *)calloc(1, 2 * (sizeof(struct sockaddr_in) + 16));
    if (op == NULL || op->accept_buf == NULL) {
        free(op);
        closesocket(s);
        return JNET_ERR_NOMEM;
    }
    op->id = id;
    op->user = user;
    op->op = JNET_COMPLETION_ACCEPT;
    op->socket = s;
    op->listener = (SOCKET)listener;
    rc = st->accept_ex((SOCKET)listener, s, op->accept_buf, 0,
                       sizeof(struct sockaddr_in) + 16,
                       sizeof(struct sockaddr_in) + 16,
                       &bytes, &op->ov);
    if (rc == FALSE && WSAGetLastError() != ERROR_IO_PENDING) {
        free(op->accept_buf);
        free(op);
        closesocket(s);
        return JNET_ERR_IO;
    }
    *accepted = (jnet_socket)s;
    op_add(st, op);
    return JNET_OK;
}

static jnet_status iocp_connect(void *state, jnet_socket fd,
                                const char *ip, uint16_t port,
                                uint64_t id, void *user)
{
    iocp_state *st = (iocp_state *)state;
    struct sockaddr_in addr;
    iocp_op *op;
    int rc;

    if (st->connect_ex == NULL) {
        jnet_status status = jnet_socket_connect(fd, ip, port);
        return iocp_push(st, JNET_COMPLETION_CONNECT, status, 0, id, user);
    }
    if (!iocp_associate(st, fd)) {
        return JNET_ERR_IO;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) {
        return JNET_ERR_INVALID;
    }
    {
        struct sockaddr_in local;
        memset(&local, 0, sizeof(local));
        local.sin_family = AF_INET;
        local.sin_addr.s_addr = htonl(INADDR_ANY);
        local.sin_port = 0;
        if (bind((SOCKET)fd, (struct sockaddr *)&local, sizeof(local)) == SOCKET_ERROR &&
            WSAGetLastError() != WSAEINVAL) {
            return JNET_ERR_IO;
        }
    }
    op = (iocp_op *)calloc(1, sizeof(*op));
    if (op == NULL) {
        return JNET_ERR_NOMEM;
    }
    op->id = id;
    op->user = user;
    op->op = JNET_COMPLETION_CONNECT;
    op->socket = (SOCKET)fd;
    rc = st->connect_ex((SOCKET)fd, (struct sockaddr *)&addr, sizeof(addr),
                        NULL, 0, NULL, &op->ov);
    if (rc == FALSE && WSAGetLastError() != ERROR_IO_PENDING) {
        free(op);
        return JNET_ERR_IO;
    }
    op_add(st, op);
    return JNET_OK;
}

static jnet_status iocp_poll(void *state, jnet_completion *out, size_t max,
                             size_t *count, int timeout_ms)
{
    iocp_state *st = (iocp_state *)state;
    size_t n = 0;

    if (out == NULL || count == NULL) {
        return JNET_ERR_INVALID;
    }
    while (n < max) {
        DWORD bytes = 0;
        ULONG_PTR key = 0;
        OVERLAPPED *ov = NULL;
        BOOL ok = GetQueuedCompletionStatus(st->port, &bytes, &key, &ov,
                                            n == 0 ? (DWORD)timeout_ms : 0);
        if (ov == NULL) {
            break;
        }
        {
            iocp_op *op = CONTAINING_RECORD(ov, iocp_op, ov);
            jnet_status status = ok ? JNET_OK : JNET_ERR_IO;
            op_remove(st, op);
            out[n].id = op->id;
            out[n].op = op->op;
            out[n].status = status;
            out[n].bytes = ok ? (size_t)bytes : 0;
            out[n].user = op->user;
            if (op->op == JNET_COMPLETION_ACCEPT && !ok) {
                closesocket(op->socket);
            }
            if (ok && op->op == JNET_COMPLETION_ACCEPT) {
                int on = 1;

                (void)CreateIoCompletionPort((HANDLE)op->socket, st->port, 0, 0);
                setsockopt(op->socket, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT,
                           (const char *)&op->listener, sizeof(op->listener));
                (void)setsockopt(op->socket, IPPROTO_TCP, TCP_NODELAY,
                                 (const char *)&on, sizeof(on));
            }
            if (ok && op->op == JNET_COMPLETION_CONNECT) {
                int on = 1;

                setsockopt(op->socket, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT,
                           NULL, 0);
                (void)setsockopt(op->socket, IPPROTO_TCP, TCP_NODELAY,
                                 (const char *)&on, sizeof(on));
            }
            free(op->accept_buf);
            free(op);
            ++n;
        }
    }
    *count = n;
    return n != 0 ? JNET_OK : JNET_ERR_AGAIN;
}

static void iocp_destroy(void *state)
{
    iocp_state *st = (iocp_state *)state;
    if (st != NULL) {
        while (st->pending != NULL) {
            iocp_op *op = st->pending;
            st->pending = op->next;
            (void)CancelIoEx((HANDLE)op->socket, &op->ov);
            if (op->op == JNET_COMPLETION_ACCEPT) {
                closesocket(op->socket);
            }
            free(op->accept_buf);
            free(op);
        }
        if (st->port != NULL) {
            CloseHandle(st->port);
        }
        jnet_completion_queue_free(&st->queue);
        free(st);
    }
}

static const jnet_io_ops iocp_ops = {
    "iocp",
    iocp_read,
    iocp_write,
    iocp_accept,
    iocp_connect,
    iocp_poll,
    iocp_destroy
};

jnet_status jnet_io_iocp_create(jnet_io **out)
{
    jnet_io *io;
    iocp_state *st;
    if (out == NULL) {
        return JNET_ERR_INVALID;
    }
    io = (jnet_io *)calloc(1, sizeof(*io));
    st = (iocp_state *)calloc(1, sizeof(*st));
    if (io == NULL || st == NULL) {
        free(io);
        free(st);
        return JNET_ERR_NOMEM;
    }
    st->port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    if (st->port == NULL ||
        jnet_completion_queue_init(&st->queue, 256) != JNET_OK) {
        if (st->port != NULL) {
            CloseHandle(st->port);
        }
        free(io);
        free(st);
        return JNET_ERR_IO;
    }
    {
        SOCKET tmp = WSASocket(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0,
                               WSA_FLAG_OVERLAPPED);
        if (tmp != INVALID_SOCKET) {
            GUID guid = WSAID_ACCEPTEX;
            DWORD bytes = 0;
            (void)WSAIoctl(tmp, SIO_GET_EXTENSION_FUNCTION_POINTER,
                           &guid, sizeof(guid), &st->accept_ex,
                           sizeof(st->accept_ex), &bytes, NULL, NULL);
            GUID guid2 = WSAID_CONNECTEX;
            (void)WSAIoctl(tmp, SIO_GET_EXTENSION_FUNCTION_POINTER,
                           &guid2, sizeof(guid2), &st->connect_ex,
                           sizeof(st->connect_ex), &bytes, NULL, NULL);
            closesocket(tmp);
        }
    }
    io->ops = &iocp_ops;
    io->state = st;
    *out = io;
    return JNET_OK;
}

#else

struct jnet_io {
    const jnet_io_ops *ops;
    void *state;
};

jnet_status jnet_io_iocp_create(jnet_io **out)
{
    (void)out;
    return JNET_ERR_UNSUPPORTED;
}

#endif
