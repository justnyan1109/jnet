#include <jnet/jnet.h>

#include <stdio.h>
#include <string.h>

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            return 1;                                                         \
        }                                                                     \
    } while (0)

int main(void)
{
    jnet_io *io = NULL;
    const jnet_io_ops *ops;
    jnet_socket listener;
    jnet_socket client;
    jnet_socket accepted = JNET_SOCKET_INVALID;
    uint16_t port = 0;
    uint8_t buf[32];
    jnet_completion c[4];
    size_t count = 0;
    size_t len = 0;
    int i;

    CHECK(jnet_net_init() == JNET_OK);
    CHECK(jnet_io_poll_create(&io) == JNET_OK);
    ops = jnet_io_get_ops(io);
    CHECK(ops != NULL && strcmp(ops->name, "poll") == 0);
    CHECK(jnet_io_create("nope", &io) == JNET_ERR_UNSUPPORTED);

    listener = jnet_socket_create_tcp();
    client = jnet_socket_create_tcp();
    CHECK(listener != JNET_SOCKET_INVALID);
    CHECK(client != JNET_SOCKET_INVALID);
    CHECK(jnet_socket_bind_loopback(listener, 0, &port) == JNET_OK);
    CHECK(jnet_socket_listen(listener, 4) == JNET_OK);
    CHECK(jnet_socket_connect(client, "127.0.0.1", port) == JNET_OK);
    CHECK(jnet_socket_accept(listener, &accepted) == JNET_OK);

    CHECK(jnet_io_submit_write(io, client, (const uint8_t *)"io", 2, 1, NULL) == JNET_OK);
    CHECK(jnet_io_submit_read(io, accepted, buf, sizeof(buf), 2, NULL) == JNET_OK);
    CHECK(jnet_io_poll(io, c, 4, &count, 0) == JNET_OK);
    CHECK(count == 2);
    for (i = 0; i < (int)count; ++i) {
        if (c[i].op == JNET_COMPLETION_READ) {
            CHECK(c[i].status == JNET_OK);
            CHECK(c[i].bytes == 2);
            len = c[i].bytes;
        }
    }
    CHECK(len == 2);
    CHECK(memcmp(buf, "io", 2) == 0);

    jnet_socket_close(client);
    jnet_socket_close(accepted);
    jnet_socket_close(listener);
    jnet_io_destroy(io);

    {
        jnet_io *iocp = NULL;
        if (jnet_io_create("iocp", &iocp) == JNET_OK) {
            jnet_socket l2 = jnet_socket_create_tcp();
            jnet_socket c2 = jnet_socket_create_tcp();
            jnet_socket a2 = JNET_SOCKET_INVALID;
            uint16_t p2 = 0;
            const jnet_io_ops *o2 = jnet_io_get_ops(iocp);
            CHECK(o2 != NULL && strcmp(o2->name, "iocp") == 0);
            CHECK(jnet_socket_bind_loopback(l2, 0, &p2) == JNET_OK);
            CHECK(jnet_socket_listen(l2, 4) == JNET_OK);
            CHECK(jnet_io_submit_accept(iocp, l2, &a2, 9, NULL) == JNET_OK);
            CHECK(jnet_io_submit_connect(iocp, c2, "127.0.0.1", p2, 8, NULL) == JNET_OK);
            count = 0;
            for (i = 0; i < 100 && count < 2; ++i) {
                (void)jnet_io_poll(iocp, c, 4, &count, 100);
            }
            CHECK(count == 2);
            CHECK(jnet_io_submit_write(iocp, c2, (const uint8_t *)"io", 2, 10, NULL) == JNET_OK);
            CHECK(jnet_io_submit_read(iocp, a2, buf, sizeof(buf), 11, NULL) == JNET_OK);
            count = 0;
            for (i = 0; i < 100 && count < 2; ++i) {
                (void)jnet_io_poll(iocp, c, 4, &count, 100);
            }
            CHECK(count == 2);
            jnet_socket_close(c2);
            jnet_socket_close(a2);
            jnet_socket_close(l2);
            jnet_io_destroy(iocp);
        }
    }

    {
        jnet_io *uring = NULL;
        jnet_status status = jnet_io_create("io_uring", &uring);
#ifdef _WIN32
        /* The io_uring backend is Linux-only and always compiled as a stub
         * here; callers must be able to probe it without a link failure. */
        CHECK(status == JNET_ERR_UNSUPPORTED);
        CHECK(uring == NULL);
#else
        if (status == JNET_OK) {
            CHECK(jnet_io_get_ops(uring) != NULL);
            jnet_io_destroy(uring);
        } else {
            CHECK(status == JNET_ERR_UNSUPPORTED);
        }
#endif
    }

    jnet_net_cleanup();
    printf("io poll tests passed\n");
    return 0;
}
