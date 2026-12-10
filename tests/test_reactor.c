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

typedef struct reactor_test_ctx {
    int got_read;
    int got_timer;
    size_t read_len;
    uint8_t read_data[64];
} reactor_test_ctx;

typedef struct socket_ctx {
    jnet_socket socket;
    reactor_test_ctx *test;
} socket_ctx;

static void on_read_socket(void *ctx, jnet_reactor_handle handle, int events)
{
    socket_ctx *sc = (socket_ctx *)ctx;
    (void)handle;
    if (events & JNET_REACTOR_READ) {
        size_t len = 0;
        if (jnet_socket_recvfrom(sc->socket, sc->test->read_data,
                                 sizeof(sc->test->read_data), &len) == JNET_OK) {
            sc->test->read_len = len;
            sc->test->got_read = 1;
        }
    }
}

static void on_timer(void *ctx, jnet_reactor_handle handle)
{
    reactor_test_ctx *t = (reactor_test_ctx *)ctx;
    (void)handle;
    t->got_timer = 1;
}

int main(void)
{
    jnet_reactor_config cfg = jnet_reactor_config_default();
    jnet_reactor *reactor = NULL;
    jnet_socket recv_socket;
    jnet_socket send_socket;
    uint16_t port = 0;
    jnet_reactor_handle read_handle;
    jnet_reactor_handle timer_handle;
    reactor_test_ctx test;
    socket_ctx sc;

    memset(&test, 0, sizeof(test));
    memset(&sc, 0, sizeof(sc));
    CHECK(jnet_net_init() == JNET_OK);
    CHECK(jnet_reactor_create(&cfg, &reactor) == JNET_OK);
    CHECK(strcmp(jnet_reactor_backend_name(reactor), "poll") == 0);

    recv_socket = jnet_socket_create_udp();
    CHECK(recv_socket != JNET_SOCKET_INVALID);
    CHECK(jnet_socket_bind_loopback(recv_socket, 0, &port) == JNET_OK);
    CHECK(jnet_socket_set_nonblock(recv_socket, 1) == JNET_OK);
    sc.socket = recv_socket;
    sc.test = &test;

    CHECK(jnet_reactor_add(reactor, recv_socket, JNET_REACTOR_READ,
                           on_read_socket, &sc, &read_handle) == JNET_OK);

    send_socket = jnet_socket_create_udp();
    CHECK(send_socket != JNET_SOCKET_INVALID);
    CHECK(jnet_socket_sendto(send_socket, "hi", 2, "127.0.0.1", port) == JNET_OK);

    CHECK(jnet_reactor_run_once(reactor, 1000) == JNET_OK);
    {
        int attempts = 0;
        while (!test.got_read && attempts++ < 10) {
            CHECK(jnet_reactor_run_once(reactor, 1000) == JNET_OK);
        }
    }
    CHECK(test.got_read == 1);
    CHECK(test.read_len == 2);
    CHECK(memcmp(test.read_data, "hi", 2) == 0);

    CHECK(jnet_reactor_add_timer(reactor, 20, on_timer, &test,
                                 &timer_handle) == JNET_OK);
    {
        int attempts = 0;
        while (!test.got_timer && attempts++ < 10) {
            CHECK(jnet_reactor_run_once(reactor, 1000) == JNET_OK);
        }
    }
    CHECK(test.got_timer == 1);

    CHECK(jnet_reactor_remove(reactor, read_handle) == JNET_OK);
    CHECK(jnet_reactor_remove(reactor, read_handle) == JNET_ERR_NOT_FOUND);
    CHECK(jnet_reactor_cancel_timer(reactor, timer_handle) == JNET_ERR_NOT_FOUND);

    jnet_socket_close(recv_socket);
    jnet_socket_close(send_socket);
    jnet_reactor_destroy(reactor);
    jnet_net_cleanup();
    printf("reactor tests passed\n");
    return 0;
}
