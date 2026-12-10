#include <jnet/jnet.h>

#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#else
#include <time.h>
#endif

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            return 1;                                                         \
        }                                                                     \
    } while (0)

typedef struct server_ctx {
    jnet_reactor *reactor;
    const jnet_identity *identity;
    jnet_tcp_conn *conns[4];
    int conn_count;
    int close_count;
    int last_error;
    int established_count;
} server_ctx;

typedef struct client_ctx {
    int established;
    int close_count;
} client_ctx;

static jnet_time_ms test_now_ms(void)
{
#ifdef _WIN32
    return (jnet_time_ms)GetTickCount64();
#else
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (jnet_time_ms)ts.tv_sec * 1000u +
           (jnet_time_ms)(ts.tv_nsec / 1000000);
#endif
}

static void server_state(void *ctx, const jnet_node_id *peer, int established)
{
    server_ctx *sc = (server_ctx *)ctx;

    (void)peer;
    if (established) {
        ++sc->established_count;
    }
}

static void server_close(void *ctx, const jnet_node_id *peer, int error)
{
    server_ctx *sc = (server_ctx *)ctx;

    (void)peer;
    ++sc->close_count;
    sc->last_error = error;
}

static void client_state(void *ctx, const jnet_node_id *peer, int established)
{
    client_ctx *cc = (client_ctx *)ctx;

    (void)peer;
    if (established) {
        cc->established = 1;
    }
}

static void client_close(void *ctx, const jnet_node_id *peer, int error)
{
    client_ctx *cc = (client_ctx *)ctx;

    (void)peer;
    (void)error;
    ++cc->close_count;
}

static void on_accept(void *ctx, jnet_socket socket)
{
    server_ctx *sc = (server_ctx *)ctx;
    jnet_tcp_conn_config config;
    jnet_tcp_conn *conn = NULL;

    memset(&config, 0, sizeof(config));
    config.reactor = sc->reactor;
    config.identity = sc->identity;
    config.initiator = 0;
    config.handshake_timeout_ms = 100;
    config.on_state = server_state;
    config.on_close = server_close;
    config.ctx = sc;
    if (jnet_tcp_conn_create(&config, socket, &conn) != JNET_OK) {
        jnet_socket_close(socket);
        return;
    }
    if (sc->conn_count < (int)(sizeof(sc->conns) / sizeof(sc->conns[0]))) {
        sc->conns[sc->conn_count++] = conn;
    }
}

static void pump(jnet_reactor *reactor, int ms)
{
    jnet_time_ms end = test_now_ms() + (jnet_time_ms)ms;

    while (test_now_ms() < end) {
        (void)jnet_reactor_run_once(reactor, 5);
    }
}

int main(void)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_identity id_a;
    jnet_identity id_b;
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_reactor *reactor = NULL;
    jnet_tcp_listener *listener = NULL;
    server_ctx sc;
    client_ctx cc;
    jnet_socket raw_socket;
    jnet_socket normal_socket;
    jnet_tcp_conn_config ccfg;
    jnet_tcp_conn *client_conn = NULL;
    uint16_t port = 0;
    jnet_time_ms start;
    jnet_time_ms elapsed;

    memset(&sc, 0, sizeof(sc));
    memset(&cc, 0, sizeof(cc));
    CHECK(jnet_net_init() == JNET_OK);
    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_identity_generate(&id_a, &idcfg) == JNET_OK);
    CHECK(jnet_identity_generate(&id_b, &idcfg) == JNET_OK);
    CHECK(jnet_reactor_create(&rcfg, &reactor) == JNET_OK);

    sc.reactor = reactor;
    sc.identity = &id_a;
    CHECK(jnet_tcp_listen(reactor, 0, on_accept, &sc, &listener, &port) ==
          JNET_OK);
    CHECK(port != 0);

    /* A raw TCP client that never sends a link handshake must time out. */
    raw_socket = jnet_socket_create_tcp();
    CHECK(raw_socket != JNET_SOCKET_INVALID);
    CHECK(jnet_socket_connect(raw_socket, "127.0.0.1", port) == JNET_OK);

    start = test_now_ms();
    while (test_now_ms() - start < 2000 && sc.close_count == 0) {
        (void)jnet_reactor_run_once(reactor, 5);
    }
    elapsed = test_now_ms() - start;
    CHECK(sc.close_count == 1);
    CHECK(sc.last_error == JNET_ERR_TIMEOUT);
    CHECK(elapsed >= 80);
    jnet_socket_close(raw_socket);

    /* Oversized buffers are rejected before allocation. */
    {
        jnet_socket tmp = jnet_socket_create_tcp();
        jnet_tcp_conn *tmpconn = NULL;

        CHECK(tmp != JNET_SOCKET_INVALID);
        memset(&ccfg, 0, sizeof(ccfg));
        ccfg.reactor = reactor;
        ccfg.identity = &id_b;
        ccfg.initiator = 1;
        ccfg.stream_capacity = (size_t)2 * 1024 * 1024;
        CHECK(jnet_tcp_conn_create(&ccfg, tmp, &tmpconn) == JNET_ERR_LIMIT);
        jnet_socket_close(tmp);
    }

    /* A completed handshake must disarm the timer and stay open. */
    normal_socket = jnet_socket_create_tcp();
    CHECK(normal_socket != JNET_SOCKET_INVALID);
    CHECK(jnet_socket_connect(normal_socket, "127.0.0.1", port) == JNET_OK);
    CHECK(jnet_socket_set_nonblock(normal_socket, 1) == JNET_OK);
    memset(&ccfg, 0, sizeof(ccfg));
    ccfg.reactor = reactor;
    ccfg.identity = &id_b;
    ccfg.initiator = 1;
    ccfg.handshake_timeout_ms = 100;
    ccfg.on_state = client_state;
    ccfg.on_close = client_close;
    ccfg.ctx = &cc;
    CHECK(jnet_tcp_conn_create(&ccfg, normal_socket, &client_conn) == JNET_OK);

    start = test_now_ms();
    while (test_now_ms() - start < 2000 &&
           (!cc.established || sc.established_count < 1)) {
        (void)jnet_reactor_run_once(reactor, 5);
    }
    CHECK(cc.established == 1);
    CHECK(sc.established_count >= 1);
    CHECK(cc.close_count == 0);

    /* Well past the 100 ms handshake timeout: established must not be cut. */
    pump(reactor, 350);
    CHECK(cc.close_count == 0);
    CHECK(sc.close_count == 1);
    CHECK(sc.established_count >= 1);

    jnet_tcp_conn_destroy(client_conn);
    jnet_tcp_listener_destroy(listener);
    jnet_reactor_destroy(reactor);
    jnet_identity_clear(&id_a);
    jnet_identity_clear(&id_b);
    jnet_net_cleanup();
    printf("tcp handshake timeout tests passed\n");
    return 0;
}
