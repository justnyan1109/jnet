#include <jnet/jnet.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond)                                                           \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            return 1;                                                         \
        }                                                                     \
    } while (0)

typedef struct mock_stun {
    jnet_socket sock;
    jnet_reactor_handle handle;
} mock_stun;

static void wr16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void mock_stun_cb(void *ctx, jnet_reactor_handle handle, int events)
{
    mock_stun *mock = (mock_stun *)ctx;
    uint8_t request[512];
    uint8_t response[64];
    char host[64];
    uint16_t port = 0;
    size_t len = 0;

    (void)handle;
    if (!(events & JNET_REACTOR_READ) ||
        jnet_socket_recvfrom_addr(mock->sock, request, sizeof(request), &len,
                                  host, sizeof(host), &port) != JNET_OK ||
        len < 20u) {
        return;
    }
    memset(response, 0, sizeof(response));
    wr16(response, 0x0101);
    wr16(response + 2, 12);
    wr32(response + 4, 0x2112A442u);
    memcpy(response + 8, request + 8, 12);
    wr16(response + 20, 0x0020);
    wr16(response + 22, 8);
    response[25] = 1;
    wr16(response + 26, 4242u ^ 0x2112u);
    wr32(response + 28, 0x7F000001u ^ 0x2112A442u);
    (void)jnet_socket_sendto(mock->sock, response, 32, host, port);
}

typedef struct endpoint {
    jnet_reactor *reactor;
    jnet_transport_conn **accepted;
    int established;
    int got_message;
    jnet_node_id peer;
    uint8_t data[70000];
    size_t len;
    uint8_t stream[24000];
    size_t stream_len;
    int stream_messages;
} endpoint;

static void on_state(void *ctx, const jnet_node_id *peer, int established)
{
    endpoint *ep = (endpoint *)ctx;

    ep->established = established;
    if (peer != NULL) {
        ep->peer = *peer;
    }
}

static void on_message(void *ctx, const jnet_node_id *peer,
                       const uint8_t *data, size_t len)
{
    endpoint *ep = (endpoint *)ctx;

    (void)peer;
    ep->got_message = 1;
    ep->len = len > sizeof(ep->data) ? sizeof(ep->data) : len;
    memcpy(ep->data, data, ep->len);
    if (ep->stream_len + len <= sizeof(ep->stream)) {
        memcpy(ep->stream + ep->stream_len, data, len);
        ep->stream_len += len;
        ++ep->stream_messages;
    }
}

static void *on_accept(void *ctx, jnet_transport_conn *conn)
{
    endpoint *ep = (endpoint *)ctx;

    if (ep->accepted != NULL) {
        *ep->accepted = conn;
    }
    return ep;
}

static int run_case(const jnet_transport_ops *ops)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_identity id_a;
    jnet_identity id_b;
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_reactor *reactor = NULL;
    jnet_transport_listener *listener = NULL;
    jnet_transport_conn *accepted = NULL;
    jnet_transport_conn *client = NULL;
    jnet_transport_listen_config lcfg;
    jnet_transport_conn_config ccfg;
    endpoint ea;
    endpoint eb;
    mock_stun mock;
    int have_mock = 0;
    uint16_t mock_port = 0;
    uint16_t port = 0;
    int i;

    memset(&mock, 0, sizeof(mock));

    memset(&ea, 0, sizeof(ea));
    memset(&eb, 0, sizeof(eb));
    ea.accepted = &accepted;

    CHECK(jnet_net_init() == JNET_OK);
    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_identity_generate(&id_a, &idcfg) == JNET_OK);
    CHECK(jnet_identity_generate(&id_b, &idcfg) == JNET_OK);
    CHECK(jnet_reactor_create(&rcfg, &reactor) == JNET_OK);

    memset(&lcfg, 0, sizeof(lcfg));
    lcfg.reactor = reactor;
    lcfg.identity = &id_a;
    lcfg.on_accept = on_accept;
    lcfg.on_message = on_message;
    lcfg.on_state = on_state;
    lcfg.ctx = &ea;
    CHECK(jnet_transport_listen(ops, &lcfg, &listener, &port) == JNET_OK);
    CHECK(port != 0);

    if (ops->kind == JNET_TRANSPORT_UDP) {
        mock.sock = jnet_socket_create_udp();
        CHECK(mock.sock != JNET_SOCKET_INVALID);
        CHECK(jnet_socket_bind_loopback(mock.sock, 0, &mock_port) == JNET_OK);
        CHECK(jnet_reactor_add(reactor, mock.sock, JNET_REACTOR_READ,
                               mock_stun_cb, &mock, &mock.handle) == JNET_OK);
        have_mock = 1;
    }

    memset(&ccfg, 0, sizeof(ccfg));
    ccfg.reactor = reactor;
    ccfg.identity = &id_b;
    ccfg.initiator = 1;
    ccfg.host = "127.0.0.1";
    ccfg.port = port;
    ccfg.reconnect_ms = 50;
    ccfg.reconnect_max_ms = 100;
    ccfg.handshake_timeout_ms = 5000;
    ccfg.on_message = on_message;
    ccfg.on_state = on_state;
    ccfg.ctx = &eb;
    CHECK(jnet_transport_connect(ops, &ccfg, &client) == JNET_OK);
    CHECK(jnet_transport_is_reconnecting(client) == 1);

    for (i = 0; i < 500 && (!ea.established || !eb.established); ++i) {
        CHECK(jnet_reactor_run_once(reactor, 10) == JNET_OK);
    }
    CHECK(accepted != NULL);
    CHECK(jnet_transport_is_reconnecting(accepted) == 0);
    CHECK(ea.established == 1);
    CHECK(eb.established == 1);
    CHECK(jnet_node_id_equal(&ea.peer, &id_b.id));
    CHECK(jnet_node_id_equal(&eb.peer, &id_a.id));

    CHECK(jnet_transport_send(client, (const uint8_t *)"from client", 11) ==
          JNET_OK);
    for (i = 0; i < 100 && !ea.got_message; ++i) {
        CHECK(jnet_reactor_run_once(reactor, 10) == JNET_OK);
    }
    CHECK(ea.got_message == 1);
    CHECK(ea.len == 11);
    CHECK(memcmp(ea.data, "from client", 11) == 0);

    CHECK(jnet_transport_send(accepted, (const uint8_t *)"from server", 11) ==
          JNET_OK);
    for (i = 0; i < 100 && !eb.got_message; ++i) {
        CHECK(jnet_reactor_run_once(reactor, 10) == JNET_OK);
    }
    CHECK(eb.got_message == 1);
    CHECK(eb.len == 11);
    CHECK(memcmp(eb.data, "from server", 11) == 0);

    {
        uint8_t big[7000];
        size_t k;

        for (k = 0; k < sizeof(big); ++k) {
            big[k] = (uint8_t)(k * 17u + 3u);
        }
        ea.got_message = 0;
        CHECK(jnet_transport_send(client, big, sizeof(big)) == JNET_OK);
        for (k = 0; k < 200 && !ea.got_message; ++k) {
            CHECK(jnet_reactor_run_once(reactor, 10) == JNET_OK);
        }
        CHECK(ea.got_message == 1);
        CHECK(ea.len == sizeof(big));
        CHECK(memcmp(ea.data, big, sizeof(big)) == 0);
    }

    {
        uint8_t huge[60000];
        size_t k;

        for (k = 0; k < sizeof(huge); ++k) {
            huge[k] = (uint8_t)(k * 29u + 11u);
        }
        ea.got_message = 0;
        CHECK(jnet_transport_send(client, huge, sizeof(huge)) == JNET_OK);
        for (k = 0; k < 1000 && !ea.got_message; ++k) {
            CHECK(jnet_reactor_run_once(reactor, 10) == JNET_OK);
        }
        CHECK(ea.got_message == 1);
        CHECK(ea.len == sizeof(huge));
        CHECK(memcmp(ea.data, huge, sizeof(huge)) == 0);
    }

    {
        uint8_t burst[4][3000];
        uint8_t expected[12000];
        size_t m;
        size_t k;

        ea.stream_len = 0;
        ea.stream_messages = 0;
        for (m = 0; m < 4; ++m) {
            for (k = 0; k < sizeof(burst[m]); ++k) {
                burst[m][k] = (uint8_t)(m * 61u + k * 7u + 3u);
            }
            memcpy(expected + m * sizeof(burst[m]), burst[m],
                   sizeof(burst[m]));
            CHECK(jnet_transport_send(client, burst[m], sizeof(burst[m])) ==
                  JNET_OK);
        }
        for (m = 0; m < 1000 && ea.stream_messages < 4; ++m) {
            CHECK(jnet_reactor_run_once(reactor, 10) == JNET_OK);
        }
        CHECK(ea.stream_messages == 4);
        CHECK(ea.stream_len == sizeof(expected));
        CHECK(memcmp(ea.stream, expected, sizeof(expected)) == 0);
    }

    {
        jnet_transport_stats stats;

        jnet_transport_get_stats(client, &stats);
        if (ops->kind == JNET_TRANSPORT_UDP) {
            CHECK(stats.datagrams_sent != 0);
            CHECK(stats.datagrams_received != 0);
            CHECK(stats.bytes_sent != 0);
            CHECK(stats.bytes_received != 0);
        }
    }

    if (have_mock) {
        char mapped_ip[32];
        uint16_t mapped_port = 0;

        CHECK(jnet_transport_listener_stun(listener, "127.0.0.1", mock_port,
                                           1000, mapped_ip,
                                           sizeof(mapped_ip),
                                           &mapped_port) == JNET_OK);
        CHECK(mapped_port == 4242);
        CHECK(strcmp(mapped_ip, "127.0.0.1") == 0);
        (void)jnet_reactor_remove(reactor, mock.handle);
        jnet_socket_close(mock.sock);
    }

    jnet_transport_conn_destroy(client);
    jnet_transport_conn_destroy(accepted);
    jnet_transport_listener_destroy(listener);
    jnet_reactor_destroy(reactor);
    jnet_identity_clear(&id_a);
    jnet_identity_clear(&id_b);
    jnet_net_cleanup();
    return 0;
}

static const jnet_transport_ops mock_quic = {
    .name = "mock-quic",
    .abi_version = JNET_TRANSPORT_ABI_VERSION,
    .kind = JNET_TRANSPORT_QUIC
};

static void set_test_env(const char *name, const char *value)
{
#ifdef _WIN32
    (void)_putenv_s(name, value);
#else
    if (value == NULL) {
        (void)unsetenv(name);
    } else {
        (void)setenv(name, value, 1);
    }
#endif
}

int main(void)
{
    CHECK(jnet_transport_tcp() != NULL);
    CHECK(jnet_transport_udp() != NULL);
    CHECK(jnet_transport_ops_for(JNET_TRANSPORT_TCP) ==
          jnet_transport_tcp());
    CHECK(jnet_transport_ops_for(JNET_TRANSPORT_UDP) ==
          jnet_transport_udp());
    CHECK(jnet_transport_ops_for(JNET_TRANSPORT_QUIC) ==
          (jnet_transport_has_quic() ? jnet_transport_quic() : NULL));
    CHECK(jnet_transport_ops_for(JNET_TRANSPORT_TLS) ==
          (jnet_transport_has_tls() ? jnet_transport_tls() : NULL));
    CHECK(jnet_transport_register(&mock_quic) == JNET_OK);
    CHECK(jnet_transport_ops_for(JNET_TRANSPORT_QUIC) == &mock_quic);
    CHECK(jnet_transport_register(&mock_quic) == JNET_ERR_EXISTS);
    CHECK(jnet_transport_unregister(&mock_quic) == JNET_OK);
    CHECK(jnet_transport_ops_for(JNET_TRANSPORT_QUIC) ==
          (jnet_transport_has_quic() ? jnet_transport_quic() : NULL));
    CHECK(jnet_transport_default() == jnet_transport_tcp());
    CHECK(run_case(jnet_transport_tcp()) == 0);
    if (jnet_transport_has_tls()) {
        CHECK(run_case(jnet_transport_tls()) == 0);
    }
    set_test_env("JNET_UDP_LOSS_PPM", "50000");
    set_test_env("JNET_UDP_DUP_PPM", "50000");
    set_test_env("JNET_UDP_REORDER_PPM", "1000000");
    set_test_env("JNET_UDP_DELAY_MS", "50");
    CHECK(run_case(jnet_transport_udp()) == 0);
    set_test_env("JNET_UDP_LOSS_PPM", NULL);
    set_test_env("JNET_UDP_DUP_PPM", NULL);
    set_test_env("JNET_UDP_REORDER_PPM", NULL);
    set_test_env("JNET_UDP_DELAY_MS", NULL);
    printf("transport tests passed\n");
    return 0;
}
