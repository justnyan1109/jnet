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

typedef struct endpoint {
    int established;
    int got_message;
    jnet_node_id peer;
    uint8_t data[256];
    size_t len;
} endpoint;

typedef struct accept_ctx {
    jnet_reactor *reactor;
    const jnet_identity *identity;
    jnet_tcp_conn **conn;
    endpoint *endpoint;
} accept_ctx;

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
}

static void on_accept(void *ctx, jnet_socket socket)
{
    accept_ctx *ac = (accept_ctx *)ctx;
    jnet_tcp_conn_config cfg;
    jnet_tcp_conn *conn = NULL;

    memset(&cfg, 0, sizeof(cfg));
    cfg.reactor = ac->reactor;
    cfg.identity = ac->identity;
    cfg.initiator = 0;
    cfg.on_message = on_message;
    cfg.on_state = on_state;
    cfg.ctx = ac->endpoint;
    if (jnet_tcp_conn_create(&cfg, socket, &conn) != JNET_OK) {
        jnet_socket_close(socket);
        return;
    }
    *ac->conn = conn;
}

int main(void)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_identity id_a;
    jnet_identity id_b;
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_reactor *reactor = NULL;
    jnet_tcp_listener *listener = NULL;
    jnet_tcp_conn *a_conn = NULL;
    jnet_tcp_conn *b_conn = NULL;
    jnet_tcp_conn_config bcfg;
    accept_ctx ac;
    endpoint ea;
    endpoint eb;
    jnet_socket b_socket;
    uint16_t port = 0;
    int i;

    memset(&ea, 0, sizeof(ea));
    memset(&eb, 0, sizeof(eb));
    CHECK(jnet_net_init() == JNET_OK);
    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_identity_generate(&id_a, &idcfg) == JNET_OK);
    CHECK(jnet_identity_generate(&id_b, &idcfg) == JNET_OK);
    CHECK(jnet_reactor_create(&rcfg, &reactor) == JNET_OK);

    memset(&ac, 0, sizeof(ac));
    ac.reactor = reactor;
    ac.identity = &id_a;
    ac.conn = &a_conn;
    ac.endpoint = &ea;
    CHECK(jnet_tcp_listen(reactor, 0, on_accept, &ac, &listener, &port) == JNET_OK);
    CHECK(port != 0);

    b_socket = jnet_socket_create_tcp();
    CHECK(b_socket != JNET_SOCKET_INVALID);
    CHECK(jnet_socket_connect(b_socket, "127.0.0.1", port) == JNET_OK);
    CHECK(jnet_socket_set_nonblock(b_socket, 1) == JNET_OK);

    memset(&bcfg, 0, sizeof(bcfg));
    bcfg.reactor = reactor;
    bcfg.identity = &id_b;
    bcfg.initiator = 1;
    bcfg.on_message = on_message;
    bcfg.on_state = on_state;
    bcfg.ctx = &eb;
    CHECK(jnet_tcp_conn_create(&bcfg, b_socket, &b_conn) == JNET_OK);

    for (i = 0; i < 500 && (!ea.established || !eb.established); ++i) {
        CHECK(jnet_reactor_run_once(reactor, 10) == JNET_OK);
    }
    CHECK(a_conn != NULL);
    CHECK(ea.established == 1);
    CHECK(eb.established == 1);
    CHECK(jnet_node_id_equal(&ea.peer, &id_b.id));
    CHECK(jnet_node_id_equal(&eb.peer, &id_a.id));

    CHECK(jnet_tcp_conn_send(a_conn, (const uint8_t *)"from a", 6) == JNET_OK);
    for (i = 0; i < 100 && !eb.got_message; ++i) {
        CHECK(jnet_reactor_run_once(reactor, 10) == JNET_OK);
    }
    CHECK(eb.got_message == 1);
    CHECK(eb.len == 6);
    CHECK(memcmp(eb.data, "from a", 6) == 0);

    CHECK(jnet_tcp_conn_send(b_conn, (const uint8_t *)"from b", 6) == JNET_OK);
    for (i = 0; i < 100 && !ea.got_message; ++i) {
        CHECK(jnet_reactor_run_once(reactor, 10) == JNET_OK);
    }
    CHECK(ea.got_message == 1);
    CHECK(ea.len == 6);
    CHECK(memcmp(ea.data, "from b", 6) == 0);

    jnet_tcp_conn_destroy(a_conn);
    jnet_tcp_conn_destroy(b_conn);
    jnet_tcp_listener_destroy(listener);
    jnet_reactor_destroy(reactor);
    jnet_identity_clear(&id_a);
    jnet_identity_clear(&id_b);
    jnet_net_cleanup();
    printf("tcp tests passed\n");
    return 0;
}
