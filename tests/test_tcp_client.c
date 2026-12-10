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
    int established_count;
    int close_count;
    int got_message;
    uint8_t data[64];
    size_t len;
} endpoint;

typedef struct server_ctx {
    jnet_reactor *reactor;
    const jnet_identity *identity;
    endpoint ep;
    jnet_tcp_conn *conns[4];
    int count;
} server_ctx;

static void on_message(void *ctx, const jnet_node_id *peer,
                       const uint8_t *data, size_t len)
{
    endpoint *ep = (endpoint *)ctx;
    (void)peer;
    ep->got_message = 1;
    ep->len = len > sizeof(ep->data) ? sizeof(ep->data) : len;
    memcpy(ep->data, data, ep->len);
}

static void server_state(void *ctx, const jnet_node_id *peer, int established)
{
    endpoint *ep = (endpoint *)ctx;
    (void)peer;
    if (established) {
        ++ep->established_count;
    }
}

static void client_state(void *ctx, const jnet_node_id *peer, int established)
{
    endpoint *ep = (endpoint *)ctx;
    (void)peer;
    if (established) {
        ++ep->established_count;
    }
}

static void client_close(void *ctx, const jnet_node_id *peer, int error)
{
    endpoint *ep = (endpoint *)ctx;
    (void)peer;
    (void)error;
    ++ep->close_count;
}

static void on_accept(void *ctx, jnet_socket socket)
{
    server_ctx *sc = (server_ctx *)ctx;
    jnet_tcp_conn_config cfg;
    jnet_tcp_conn *conn = NULL;

    if (sc->count >= 4) {
        jnet_socket_close(socket);
        return;
    }
    memset(&cfg, 0, sizeof(cfg));
    cfg.reactor = sc->reactor;
    cfg.identity = sc->identity;
    cfg.initiator = 0;
    cfg.on_message = on_message;
    cfg.on_state = server_state;
    cfg.ctx = &sc->ep;
    if (jnet_tcp_conn_create(&cfg, socket, &conn) != JNET_OK) {
        jnet_socket_close(socket);
        return;
    }
    sc->conns[sc->count++] = conn;
}

int main(void)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_identity id_a;
    jnet_identity id_b;
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_reactor *reactor = NULL;
    jnet_tcp_listener *listener = NULL;
    jnet_tcp_client *client = NULL;
    jnet_tcp_client_config ccfg;
    server_ctx sc;
    endpoint client_ep;
    uint16_t port = 0;
    int i;

    memset(&sc, 0, sizeof(sc));
    memset(&client_ep, 0, sizeof(client_ep));
    CHECK(jnet_net_init() == JNET_OK);
    CHECK(jnet_crypto_init() == JNET_OK);
    CHECK(jnet_identity_generate(&id_a, &idcfg) == JNET_OK);
    CHECK(jnet_identity_generate(&id_b, &idcfg) == JNET_OK);
    CHECK(jnet_reactor_create(&rcfg, &reactor) == JNET_OK);

    sc.reactor = reactor;
    sc.identity = &id_a;
    CHECK(jnet_tcp_listen(reactor, 0, on_accept, &sc, &listener, &port) == JNET_OK);

    memset(&ccfg, 0, sizeof(ccfg));
    ccfg.reactor = reactor;
    ccfg.identity = &id_b;
    ccfg.host = "127.0.0.1";
    ccfg.port = port;
    ccfg.reconnect_ms = 50;
    ccfg.reconnect_max_ms = 200;
    ccfg.on_message = on_message;
    ccfg.on_state = client_state;
    ccfg.on_close = client_close;
    ccfg.ctx = &client_ep;
    CHECK(jnet_tcp_client_start(&ccfg, &client) == JNET_OK);

    for (i = 0; i < 500 &&
                (client_ep.established_count < 1 || sc.count < 1 ||
                 sc.ep.established_count < 1);
         ++i) {
        CHECK(jnet_reactor_run_once(reactor, 10) == JNET_OK);
    }
    CHECK(client_ep.established_count >= 1);
    CHECK(sc.count >= 1);
    CHECK(sc.ep.established_count >= 1);

    /* Drop the server side; the client must reconnect. */
    jnet_tcp_conn_destroy(sc.conns[0]);
    sc.conns[0] = NULL;
    for (i = 0; i < 1000 &&
                (client_ep.established_count < 2 || sc.count < 2 ||
                 sc.ep.established_count < 2);
         ++i) {
        CHECK(jnet_reactor_run_once(reactor, 10) == JNET_OK);
    }
    CHECK(client_ep.established_count >= 2);
    CHECK(client_ep.close_count >= 1);
    CHECK(sc.count >= 2);

    CHECK(jnet_tcp_client_send(client, (const uint8_t *)"after reconnect", 15) == JNET_OK);
    for (i = 0; i < 200 && !sc.ep.got_message; ++i) {
        CHECK(jnet_reactor_run_once(reactor, 10) == JNET_OK);
    }
    CHECK(sc.ep.got_message == 1);
    CHECK(sc.ep.len == 15);
    CHECK(memcmp(sc.ep.data, "after reconnect", 15) == 0);

    jnet_tcp_client_destroy(client);
    for (i = 0; i < sc.count; ++i) {
        if (sc.conns[i] != NULL) {
            jnet_tcp_conn_destroy(sc.conns[i]);
        }
    }
    jnet_tcp_listener_destroy(listener);
    jnet_reactor_destroy(reactor);
    jnet_identity_clear(&id_a);
    jnet_identity_clear(&id_b);
    jnet_net_cleanup();
    printf("tcp client reconnect tests passed\n");
    return 0;
}
