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
    jnet_reactor *reactor;
    jnet_transport_conn **accepted;
    int established;
    int got_message;
    jnet_node_id peer;
    uint8_t data[256];
    size_t len;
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
}

static void *on_accept(void *ctx, jnet_transport_conn *conn)
{
    endpoint *ep = (endpoint *)ctx;

    if (ep->accepted != NULL) {
        *ep->accepted = conn;
    }
    return ep;
}

int main(void)
{
    const jnet_transport_ops *ops = jnet_transport_tcp();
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
    uint16_t port = 0;
    int i;

    CHECK(ops != NULL);
    CHECK(ops->abi_version == JNET_TRANSPORT_ABI_VERSION);
    CHECK(jnet_transport_default() == ops);
    CHECK(jnet_transport_ops_for(JNET_TRANSPORT_TCP) == ops);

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

    memset(&ccfg, 0, sizeof(ccfg));
    ccfg.reactor = reactor;
    ccfg.identity = &id_b;
    ccfg.initiator = 1;
    ccfg.host = "127.0.0.1";
    ccfg.port = port;
    ccfg.reconnect_ms = 50;
    ccfg.reconnect_max_ms = 100;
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

    jnet_transport_conn_destroy(client);
    jnet_transport_conn_destroy(accepted);
    jnet_transport_listener_destroy(listener);
    jnet_reactor_destroy(reactor);
    jnet_identity_clear(&id_a);
    jnet_identity_clear(&id_b);
    jnet_net_cleanup();
    printf("transport tests passed\n");
    return 0;
}
