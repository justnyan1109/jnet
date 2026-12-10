#include "tcp_scenario.h"

#include <stdio.h>
#include <string.h>

#define SCENARIO_SERVER_IDLE_MS 200
#define SCENARIO_CLIENT_IDLE_MS 2000
#define SCENARIO_KEEPALIVE_MS 30

#define SC_CHECK(cond)                                                        \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "tcp scenario FAIL %s:%d: %s\n", __FILE__,        \
                    __LINE__, #cond);                                         \
            rc = 1;                                                           \
            goto cleanup;                                                     \
        }                                                                     \
    } while (0)

#define SC_PUMP(n, cond)                                                      \
    do {                                                                      \
        for (i = 0; i < (n) && !(cond); ++i) {                                \
            SC_CHECK(jnet_reactor_run_once(reactor, 10) == JNET_OK);          \
        }                                                                     \
    } while (0)

typedef struct endpoint {
    int established_count;
    int close_count;
    int timeout_count;
    int message_count;
    uint8_t data[64];
    size_t len;
} endpoint;

typedef struct server_ctx {
    jnet_reactor *reactor;
    jnet_io *io;
    int use_readiness;
    const jnet_identity *identity;
    int total_established;
    endpoint ep;
    jnet_tcp_conn *conns[4];
    int count;
} server_ctx;

static void server_message(void *ctx, const jnet_node_id *peer,
                            const uint8_t *data, size_t len)
{
    server_ctx *sc = (server_ctx *)ctx;
    (void)peer;
    ++sc->ep.message_count;
    sc->ep.len = len > sizeof(sc->ep.data) ? sizeof(sc->ep.data) : len;
    memcpy(sc->ep.data, data, sc->ep.len);
}

static void server_state(void *ctx, const jnet_node_id *peer, int established)
{
    server_ctx *sc = (server_ctx *)ctx;
    (void)peer;
    if (established) {
        ++sc->total_established;
        ++sc->ep.established_count;
    }
}

static void server_close(void *ctx, const jnet_node_id *peer, int error)
{
    server_ctx *sc = (server_ctx *)ctx;
    int i;

    ++sc->ep.close_count;
    if (error == JNET_ERR_TIMEOUT) {
        ++sc->ep.timeout_count;
    }
    /* tcp_conn_fail destroys the connection after this callback, so forget
     * the now-dangling slot before cleanup can touch it. */
    if (peer != NULL) {
        for (i = 0; i < sc->count; ++i) {
            if (sc->conns[i] != NULL) {
                const jnet_node_id *id = jnet_tcp_conn_peer_id(sc->conns[i]);
                if (id != NULL && jnet_node_id_equal(id, peer)) {
                    sc->conns[i] = NULL;
                    break;
                }
            }
        }
    }
}

static void client_message(void *ctx, const jnet_node_id *peer,
                           const uint8_t *data, size_t len)
{
    endpoint *ep = (endpoint *)ctx;
    (void)peer;
    ++ep->message_count;
    ep->len = len > sizeof(ep->data) ? sizeof(ep->data) : len;
    memcpy(ep->data, data, ep->len);
}

static void client_state(void *ctx, const jnet_node_id *peer, int established)
{
    endpoint *ep = (endpoint *)ctx;
    (void)peer;
    if (established) {
        ++ep->established_count;
    }
}

static void server_accept(void *ctx, jnet_socket socket)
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
    cfg.io = sc->io;
    cfg.use_readiness = sc->use_readiness;
    cfg.identity = sc->identity;
    cfg.initiator = 0;
    cfg.idle_timeout_ms = SCENARIO_SERVER_IDLE_MS;
    cfg.on_message = server_message;
    cfg.on_state = server_state;
    cfg.on_close = server_close;
    cfg.ctx = sc;
    if (jnet_tcp_conn_create(&cfg, socket, &conn) != JNET_OK) {
        jnet_socket_close(socket);
        return;
    }
    sc->conns[sc->count++] = conn;
}

int tcp_scenario_run(const tcp_scenario_options *options,
                     tcp_scenario_result *result)
{
    jnet_identity_config idcfg = jnet_identity_config_default();
    jnet_identity id_a;
    jnet_identity id_b;
    jnet_reactor_config rcfg = jnet_reactor_config_default();
    jnet_reactor *reactor = NULL;
    jnet_tcp_listener *listener = NULL;
    jnet_tcp_client *client = NULL;
    jnet_tcp_listener_config lcfg;
    jnet_tcp_client_config ccfg;
    server_ctx sc;
    endpoint client_ep;
    uint16_t port = 0;
    int keepalive_timeouts_before;
    int client_established_before;
    int rc = 1;
    int i;

    if (options == NULL || result == NULL) {
        return 1;
    }
    memset(result, 0, sizeof(*result));
    memset(&id_a, 0, sizeof(id_a));
    memset(&id_b, 0, sizeof(id_b));
    memset(&sc, 0, sizeof(sc));
    memset(&client_ep, 0, sizeof(client_ep));

    SC_CHECK(jnet_identity_generate(&id_a, &idcfg) == JNET_OK);
    SC_CHECK(jnet_identity_generate(&id_b, &idcfg) == JNET_OK);
    SC_CHECK(jnet_reactor_create(&rcfg, &reactor) == JNET_OK);

    sc.reactor = reactor;
    sc.io = options->io;
    sc.use_readiness = options->use_readiness;
    sc.identity = &id_a;

    memset(&lcfg, 0, sizeof(lcfg));
    lcfg.reactor = reactor;
    lcfg.io = options->io;
    lcfg.use_readiness = options->use_readiness;
    lcfg.port = 0;
    lcfg.backlog = 16;
    lcfg.on_accept = server_accept;
    lcfg.ctx = &sc;
    SC_CHECK(jnet_tcp_listen_config(&lcfg, &listener, &port) == JNET_OK);
    SC_CHECK(port != 0);

    memset(&ccfg, 0, sizeof(ccfg));
    ccfg.reactor = reactor;
    ccfg.io = options->io;
    ccfg.use_readiness = options->use_readiness;
    ccfg.identity = &id_b;
    ccfg.host = "127.0.0.1";
    ccfg.port = port;
    ccfg.reconnect_ms = 50;
    ccfg.reconnect_max_ms = 200;
    ccfg.keepalive_ms = SCENARIO_KEEPALIVE_MS;
    ccfg.idle_timeout_ms = SCENARIO_CLIENT_IDLE_MS;
    ccfg.on_message = client_message;
    ccfg.on_state = client_state;
    ccfg.ctx = &client_ep;
    SC_CHECK(jnet_tcp_client_start(&ccfg, &client) == JNET_OK);

    /* Handshake. */
    SC_PUMP(1000, client_ep.established_count >= 1 && sc.count >= 1 &&
                      sc.total_established >= 1);
    SC_CHECK(client_ep.established_count >= 1);
    SC_CHECK(sc.count >= 1);
    SC_CHECK(sc.total_established >= 1);

    /* Data server -> client. */
    SC_CHECK(jnet_tcp_conn_send(sc.conns[0], (const uint8_t *)"from a", 6)
             == JNET_OK);
    SC_PUMP(200, client_ep.message_count >= 1);
    SC_CHECK(client_ep.message_count >= 1);
    SC_CHECK(client_ep.len == 6);
    SC_CHECK(memcmp(client_ep.data, "from a", 6) == 0);
    result->a_to_b = 1;
    result->a_to_b_len = client_ep.len;
    memcpy(result->a_to_b_data, client_ep.data, client_ep.len);

    /* Data client -> server. */
    SC_CHECK(jnet_tcp_client_send(client, (const uint8_t *)"from b", 6)
             == JNET_OK);
    SC_PUMP(200, sc.ep.message_count >= 1);
    SC_CHECK(sc.ep.message_count >= 1);
    SC_CHECK(sc.ep.len == 6);
    SC_CHECK(memcmp(sc.ep.data, "from b", 6) == 0);
    result->b_to_a = 1;
    result->b_to_a_len = sc.ep.len;
    memcpy(result->b_to_a_data, sc.ep.data, sc.ep.len);

    /* Keepalive: the server idle timeout (200 ms) is shorter than this
     * phase, so a working keepalive stream must prevent a timeout/close. */
    keepalive_timeouts_before = sc.ep.timeout_count;
    client_established_before = client_ep.established_count;
    for (i = 0; i < 40; ++i) {
        SC_CHECK(jnet_reactor_run_once(reactor, 10) == JNET_OK);
    }
    SC_CHECK(sc.ep.timeout_count == keepalive_timeouts_before);
    SC_CHECK(client_ep.established_count == client_established_before);
    SC_CHECK(sc.count == 1);
    result->keepalive_timeouts = sc.ep.timeout_count - keepalive_timeouts_before;

    /* Drop the server side: the client must reconnect. */
    jnet_tcp_conn_destroy(sc.conns[0]);
    sc.conns[0] = NULL;
    SC_PUMP(1000, client_ep.established_count >= 2 && sc.count >= 2 &&
                      sc.total_established >= 2);
    SC_CHECK(client_ep.established_count >= 2);
    SC_CHECK(sc.count >= 2);
    SC_CHECK(sc.total_established >= 2);

    /* Data after reconnect. */
    memset(&sc.ep, 0, sizeof(sc.ep));
    SC_CHECK(jnet_tcp_client_send(client, (const uint8_t *)"after reconnect", 15)
             == JNET_OK);
    SC_PUMP(200, sc.ep.message_count >= 1);
    SC_CHECK(sc.ep.message_count >= 1);
    SC_CHECK(sc.ep.len == 15);
    SC_CHECK(memcmp(sc.ep.data, "after reconnect", 15) == 0);
    result->after_reconnect = 1;
    result->after_reconnect_len = sc.ep.len;
    memcpy(result->after_reconnect_data, sc.ep.data, sc.ep.len);

    result->client_established = client_ep.established_count;
    result->server_established = sc.total_established;
    rc = 0;

cleanup:
    if (client != NULL) {
        jnet_tcp_client_destroy(client);
    }
    for (i = 0; i < sc.count; ++i) {
        if (sc.conns[i] != NULL) {
            jnet_tcp_conn_destroy(sc.conns[i]);
            sc.conns[i] = NULL;
        }
    }
    if (listener != NULL) {
        jnet_tcp_listener_destroy(listener);
    }
    if (reactor != NULL) {
        jnet_reactor_destroy(reactor);
    }
    jnet_identity_clear(&id_a);
    jnet_identity_clear(&id_b);
    return rc;
}

#define PARITY_CHECK(field)                                                   \
    do {                                                                      \
        if (readiness_result.field != completion_result.field) {              \
            fprintf(stderr, "tcp parity FAIL: %s (%d vs %d)\n", #field,       \
                    (int)readiness_result.field, (int)completion_result.field); \
            return 1;                                                         \
        }                                                                     \
    } while (0)

#define PARITY_BYTES(field)                                                   \
    do {                                                                      \
        if (readiness_result.field##_len != completion_result.field##_len ||  \
            memcmp(readiness_result.field##_data,                             \
                   completion_result.field##_data,                            \
                   readiness_result.field##_len) != 0) {                      \
            fprintf(stderr, "tcp parity FAIL: %s bytes\n", #field);          \
            return 1;                                                         \
        }                                                                     \
    } while (0)

int tcp_scenario_parity(void)
{
    tcp_scenario_options readiness;
    tcp_scenario_options completion;
    tcp_scenario_result readiness_result;
    tcp_scenario_result completion_result;

    memset(&readiness, 0, sizeof(readiness));
    memset(&completion, 0, sizeof(completion));
    memset(&readiness_result, 0, sizeof(readiness_result));
    memset(&completion_result, 0, sizeof(completion_result));
    /* Both modes use no explicit io: the completion run exercises the new
     * object-owned poll backend. use_readiness=-1 overrides the env var so
     * the comparison is deterministic in any environment. */
    readiness.use_readiness = 1;
    completion.use_readiness = -1;

    if (tcp_scenario_run(&readiness, &readiness_result) != 0) {
        fprintf(stderr, "tcp parity FAIL: readiness run\n");
        return 1;
    }
    if (tcp_scenario_run(&completion, &completion_result) != 0) {
        fprintf(stderr, "tcp parity FAIL: completion run\n");
        return 1;
    }

    /* Both runs must have really exercised the scenario. */
    if (readiness_result.client_established < 2 ||
        completion_result.client_established < 2 ||
        readiness_result.keepalive_timeouts != 0 ||
        completion_result.keepalive_timeouts != 0) {
        fprintf(stderr, "tcp parity FAIL: incomplete scenario run\n");
        return 1;
    }

    PARITY_CHECK(client_established);
    PARITY_CHECK(server_established);
    PARITY_CHECK(a_to_b);
    PARITY_CHECK(b_to_a);
    PARITY_CHECK(after_reconnect);
    PARITY_CHECK(keepalive_timeouts);
    PARITY_BYTES(a_to_b);
    PARITY_BYTES(b_to_a);
    PARITY_BYTES(after_reconnect);
    return 0;
}
