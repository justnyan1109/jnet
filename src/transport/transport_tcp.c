#include "jnet/tcp.h"
#include "jnet/tcp_client.h"
#include "jnet/transport.h"

#include <stdlib.h>
#include <string.h>

#include "transport_internal.h"

typedef struct tcp_transport_conn {
    jnet_transport_conn *pub;
    jnet_transport_conn_config cfg;
    jnet_tcp_conn *conn;
    jnet_tcp_client *client;
    int outbound;
} tcp_transport_conn;

typedef struct tcp_transport_listener {
    jnet_transport_listener *pub;
    jnet_transport_listen_config cfg;
    jnet_tcp_listener *listener;
} tcp_transport_listener;

static void tcp_transport_free_conn(tcp_transport_conn *state)
{
    if (state == NULL) {
        return;
    }
    free(state->pub);
    free(state);
}

static void tcp_transport_msg(void *ctx, const jnet_node_id *peer,
                              const uint8_t *data, size_t len)
{
    tcp_transport_conn *state = (tcp_transport_conn *)ctx;

    if (state->cfg.on_message != NULL) {
        state->cfg.on_message(state->cfg.ctx, peer, data, len);
    }
}

static void tcp_transport_state(void *ctx, const jnet_node_id *peer,
                                int established)
{
    tcp_transport_conn *state = (tcp_transport_conn *)ctx;

    if (state->cfg.on_state != NULL) {
        state->cfg.on_state(state->cfg.ctx, peer, established);
    }
}

static void tcp_transport_close(void *ctx, const jnet_node_id *peer, int error)
{
    tcp_transport_conn *state = (tcp_transport_conn *)ctx;
    int outbound = state->outbound;

    if (state->cfg.on_close != NULL) {
        state->cfg.on_close(state->cfg.ctx, peer, error);
    }
    if (!outbound) {
        tcp_transport_free_conn(state);
    }
}

static jnet_status tcp_transport_accept(const jnet_transport_listen_config *cfg,
                                        jnet_socket socket,
                                        jnet_transport_conn **out)
{
    tcp_transport_conn *state;
    jnet_transport_conn *pub;
    jnet_tcp_conn_config tcp_cfg;
    jnet_status status;

    state = (tcp_transport_conn *)calloc(1, sizeof(*state));
    pub = (jnet_transport_conn *)calloc(1, sizeof(*pub));
    if (state == NULL || pub == NULL) {
        free(state);
        free(pub);
        return JNET_ERR_NOMEM;
    }
    state->pub = pub;
    state->outbound = 0;
    state->cfg.reactor = cfg->reactor;
    state->cfg.io = cfg->io;
    state->cfg.use_readiness = cfg->use_readiness;
    state->cfg.identity = cfg->identity;
    state->cfg.initiator = 0;
    state->cfg.kem_alg = cfg->kem_alg;
    state->cfg.aead_alg = cfg->aead_alg;
    state->cfg.hash_alg = cfg->hash_alg;
    state->cfg.kdf_alg = cfg->kdf_alg;
    state->cfg.idle_timeout_ms = cfg->idle_timeout_ms;
    state->cfg.handshake_timeout_ms = cfg->handshake_timeout_ms;
    state->cfg.rekey_interval_ms = cfg->rekey_interval_ms;
    state->cfg.on_message = cfg->on_message;
    state->cfg.on_state = cfg->on_state;
    state->cfg.on_close = cfg->on_close;
    state->cfg.ctx = cfg->ctx;

    memset(&tcp_cfg, 0, sizeof(tcp_cfg));
    tcp_cfg.reactor = cfg->reactor;
    tcp_cfg.io = cfg->io;
    tcp_cfg.use_readiness = cfg->use_readiness;
    tcp_cfg.identity = cfg->identity;
    tcp_cfg.initiator = 0;
    tcp_cfg.kem_alg = cfg->kem_alg;
    tcp_cfg.aead_alg = cfg->aead_alg;
    tcp_cfg.hash_alg = cfg->hash_alg;
    tcp_cfg.kdf_alg = cfg->kdf_alg;
    tcp_cfg.idle_timeout_ms = cfg->idle_timeout_ms;
    tcp_cfg.handshake_timeout_ms = cfg->handshake_timeout_ms;
    tcp_cfg.rekey_interval_ms = cfg->rekey_interval_ms;
    tcp_cfg.on_message = tcp_transport_msg;
    tcp_cfg.on_state = tcp_transport_state;
    tcp_cfg.on_close = tcp_transport_close;
    tcp_cfg.ctx = state;
    status = jnet_tcp_conn_create(&tcp_cfg, socket, &state->conn);
    if (status != JNET_OK) {
        tcp_transport_free_conn(state);
        return status;
    }
    pub->ops = jnet_transport_tcp();
    pub->state = state;
    *out = pub;
    return JNET_OK;
}

static void tcp_transport_on_accept(void *ctx, jnet_socket socket)
{
    tcp_transport_listener *state = (tcp_transport_listener *)ctx;
    tcp_transport_conn *conn_state;
    jnet_transport_conn *conn = NULL;
    void *conn_ctx;

    if (tcp_transport_accept(&state->cfg, socket, &conn) != JNET_OK) {
        jnet_socket_close(socket);
        return;
    }
    conn_state = (tcp_transport_conn *)conn->state;
    conn_ctx = state->cfg.on_accept != NULL
                   ? state->cfg.on_accept(state->cfg.ctx, conn)
                   : NULL;
    if (conn_ctx == NULL) {
        jnet_transport_conn_destroy(conn);
        return;
    }
    conn_state->cfg.ctx = conn_ctx;
}

static jnet_status tcp_transport_listen(
    const jnet_transport_listen_config *config,
    jnet_transport_listener **out, uint16_t *bound_port)
{
    tcp_transport_listener *state;
    jnet_transport_listener *pub;
    jnet_tcp_listener_config tcp_cfg;
    jnet_status status;

    if (config == NULL || out == NULL) {
        return JNET_ERR_INVALID;
    }
    state = (tcp_transport_listener *)calloc(1, sizeof(*state));
    pub = (jnet_transport_listener *)calloc(1, sizeof(*pub));
    if (state == NULL || pub == NULL) {
        free(state);
        free(pub);
        return JNET_ERR_NOMEM;
    }
    state->pub = pub;
    state->cfg = *config;
    pub->ops = jnet_transport_tcp();
    pub->state = state;

    memset(&tcp_cfg, 0, sizeof(tcp_cfg));
    tcp_cfg.reactor = config->reactor;
    tcp_cfg.io = config->io;
    tcp_cfg.use_readiness = config->use_readiness;
    tcp_cfg.port = config->port;
    tcp_cfg.backlog = config->backlog;
    tcp_cfg.bind_any = config->bind_any;
    tcp_cfg.on_accept = tcp_transport_on_accept;
    tcp_cfg.ctx = state;
    status = jnet_tcp_listen_config(&tcp_cfg, &state->listener, bound_port);
    if (status != JNET_OK) {
        free(state->pub);
        free(state);
        return status;
    }
    *out = pub;
    return JNET_OK;
}

static void tcp_transport_listener_destroy(jnet_transport_listener *listener)
{
    tcp_transport_listener *state;

    if (listener == NULL) {
        return;
    }
    state = (tcp_transport_listener *)listener->state;
    if (state != NULL) {
        if (state->listener != NULL) {
            jnet_tcp_listener_destroy(state->listener);
        }
        free(state->pub);
        free(state);
    }
}

static jnet_status tcp_transport_connect(
    const jnet_transport_conn_config *config, jnet_transport_conn **out)
{
    tcp_transport_conn *state;
    jnet_transport_conn *pub;
    jnet_tcp_client_config tcp_cfg;
    jnet_status status;

    if (config == NULL || out == NULL || config->host == NULL ||
        config->port == 0) {
        return JNET_ERR_INVALID;
    }
    state = (tcp_transport_conn *)calloc(1, sizeof(*state));
    pub = (jnet_transport_conn *)calloc(1, sizeof(*pub));
    if (state == NULL || pub == NULL) {
        free(state);
        free(pub);
        return JNET_ERR_NOMEM;
    }
    state->pub = pub;
    state->outbound = 1;
    state->cfg = *config;
    pub->ops = jnet_transport_tcp();
    pub->state = state;

    memset(&tcp_cfg, 0, sizeof(tcp_cfg));
    tcp_cfg.reactor = config->reactor;
    tcp_cfg.io = config->io;
    tcp_cfg.use_readiness = config->use_readiness;
    tcp_cfg.identity = config->identity;
    tcp_cfg.kem_alg = config->kem_alg;
    tcp_cfg.aead_alg = config->aead_alg;
    tcp_cfg.hash_alg = config->hash_alg;
    tcp_cfg.kdf_alg = config->kdf_alg;
    tcp_cfg.host = config->host;
    tcp_cfg.port = config->port;
    tcp_cfg.reconnect_ms = config->reconnect_ms;
    tcp_cfg.reconnect_max_ms = config->reconnect_max_ms;
    tcp_cfg.keepalive_ms = config->keepalive_ms;
    tcp_cfg.idle_timeout_ms = config->idle_timeout_ms;
    tcp_cfg.handshake_timeout_ms = config->handshake_timeout_ms;
    tcp_cfg.rekey_interval_ms = config->rekey_interval_ms;
    tcp_cfg.on_message = tcp_transport_msg;
    tcp_cfg.on_state = tcp_transport_state;
    tcp_cfg.on_close = tcp_transport_close;
    tcp_cfg.ctx = state;
    status = jnet_tcp_client_start(&tcp_cfg, &state->client);
    if (status != JNET_OK) {
        free(state->pub);
        free(state);
        return status;
    }
    *out = pub;
    return JNET_OK;
}

static void tcp_transport_conn_destroy(jnet_transport_conn *conn)
{
    tcp_transport_conn *state;

    if (conn == NULL) {
        return;
    }
    state = (tcp_transport_conn *)conn->state;
    if (state == NULL) {
        free(conn);
        return;
    }
    if (state->client != NULL) {
        jnet_tcp_client_destroy(state->client);
        state->client = NULL;
    }
    if (state->conn != NULL) {
        jnet_tcp_conn_destroy(state->conn);
        state->conn = NULL;
    }
    tcp_transport_free_conn(state);
}

static jnet_status tcp_transport_send(jnet_transport_conn *conn,
                                      const uint8_t *data, size_t len)
{
    tcp_transport_conn *state;

    if (conn == NULL || conn->state == NULL) {
        return JNET_ERR_INVALID;
    }
    state = (tcp_transport_conn *)conn->state;
    if (state->client != NULL) {
        return jnet_tcp_client_send(state->client, data, len);
    }
    if (state->conn != NULL) {
        return jnet_tcp_conn_send(state->conn, data, len);
    }
    return JNET_ERR_INVALID;
}

static jnet_status tcp_transport_keepalive(jnet_transport_conn *conn)
{
    tcp_transport_conn *state;

    if (conn == NULL || conn->state == NULL) {
        return JNET_ERR_INVALID;
    }
    state = (tcp_transport_conn *)conn->state;
    if (state->conn != NULL) {
        return jnet_tcp_conn_keepalive(state->conn);
    }
    return JNET_OK;
}

static const jnet_node_id *tcp_transport_peer_id(
    const jnet_transport_conn *conn)
{
    const tcp_transport_conn *state;

    if (conn == NULL || conn->state == NULL) {
        return NULL;
    }
    state = (const tcp_transport_conn *)conn->state;
    if (state->client != NULL) {
        return jnet_tcp_client_peer_id(state->client);
    }
    return state->conn != NULL ? jnet_tcp_conn_peer_id(state->conn) : NULL;
}

static uint16_t tcp_transport_epoch(const jnet_transport_conn *conn)
{
    const tcp_transport_conn *state;

    if (conn == NULL || conn->state == NULL) {
        return 0;
    }
    state = (const tcp_transport_conn *)conn->state;
    if (state->client != NULL) {
        return jnet_tcp_client_epoch(state->client);
    }
    return state->conn != NULL ? jnet_tcp_conn_epoch(state->conn) : 0;
}

static jnet_status tcp_transport_peer_key(const jnet_transport_conn *conn,
                                          uint8_t *sig_pk, size_t *sig_len,
                                          uint8_t *pq_pk, size_t *pq_len)
{
    const tcp_transport_conn *state;

    if (conn == NULL || conn->state == NULL) {
        return JNET_ERR_INVALID;
    }
    state = (const tcp_transport_conn *)conn->state;
    if (state->client != NULL) {
        return jnet_tcp_client_peer_key(state->client, sig_pk, sig_len,
                                        pq_pk, pq_len);
    }
    if (state->conn != NULL) {
        return jnet_tcp_conn_peer_key(state->conn, sig_pk, sig_len,
                                      pq_pk, pq_len);
    }
    return JNET_ERR_UNSUPPORTED;
}

static void tcp_transport_stats(const jnet_transport_conn *conn,
                                jnet_transport_stats *out)
{
    (void)conn;
    memset(out, 0, sizeof(*out));
}

static int tcp_transport_reconnecting(const jnet_transport_conn *conn)
{
    const tcp_transport_conn *state;

    if (conn == NULL || conn->state == NULL) {
        return 0;
    }
    state = (const tcp_transport_conn *)conn->state;
    return state->outbound;
}

static jnet_status tcp_transport_remote_addr(const jnet_transport_conn *conn,
                                             char *ip, size_t ip_cap,
                                             uint16_t *port)
{
    const tcp_transport_conn *state;

    if (conn == NULL || conn->state == NULL) {
        return JNET_ERR_INVALID;
    }
    state = (const tcp_transport_conn *)conn->state;
    if (state->client != NULL) {
        return jnet_tcp_client_remote_addr(state->client, ip, ip_cap, port);
    }
    if (state->conn != NULL) {
        return jnet_tcp_conn_remote_addr(state->conn, ip, ip_cap, port);
    }
    return JNET_ERR_NOT_FOUND;
}

static const jnet_transport_ops tcp_ops = {
    "tcp",
    JNET_TRANSPORT_ABI_VERSION,
    JNET_TRANSPORT_TCP,
    tcp_transport_listen,
    tcp_transport_listener_destroy,
    NULL,
    NULL,
    NULL,
    tcp_transport_connect,
    tcp_transport_conn_destroy,
    tcp_transport_send,
    tcp_transport_keepalive,
    tcp_transport_peer_id,
    tcp_transport_epoch,
    tcp_transport_peer_key,
    tcp_transport_stats,
    tcp_transport_reconnecting,
    tcp_transport_remote_addr
};

const jnet_transport_ops *jnet_transport_tcp(void)
{
    return &tcp_ops;
}

const jnet_transport_ops *jnet_transport_default(void)
{
    return &tcp_ops;
}
