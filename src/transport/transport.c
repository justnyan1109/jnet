#include "jnet/transport.h"

#include <string.h>

#include "transport_internal.h"

#define JNET_MAX_TRANSPORTS 8u

static const jnet_transport_ops *g_transports[JNET_MAX_TRANSPORTS];
static size_t g_transport_count;

static int transport_valid(const jnet_transport_ops *ops)
{
    return ops != NULL && ops->abi_version == JNET_TRANSPORT_ABI_VERSION &&
           ops->name != NULL && ops->name[0] != '\0';
}

jnet_status jnet_transport_register(const jnet_transport_ops *ops)
{
    size_t i;

    if (!transport_valid(ops) || ops->kind == JNET_TRANSPORT_TCP ||
        ops->kind == JNET_TRANSPORT_UDP) {
        return JNET_ERR_INVALID;
    }
    for (i = 0; i < g_transport_count; ++i) {
        if (g_transports[i] == ops || g_transports[i]->kind == ops->kind ||
            strcmp(g_transports[i]->name, ops->name) == 0) {
            return JNET_ERR_EXISTS;
        }
    }
    if (g_transport_count >= JNET_MAX_TRANSPORTS) {
        return JNET_ERR_FULL;
    }
    g_transports[g_transport_count++] = ops;
    return JNET_OK;
}

jnet_status jnet_transport_unregister(const jnet_transport_ops *ops)
{
    size_t i;

    for (i = 0; i < g_transport_count; ++i) {
        if (g_transports[i] == ops) {
            size_t j;

            for (j = i + 1u; j < g_transport_count; ++j) {
                g_transports[j - 1u] = g_transports[j];
            }
            --g_transport_count;
            g_transports[g_transport_count] = NULL;
            return JNET_OK;
        }
    }
    return JNET_ERR_NOT_FOUND;
}

const jnet_transport_ops *jnet_transport_quic(void)
{
#ifdef JNET_HAVE_QUIC
    return jnet_transport_quic_ops();
#else
    return NULL;
#endif
}

int jnet_transport_has_quic(void)
{
    return jnet_transport_quic() != NULL;
}

const jnet_transport_ops *jnet_transport_tls(void)
{
#ifdef JNET_HAVE_TLS
    return jnet_transport_tls_ops();
#else
    return NULL;
#endif
}

int jnet_transport_has_tls(void)
{
    return jnet_transport_tls() != NULL;
}

const jnet_transport_ops *jnet_transport_ops_for(jnet_transport_kind kind)
{
    size_t i;

    switch (kind) {
    case JNET_TRANSPORT_TCP:
        return jnet_transport_tcp();
    case JNET_TRANSPORT_UDP:
        return jnet_transport_udp();
    default:
        break;
    }
    /* External providers may override the built-in QUIC adapter. */
    for (i = 0; i < g_transport_count; ++i) {
        if (g_transports[i]->kind == kind) {
            return g_transports[i];
        }
    }
    if (kind == JNET_TRANSPORT_QUIC) {
        return jnet_transport_quic();
    }
    if (kind == JNET_TRANSPORT_TLS) {
        return jnet_transport_tls();
    }
    return NULL;
}

jnet_status jnet_transport_listen(const jnet_transport_ops *ops,
                                  const jnet_transport_listen_config *config,
                                  jnet_transport_listener **out,
                                  uint16_t *bound_port)
{
    if (ops == NULL || ops->abi_version != JNET_TRANSPORT_ABI_VERSION ||
        config == NULL || out == NULL || ops->listen == NULL) {
        return JNET_ERR_INVALID;
    }
    return ops->listen(config, out, bound_port);
}

void jnet_transport_listener_destroy(jnet_transport_listener *listener)
{
    if (listener != NULL && listener->ops != NULL &&
        listener->ops->listener_destroy != NULL) {
        listener->ops->listener_destroy(listener);
    }
}

jnet_status jnet_transport_connect(const jnet_transport_ops *ops,
                                   const jnet_transport_conn_config *config,
                                   jnet_transport_conn **out)
{
    if (ops == NULL || ops->abi_version != JNET_TRANSPORT_ABI_VERSION ||
        config == NULL || out == NULL || ops->connect == NULL) {
        return JNET_ERR_INVALID;
    }
    return ops->connect(config, out);
}

jnet_status jnet_transport_listener_stun(
    jnet_transport_listener *listener, const char *server, uint16_t port,
    jnet_time_ms timeout_ms, char *ip, size_t ip_cap, uint16_t *mapped_port)
{
    if (listener == NULL || listener->ops == NULL ||
        listener->ops->listener_stun == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    return listener->ops->listener_stun(listener, server, port, timeout_ms, ip,
                                        ip_cap, mapped_port);
}

jnet_status jnet_transport_listener_connect(
    jnet_transport_listener *listener,
    const jnet_transport_conn_config *config, jnet_transport_conn **out)
{
    if (listener == NULL || listener->ops == NULL ||
        listener->ops->listener_connect == NULL || config == NULL ||
        out == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    return listener->ops->listener_connect(listener, config, out);
}

jnet_status jnet_transport_listener_punch(
    jnet_transport_listener *listener, const char *ip, uint16_t port)
{
    if (listener == NULL || listener->ops == NULL ||
        listener->ops->listener_punch == NULL || ip == NULL || port == 0) {
        return JNET_ERR_UNSUPPORTED;
    }
    return listener->ops->listener_punch(listener, ip, port);
}

void jnet_transport_conn_destroy(jnet_transport_conn *conn)
{
    if (conn != NULL && conn->ops != NULL &&
        conn->ops->conn_destroy != NULL) {
        conn->ops->conn_destroy(conn);
    }
}

jnet_status jnet_transport_send(jnet_transport_conn *conn,
                                const uint8_t *data, size_t len)
{
    if (conn == NULL || conn->ops == NULL || conn->ops->conn_send == NULL) {
        return JNET_ERR_INVALID;
    }
    return conn->ops->conn_send(conn, data, len);
}

jnet_status jnet_transport_keepalive(jnet_transport_conn *conn)
{
    if (conn == NULL || conn->ops == NULL) {
        return JNET_ERR_INVALID;
    }
    if (conn->ops->conn_keepalive == NULL) {
        return JNET_OK;
    }
    return conn->ops->conn_keepalive(conn);
}

const jnet_node_id *jnet_transport_peer_id(const jnet_transport_conn *conn)
{
    if (conn == NULL || conn->ops == NULL ||
        conn->ops->conn_peer_id == NULL) {
        return NULL;
    }
    return conn->ops->conn_peer_id(conn);
}

uint16_t jnet_transport_epoch(const jnet_transport_conn *conn)
{
    if (conn == NULL || conn->ops == NULL ||
        conn->ops->conn_epoch == NULL) {
        return 0;
    }
    return conn->ops->conn_epoch(conn);
}

jnet_status jnet_transport_peer_key(const jnet_transport_conn *conn,
                                    uint8_t *sig_pk, size_t *sig_len,
                                    uint8_t *pq_pk, size_t *pq_len)
{
    if (conn == NULL || conn->ops == NULL ||
        conn->ops->conn_peer_key == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    return conn->ops->conn_peer_key(conn, sig_pk, sig_len, pq_pk, pq_len);
}

void jnet_transport_get_stats(const jnet_transport_conn *conn,
                              jnet_transport_stats *out)
{
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (conn == NULL || conn->ops == NULL ||
        conn->ops->conn_stats == NULL) {
        return;
    }
    conn->ops->conn_stats(conn, out);
}

int jnet_transport_is_reconnecting(const jnet_transport_conn *conn)
{
    if (conn == NULL || conn->ops == NULL ||
        conn->ops->conn_reconnecting == NULL) {
        return 0;
    }
    return conn->ops->conn_reconnecting(conn);
}

jnet_status jnet_transport_remote_addr(const jnet_transport_conn *conn,
                                       char *ip, size_t ip_cap,
                                       uint16_t *port)
{
    if (conn == NULL || conn->ops == NULL || ip == NULL || ip_cap == 0 ||
        port == NULL) {
        return JNET_ERR_INVALID;
    }
    if (conn->ops->conn_remote_addr == NULL) {
        return JNET_ERR_UNSUPPORTED;
    }
    return conn->ops->conn_remote_addr(conn, ip, ip_cap, port);
}
