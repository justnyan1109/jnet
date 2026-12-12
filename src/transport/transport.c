#include "jnet/transport.h"

#include <string.h>

#include "transport_internal.h"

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
