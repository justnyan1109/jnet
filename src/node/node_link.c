#include "node_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "jnet/trace.h"
#include "jnet/transport.h"

static node_link *node_link_by_id(jnet_node *node, jnet_link_id id)
{
    size_t i;

    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        if (node->links[i].used && node->links[i].id == id) {
            return &node->links[i];
        }
    }
    return NULL;
}

static node_link *node_link_alloc(jnet_node *node)
{
    size_t i;

    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        if (!node->links[i].used) {
            memset(&node->links[i], 0, sizeof(node->links[i]));
            node->links[i].used = 1;
            node->links[i].owner = node;
            return &node->links[i];
        }
    }
    return NULL;
}

void node_link_txq_clear(node_link *link);

static void node_link_release(node_link *link)
{
    if (link != NULL) {
        node_link_txq_clear(link);
        memset(link, 0, sizeof(*link));
    }
}

static jnet_link_id node_alloc_link_id(jnet_node *node)
{
    jnet_link_id id;

    /* Reuse retired IDs so the route model's bounded link table does not grow
     * with connection churn. Link IDs are local to this node. */
    for (id = 1; id <= (jnet_link_id)node->max_links; ++id) {
        size_t i;
        int in_use = 0;

        for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
            if (node->links[i].used && node->links[i].id == id) {
                in_use = 1;
                break;
            }
        }
        if (!in_use) {
            return id;
        }
    }
    return JNET_LINK_NONE;
}


static jnet_status node_link_send_now(node_link *link, const uint8_t *data,
                                      size_t len)
{
    jnet_status status;

    if (link->conn != NULL) {
        status = jnet_transport_send(link->conn, data, len);
    } else {
        return JNET_ERR_INVALID;
    }
    if (status == JNET_OK && data != NULL) {
        link->bytes_sent += len;
    }
    return status;
}


static int node_is_ctrl(const uint8_t *data, size_t len)
{
    return data != NULL && len == NODE_CTRL_LEN &&
           data[0] == NODE_CTRL_MAGIC0 && data[1] == NODE_CTRL_MAGIC1 &&
           data[2] == NODE_CTRL_MAGIC2 && data[3] == NODE_CTRL_MAGIC3;
}

int node_send_ctrl(node_link *link, uint8_t type, uint64_t nonce)
{
    uint8_t frame[NODE_CTRL_LEN];

    frame[0] = NODE_CTRL_MAGIC0;
    frame[1] = NODE_CTRL_MAGIC1;
    frame[2] = NODE_CTRL_MAGIC2;
    frame[3] = NODE_CTRL_MAGIC3;
    frame[4] = type;
    node_write_u64(frame + 5, nonce);
    return node_link_send_now(link, frame, sizeof(frame)) == JNET_OK;
}

void node_link_txq_clear(node_link *link)
{
    if (link->txq != NULL) {
        free(link->txq);
        link->txq = NULL;
    }
    link->txq_len = 0;
    link->txq_cap = 0;
}

static int node_link_txq_push(node_link *link, const uint8_t *data, size_t len)
{
    size_t need;

    if (len > 0xffffffffu) {
        return 0;
    }
    if (link->txq == NULL) {
        link->txq = (uint8_t *)malloc(NODE_TXQ_BYTES);
        if (link->txq == NULL) {
            return 0;
        }
        link->txq_cap = NODE_TXQ_BYTES;
        link->txq_len = 0;
    }
    if (len > link->txq_cap || link->txq_len > link->txq_cap - len) {
        return 0; /* bounded per-link queue: drop on overflow */
    }
    need = NODE_TXQ_HDR + len;
    if (need > link->txq_cap - link->txq_len) {
        return 0;
    }
    link->txq[link->txq_len + 0] = (uint8_t)(len & 0xffu);
    link->txq[link->txq_len + 1] = (uint8_t)((len >> 8) & 0xffu);
    link->txq[link->txq_len + 2] = (uint8_t)((len >> 16) & 0xffu);
    link->txq[link->txq_len + 3] = (uint8_t)((len >> 24) & 0xffu);
    if (len != 0) {
        memcpy(link->txq + link->txq_len + NODE_TXQ_HDR, data, len);
    }
    link->txq_len += need;
    return 1;
}

void node_link_txq_drain(node_link *link)
{
    size_t pos = 0;

    if (link->txq_len == 0 || !link->up) {
        return;
    }
    while (pos + NODE_TXQ_HDR <= link->txq_len) {
        uint32_t len = (uint32_t)link->txq[pos] |
                       ((uint32_t)link->txq[pos + 1] << 8) |
                       ((uint32_t)link->txq[pos + 2] << 16) |
                       ((uint32_t)link->txq[pos + 3] << 24);
        jnet_status status;

        if ((size_t)len > link->txq_len - pos - NODE_TXQ_HDR) {
            pos = link->txq_len; /* corrupt entry: discard the queue */
            break;
        }
        status = node_link_send_now(link, link->txq + pos + NODE_TXQ_HDR,
                                    (size_t)len);
        if (status == JNET_ERR_AGAIN) {
            break;
        }
        if (status != JNET_OK) {
            pos = link->txq_len; /* link failed: drop the rest */
            break;
        }
        pos += NODE_TXQ_HDR + (size_t)len;
    }
    if (pos != 0) {
        memmove(link->txq, link->txq + pos, link->txq_len - pos);
        link->txq_len -= pos;
    }
}

jnet_status node_send_cb(void *ctx, jnet_link_id link,
                                const uint8_t *data, size_t len)
{
    jnet_node *node = (jnet_node *)ctx;
    node_link *transport = node_link_by_id(node, link);

    if (transport == NULL || !transport->up) {
        return JNET_ERR_AGAIN;
    }
    if (transport->has_peer) {
        node_event_emit(node, JNET_NODE_EVENT_LINK_SEND, &node->self,
                        &transport->peer, link, 0, len,
                        node_packet_class(data, len));
    }
    /* Keep FIFO order: once queued, new frames go behind the backlog. */
    if (transport->txq_len != 0) {
        return node_link_txq_push(transport, data, len) ? JNET_OK
                                                        : JNET_ERR_AGAIN;
    }
    if (node_link_send_now(transport, data, len) != JNET_OK) {
        return node_link_txq_push(transport, data, len) ? JNET_OK
                                                        : JNET_ERR_AGAIN;
    }
    return JNET_OK;
}



static void node_link_down(jnet_node *node, node_link *link, jnet_time_ms now)
{
    jnet_route_event event;

    node_link_txq_clear(link);
    link->ping_pending = 0;
    link->last_ping_ms = 0;
    link->rtt_ms = 0;
    if (link->id != JNET_LINK_NONE) {
        memset(&event, 0, sizeof(event));
        event.kind = JNET_ROUTE_EV_LINK_DOWN;
        event.now_ms = now;
        event.link = link->id;
        (void)node_dispatch(node, &event);
    }
    if (link->up) {
        link->up = 0;
        node_event_emit(node, JNET_NODE_EVENT_LINK_DOWN,
                        link->has_peer ? &link->peer : NULL, NULL, link->id,
                        0, 0, 0);
        if (node->peer_count != 0) {
            --node->peer_count;
        }
        if (link->has_peer && node->cfg.on_peer != NULL) {
            node->cfg.on_peer(node->cfg.ctx, &link->peer, 0);
        }
    }
}

static void node_link_up(jnet_node *node, node_link *link,
                         const jnet_node_id *peer)
{
    jnet_route_event event;
    jnet_time_ms now = node_now(node);
    int was_up = link->up;

    if (peer == NULL) {
        return;
    }
    if (jnet_node_peer_blocked(node, peer)) {
        link->blocked = 1;
        return;
    }
    if (was_up && link->has_peer && !jnet_node_id_equal(&link->peer, peer)) {
        node_link_down(node, link, now);
        was_up = 0;
    }
    if (!was_up) {
        link->ping_pending = 0;
        link->last_ping_ms = 0;
    }
    link->peer = *peer;
    link->has_peer = 1;
    if (link->id == JNET_LINK_NONE) {
        link->id = node_alloc_link_id(node);
        if (link->id == JNET_LINK_NONE) {
            return;
        }
    }

    {
        size_t sig_len = sizeof(link->peer_sig_pk);
        size_t pq_len = sizeof(link->peer_pq_pk);
        jnet_status key_status = JNET_ERR_INVALID;

        if (link->conn != NULL) {
            key_status = jnet_transport_peer_key(link->conn, link->peer_sig_pk,
                                                 &sig_len, link->peer_pq_pk,
                                                 &pq_len);
        }
        link->peer_sig_pk_len = key_status == JNET_OK ? sig_len : 0;
        link->peer_pq_pk_len = key_status == JNET_OK ? pq_len : 0;
    }
    if (link->peer_sig_pk_len != 0) {
        (void)node_key_store(node, link->peer_sig_pk, link->peer_sig_pk_len,
                             link->peer_pq_pk, link->peer_pq_pk_len,
                             &link->peer, now);
    }
    node->key_gossip_all = 1;
    link->up = 1;
    memset(&event, 0, sizeof(event));
    event.kind = JNET_ROUTE_EV_LINK_UP;
    event.now_ms = now;
    event.link = link->id;
    event.peer = link->peer;
    if (node_dispatch(node, &event) != JNET_OK) {
        if (!was_up) {
            link->up = 0;
        }
        return;
    }
    if (!was_up) {
        ++node->peer_count;
        node_event_emit(node, JNET_NODE_EVENT_LINK_UP, &link->peer, NULL,
                        link->id, 0, 0, 0);
        JNET_TRACE_ID_AT(now, "link_up", &link->peer);
        if (node->cfg.on_peer != NULL) {
            node->cfg.on_peer(node->cfg.ctx, &link->peer, 1);
        }
    }
    /*
     * Bring late joiners up to date. The set is advisory and signed, so a
     * peer that already knows an id simply ignores the duplicate.
     */
    {
        size_t i;

        for (i = 0; i < node->revoked_count; ++i) {
            const node_revocation *rev = &node->revoked[i];
            const node_key *key;

            if (jnet_node_id_equal(&link->peer, &rev->id)) {
                continue;
            }
            /*
             * A late joiner may not have the revoked id's key yet, so send
             * the self-certifying key record first. Without it the advisory
             * cannot be verified and is (correctly) dropped.
             */
            key = node_find_key_entry(node, &rev->id);
            if (key != NULL) {
                node_send_key(node, &link->peer, key->sig_pk, key->sig_pk_len,
                              key->pq_pk, key->pq_pk_len);
            } else if (jnet_node_id_equal(&rev->id, &node->self) &&
                       node->cfg.identity != NULL) {
                const jnet_identity *self = node->cfg.identity;

                node_send_key(node, &link->peer, self->sig_pk,
                              self->sig_pk_len, self->pq_pk,
                              self->pq_pk_len);
            } else {
                continue;
            }
            node_send_revocation_to(node, &link->peer, rev);
        }
    }
}

static void node_tcp_state(void *ctx, const jnet_node_id *peer, int established)
{
    node_link *link = (node_link *)ctx;
    jnet_node *node = link->owner;

    if (established && peer != NULL) {
        node_link_up(node, link, peer);
    } else {
        node_link_down(node, link, node_now(node));
    }
}

static int node_link_rate_allow(uint32_t *tokens, jnet_time_ms *last,
                                uint16_t pps, jnet_time_ms now)
{
    if (pps == 0) {
        return 1;
    }
    if (*last == 0) {
        *last = now;
        *tokens = pps;
    } else if (now > *last) {
        uint64_t elapsed = now - *last;
        uint64_t add = (elapsed * pps) / 1000u;

        if (add != 0) {
            uint64_t total = (uint64_t)*tokens + add;

            *tokens = total > pps ? pps : (uint32_t)total;
            *last += (jnet_time_ms)((add * 1000u) / pps);
        }
    }
    if (*tokens == 0) {
        return 0;
    }
    --*tokens;
    return 1;
}

static void node_tcp_message(void *ctx, const jnet_node_id *peer,
                             const uint8_t *data, size_t len)
{
    node_link *link = (node_link *)ctx;
    jnet_node *node = link->owner;
    jnet_route_event event;
    jnet_time_ms now;

    (void)peer;
    if (link->blocked ||
        (link->has_peer && jnet_node_peer_blocked(node, &link->peer))) {
        return;
    }
    if (!link->up || link->id == JNET_LINK_NONE) {
        return;
    }
    now = node_now(node);
    node_event_emit(node, JNET_NODE_EVENT_LINK_RECV,
                    link->has_peer ? &link->peer : NULL, &node->self,
                    link->id, 0, len, node_packet_class(data, len));
    link->bytes_received += len;
    link->last_rx_ms = now;
    if (node_is_ctrl(data, len)) {
        uint64_t nonce = node_read_u64(data + 5);

        if (data[4] == NODE_CTRL_PING) {
            (void)node_send_ctrl(link, NODE_CTRL_PONG, nonce);
        } else if (data[4] == NODE_CTRL_PONG && link->ping_pending &&
                   nonce == link->ping_nonce) {
            jnet_time_ms delta = now - link->ping_sent_ms;
            uint32_t rtt = delta > 0 ? (uint32_t)delta : 1u;

            link->rtt_ms = link->rtt_ms == 0
                               ? rtt
                               : (link->rtt_ms * 7u + rtt) / 8u;
            link->ping_pending = 0;
        }
        return;
    }
    if (len >= 2u && data[0] == NODE_IW_MAGIC) {
        uint8_t type = data[1];

        if (type == NODE_IW_PROTO_ANNOUNCE ||
            type == NODE_IW_PROTO_BLOOM ||
            type == NODE_IW_ROUTER_INFO ||
            type == NODE_IW_ANNOUNCE_SIG) {
            ++node->announces_seen;
            if (!node_link_rate_allow(&link->announce_tokens,
                                      &link->announce_last_ms,
                                      node->cfg.rate_limit_announce_pps, now)) {
                ++node->announces_dropped;
                return;
            }
        } else if (type == NODE_IW_PROTO_PATH_LOOKUP ||
                   type == NODE_IW_PROTO_PATH_NOTIFY ||
                   type == NODE_IW_PROTO_PATH_BROKEN) {
            ++node->lookups_seen;
            if (!node_link_rate_allow(&link->lookup_tokens,
                                      &link->lookup_last_ms,
                                      node->cfg.rate_limit_lookup_pps, now)) {
                ++node->lookups_dropped;
                return;
            }
        }
    }
    memset(&event, 0, sizeof(event));
    event.kind = JNET_ROUTE_EV_RECV;
    event.now_ms = now;
    event.link = link->id;
    event.peer = link->peer;
    event.data = data;
    event.len = len;
    (void)node_dispatch(node, &event);
}

jnet_status jnet_node_route_input(jnet_node *node, jnet_link_id link_id,
                                  const uint8_t *data, size_t len)
{
    node_link *link;

    if (node == NULL || data == NULL || len == 0u) {
        return JNET_ERR_INVALID;
    }
    link = node_link_by_id(node, link_id);
    if (link == NULL || !link->up || !link->has_peer) {
        return JNET_ERR_NOT_FOUND;
    }
    node_tcp_message(link, &link->peer, data, len);
    return JNET_OK;
}

static void node_transport_close(void *ctx, const jnet_node_id *peer,
                                 int error)
{
    node_link *link = (node_link *)ctx;
    jnet_node *node = link->owner;

    (void)peer;
    (void)error;
    node_link_down(node, link, node_now(node));
    if (link->outbound) {
        /* The transport handle stays alive and reconnects. */
        return;
    }
    /* An inbound transport owns itself after this callback. */
    link->conn = NULL;
    node_link_release(link);
}

static void *node_accept(void *ctx, jnet_transport_conn *conn)
{
    jnet_node *node = (jnet_node *)ctx;
    node_link *link = node_link_alloc(node);

    if (link == NULL) {
        return NULL;
    }
    link->conn = conn;
    link->outbound = 0;
    link->transport = node->cfg.transport;
    return link;
}


jnet_status jnet_node_listen(jnet_node *node, uint16_t port,
                             uint16_t *bound_port)
{
    jnet_transport_listen_config config;
    jnet_transport_listener *listener = NULL;
    uint16_t bound = 0;
    jnet_status status;

    if (node == NULL || node->listener != NULL) {
        return JNET_ERR_INVALID;
    }
    memset(&config, 0, sizeof(config));
    config.reactor = node->cfg.reactor;
    config.io = node->cfg.io;
    config.use_readiness = node->cfg.use_readiness;
    config.identity = node->cfg.identity;
    config.kem_alg = node->cfg.kem_alg;
    config.aead_alg = node->cfg.aead_alg;
    config.hash_alg = node->cfg.hash_alg;
    config.kdf_alg = node->cfg.kdf_alg;
    config.port = port;
    config.backlog = node->cfg.backlog;
    config.bind_any = node->cfg.bind_any;
    config.idle_timeout_ms = node->cfg.idle_timeout_ms;
    config.handshake_timeout_ms = node->cfg.handshake_timeout_ms;
    config.rekey_interval_ms = node->cfg.rekey_interval_ms;
    config.on_accept = node_accept;
    config.on_message = node_tcp_message;
    config.on_state = node_tcp_state;
    config.on_close = node_transport_close;
    config.ctx = node;
    status = jnet_transport_listen(jnet_transport_ops_for(node->cfg.transport),
                                   &config, &listener, &bound);
    if (status != JNET_OK) {
        return status;
    }
    node->listener = listener;
    node->bound_port = bound;
    if (bound_port != NULL) {
        *bound_port = bound;
    }
    return JNET_OK;
}

static jnet_status node_add_peer(jnet_node *node, const char *host,
                                 uint16_t port)
{
    node_link *link;
    jnet_transport_conn_config config;
    jnet_transport_conn *conn = NULL;
    jnet_status status;
    size_t i;

    if (node == NULL || host == NULL || port == 0 || host[0] == '\0') {
        return JNET_ERR_INVALID;
    }
    if (strlen(host) >= sizeof(node->links[0].host)) {
        return JNET_ERR_LIMIT;
    }
    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        node_link *existing = &node->links[i];

        if (existing->used && existing->outbound &&
            existing->port == port && strcmp(existing->host, host) == 0) {
            return JNET_OK;
        }
    }
    link = node_link_alloc(node);
    if (link == NULL) {
        return JNET_ERR_FULL;
    }
    memset(&config, 0, sizeof(config));
    config.reactor = node->cfg.reactor;
    config.io = node->cfg.io;
    config.use_readiness = node->cfg.use_readiness;
    config.identity = node->cfg.identity;
    config.initiator = 1;
    config.kem_alg = node->cfg.kem_alg;
    config.aead_alg = node->cfg.aead_alg;
    config.hash_alg = node->cfg.hash_alg;
    config.kdf_alg = node->cfg.kdf_alg;
    config.host = host;
    config.port = port;
    config.reconnect_ms = node->cfg.reconnect_ms;
    config.reconnect_max_ms = node->cfg.reconnect_max_ms;
    config.keepalive_ms = node->cfg.keepalive_ms;
    config.idle_timeout_ms = node->cfg.idle_timeout_ms;
    config.handshake_timeout_ms = node->cfg.handshake_timeout_ms;
    config.rekey_interval_ms = node->cfg.rekey_interval_ms;
    config.on_message = node_tcp_message;
    config.on_state = node_tcp_state;
    config.on_close = node_transport_close;
    config.ctx = link;
    if (node->listener != NULL &&
        node->cfg.transport == JNET_TRANSPORT_UDP) {
        status = jnet_transport_listener_connect(node->listener, &config,
                                                 &conn);
    } else {
        status = jnet_transport_connect(
            jnet_transport_ops_for(node->cfg.transport), &config, &conn);
    }
    if (status != JNET_OK) {
        node_link_release(link);
        return status;
    }
    link->conn = conn;
    link->outbound = 1;
    link->transport = node->cfg.transport;
    link->port = port;
    memcpy(link->host, host, strlen(host) + 1);
    return JNET_OK;
}

jnet_status jnet_node_connect(jnet_node *node, const char *host, uint16_t port)
{
    return node_add_peer(node, host, port);
}

jnet_status jnet_node_add_peer(jnet_node *node, const char *host, uint16_t port)
{
    return node_add_peer(node, host, port);
}

jnet_status jnet_node_remove_peer(jnet_node *node, const char *host,
                                  uint16_t port)
{
    size_t i;

    if (node == NULL || host == NULL || port == 0) {
        return JNET_ERR_INVALID;
    }
    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        node_link *link = &node->links[i];

        if (link->used && link->outbound && link->port == port &&
            strcmp(link->host, host) == 0) {
            jnet_transport_conn *conn = link->conn;

            link->conn = NULL;
            jnet_transport_conn_destroy(conn);
            node_link_down(node, link, node_now(node));
            node_link_release(link);
            return JNET_OK;
        }
    }
    return JNET_ERR_NOT_FOUND;
}


void node_close_blocked(jnet_node *node)
{
    size_t i;

    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        node_link *link = &node->links[i];

        if (!link->used || !link->blocked) {
            continue;
        }
        if (link->conn != NULL) {
            jnet_transport_conn *conn = link->conn;

            link->conn = NULL;
            jnet_transport_conn_destroy(conn);
        }
        if (link->up) {
            node_link_down(node, link, node_now(node));
        }
        node_link_release(link);
    }
}
