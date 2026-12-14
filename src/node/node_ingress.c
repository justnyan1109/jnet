#include "node_internal.h"

#include <string.h>

static int node_is_ctrl(const uint8_t *data, size_t len)
{
    return data != NULL && len == NODE_CTRL_LEN &&
           data[0] == NODE_CTRL_MAGIC0 && data[1] == NODE_CTRL_MAGIC1 &&
           data[2] == NODE_CTRL_MAGIC2 && data[3] == NODE_CTRL_MAGIC3;
}

void node_tcp_message(void *ctx, const jnet_node_id *peer,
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
            if (!node_rate_allow(&link->announce_rate,
                                 node->cfg.rate_limit_announce_pps, now)) {
                ++node->announces_dropped;
                return;
            }
        } else if (type == NODE_IW_PROTO_PATH_LOOKUP ||
                   type == NODE_IW_PROTO_PATH_NOTIFY ||
                   type == NODE_IW_PROTO_PATH_BROKEN) {
            ++node->lookups_seen;
            if (!node_rate_allow(&link->lookup_rate,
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
