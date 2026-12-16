#include "node_internal.h"

#include <string.h>

#include "jnet/profile.h"

jnet_status jnet_node_tick(jnet_node *node, jnet_time_ms now_ms)
{
    jnet_route_event event;
    jnet_status status;
    size_t i;
    uint64_t t0 = JNET_PROF_T0();

    if (node == NULL) {
        return JNET_ERR_INVALID;
    }
    node->now_ms = now_ms;
    node->tick_seen = 1;
    node_close_blocked(node);
    node_close_duplicates(node);
    memset(&event, 0, sizeof(event));
    event.kind = JNET_ROUTE_EV_TICK;
    event.now_ms = now_ms;
    status = node_dispatch(node, &event);
    if (status != JNET_OK) {
        JNET_PROF_TIME(JNET_PROF_TICK, t0);
        JNET_PROF_ADD(JNET_PROF_TICK, 1, 0);
        return status;
    }
    node_rawq_flush(node);
    node_ctl_flush(node);
    if (node->ctl_resp_pending) {
        jnet_status send_status =
            node->ctl_resp_e2e
                ? jnet_node_send(node, &node->ctl_resp_dst, node->ctl_resp,
                                 node->ctl_resp_len)
                : node_send_raw(node, &node->ctl_resp_dst, node->ctl_resp,
                                node->ctl_resp_len);
        if (send_status == JNET_OK || send_status == JNET_ERR_INVALID ||
            send_status == JNET_ERR_LIMIT || send_status == JNET_ERR_NOT_FOUND ||
            send_status == JNET_ERR_UNSUPPORTED) {
            node->ctl_resp_pending = 0;
        }
    }
    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        node_link *link = &node->links[i];

        if (!link->used || !link->up) {
            continue;
        }
        node_link_txq_drain(link);
        if (node->cfg.rtt_interval_ms == 0) {
            continue;
        }
        if (link->ping_pending) {
            if (now_ms >= link->ping_sent_ms &&
                now_ms - link->ping_sent_ms >
                    3u * node->cfg.rtt_interval_ms) {
                link->ping_pending = 0;
            }
        } else if (now_ms >= link->last_ping_ms &&
                   now_ms - link->last_ping_ms >=
                       node->cfg.rtt_interval_ms) {
            link->ping_nonce = (uint64_t)now_ms * 1000u + i;
            link->ping_sent_ms = now_ms;
            link->last_ping_ms = now_ms;
            if (node_send_ctrl(link, NODE_CTRL_PING, link->ping_nonce)) {
                link->ping_pending = 1;
            }
        }
    }
    node_sessions_tick(node, now_ms);
    node_map_tick(node, now_ms);
    node_stream_tick(node, now_ms);
    node_delayed_tick(node, now_ms);
    node_delivery_tick(node, now_ms);
    node_receipt_tick(node);
    node_cover_tick(node, now_ms);
    node_e2e_flush(node, now_ms);
    node_nat_tick(node, now_ms);
    node_gossip_tick(node, now_ms);
    node_rawq_flush(node);
    JNET_PROF_TIME(JNET_PROF_TICK, t0);
    JNET_PROF_ADD(JNET_PROF_TICK, 1, 0);
    return JNET_OK;
}

jnet_status jnet_node_poll(jnet_node *node, jnet_time_ms now_ms,
                           unsigned budget)
{
    jnet_status status;
    unsigned i;

    if (node == NULL || node->cfg.reactor == NULL) {
        return JNET_ERR_INVALID;
    }
    status = jnet_node_tick(node, now_ms);
    if (status != JNET_OK) {
        return status;
    }
    for (i = 0; i < budget; ++i) {
        status = jnet_reactor_run_once(node->cfg.reactor, 0);
        if (status != JNET_OK) {
            return status;
        }
        node_rawq_flush(node);
    }
    return JNET_OK;
}
