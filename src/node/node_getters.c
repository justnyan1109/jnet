#include "node_internal.h"

#include <string.h>

#include "jnet/address.h"

size_t jnet_node_event_list(const jnet_node *node, uint64_t since,
                            jnet_node_event *out, size_t max, uint64_t *last)
{
    uint64_t first;
    uint64_t seq;
    size_t count = 0;

    if (last != NULL) {
        *last = node != NULL ? node->event_seq : 0;
    }
    if (node == NULL || node->event_seq == 0) {
        return 0;
    }
    first = node->event_seq >= NODE_EVENT_MAX
                ? node->event_seq - NODE_EVENT_MAX + 1u
                : 1u;
    if (since + 1u < first) {
        since = first - 1u;
    }
    for (seq = since + 1u; seq <= node->event_seq; ++seq) {
        const node_event *ev = &node->events[seq % NODE_EVENT_MAX];

        if (ev->seq != seq) {
            continue;
        }
        if (out != NULL && count < max) {
            jnet_node_event *dst = &out[count];

            memset(dst, 0, sizeof(*dst));
            dst->seq = ev->seq;
            dst->at = ev->at;
            dst->type = ev->type;
            dst->src = ev->src;
            dst->dst = ev->dst;
            dst->link = ev->link;
            dst->status = ev->status;
            dst->len = ev->len;
            dst->packet_class = ev->packet_class;
        }
        ++count;
    }
    return count;
}

jnet_node_rate_stats jnet_node_get_rate_stats(const jnet_node *node)
{
    jnet_node_rate_stats stats;

    memset(&stats, 0, sizeof(stats));
    if (node != NULL) {
        stats.candidates_seen = node->nat_stats.candidates_seen;
        stats.candidates_dropped = node->nat_stats.candidates_dropped;
        stats.keys_seen = node->keys_seen;
        stats.keys_dropped = node->keys_dropped;
        stats.lookups_seen = node->lookups_seen;
        stats.lookups_dropped = node->lookups_dropped;
        stats.announces_seen = node->announces_seen;
        stats.announces_dropped = node->announces_dropped;
    }
    return stats;
}

const jnet_node_id *jnet_node_local_id(const jnet_node *node)
{
    return node != NULL ? &node->self : NULL;
}

uint16_t jnet_node_bound_port(const jnet_node *node)
{
    return node != NULL ? node->bound_port : 0;
}

size_t jnet_node_peer_count(const jnet_node *node)
{
    return node != NULL ? node->peer_count : 0;
}

size_t jnet_node_link_count(const jnet_node *node)
{
    size_t count = 0;
    size_t i;

    if (node == NULL) {
        return 0;
    }
    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        if (node->links[i].used) {
            ++count;
        }
    }
    return count;
}

jnet_status jnet_node_address(const jnet_node *node, char *out, size_t cap)
{
    if (node == NULL) {
        return JNET_ERR_INVALID;
    }
    return jnet_address_format(&node->self, out, cap);
}

jnet_status jnet_node_ipv6(const jnet_node *node, uint8_t out[16])
{
    if (node == NULL) {
        return JNET_ERR_INVALID;
    }
    if (node->cfg.address_prefix_bits == 0) {
        return jnet_address_ipv6(&node->self, out);
    }
    return jnet_address_ipv6_ex(&node->self, node->cfg.address_prefix,
                                node->cfg.address_prefix_bits, out);
}
