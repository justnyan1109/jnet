#include "node_internal.h"

#include <string.h>

void node_event_emit(jnet_node *node, uint8_t type,
                            const jnet_node_id *src, const jnet_node_id *dst,
                            uint16_t link, uint16_t status, size_t len,
                            uint8_t packet_class)
{
    node_event *ev;

    if (node == NULL) {
        return;
    }
    ev = &node->events[++node->event_seq % NODE_EVENT_MAX];
    memset(ev, 0, sizeof(*ev));
    ev->seq = node->event_seq;
    ev->at = node_now(node);
    ev->type = type;
    if (src != NULL) {
        ev->src = *src;
    }
    if (dst != NULL) {
        ev->dst = *dst;
    }
    ev->link = link;
    ev->status = status;
    ev->len = len;
    ev->packet_class = packet_class;
}
