#include "node_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const jnet_map_entry *node_map_find(const jnet_map_entry *entries,
                                           size_t count,
                                           const jnet_node_id *id)
{
    size_t i;

    for (i = 0; i < count; ++i) {
        if (jnet_node_id_equal(&entries[i].id, id)) {
            return &entries[i];
        }
    }
    return NULL;
}

void node_map_tick(jnet_node *node, jnet_time_ms now)
{
    jnet_map_entry cur[JNET_NODE_MAX_LINKS];
    size_t count;
    size_t i;

    if (node->cfg.on_map_event == NULL) {
        return;
    }
    if (node->last_map_ms != 0 && now - node->last_map_ms < 500u) {
        return;
    }
    node->last_map_ms = now;
    count = jnet_node_map_snapshot(node, cur, JNET_NODE_MAX_LINKS);
    if (count > JNET_NODE_MAX_LINKS) {
        count = JNET_NODE_MAX_LINKS;
    }
    if (!node->map_prev_valid) {
        for (i = 0; i < count; ++i) {
            node->cfg.on_map_event(node->cfg.ctx, JNET_MAP_NODE_ADDED, &cur[i]);
        }
    } else {
        for (i = 0; i < count; ++i) {
            const jnet_map_entry *old =
                node_map_find(node->map_prev, node->map_prev_count, &cur[i].id);

            if (old == NULL) {
                node->cfg.on_map_event(node->cfg.ctx, JNET_MAP_NODE_ADDED,
                                       &cur[i]);
                continue;
            }
            if (old->coords_len != cur[i].coords_len ||
                memcmp(old->coords, cur[i].coords,
                       (size_t)cur[i].coords_len * sizeof(uint64_t)) != 0) {
                node->cfg.on_map_event(node->cfg.ctx,
                                       JNET_MAP_COORDS_CHANGED, &cur[i]);
            }
            if (!jnet_node_id_equal(&old->parent, &cur[i].parent) ||
                !jnet_node_id_equal(&old->root, &cur[i].root)) {
                node->cfg.on_map_event(node->cfg.ctx,
                                       JNET_MAP_PARENT_CHANGED, &cur[i]);
            }
            if ((old->flags & (JNET_MAP_FLAG_PEER | JNET_MAP_FLAG_UP |
                               JNET_MAP_FLAG_KNOWN |
                               JNET_MAP_FLAG_CAP_MASK)) !=
                (cur[i].flags & (JNET_MAP_FLAG_PEER | JNET_MAP_FLAG_UP |
                                 JNET_MAP_FLAG_KNOWN |
                                 JNET_MAP_FLAG_CAP_MASK))) {
                node->cfg.on_map_event(node->cfg.ctx, JNET_MAP_NODE_UPDATED,
                                       &cur[i]);
            }
        }
        for (i = 0; i < node->map_prev_count; ++i) {
            if (node_map_find(cur, count, &node->map_prev[i].id) == NULL) {
                node->cfg.on_map_event(node->cfg.ctx, JNET_MAP_NODE_REMOVED,
                                       &node->map_prev[i]);
            }
        }
    }
    memcpy(node->map_prev, cur, count * sizeof(cur[0]));
    node->map_prev_count = count;
    node->map_prev_valid = 1;
}

void node_delayed_tick(jnet_node *node, jnet_time_ms now)
{
    size_t i;

    for (i = 0; i < JNET_NODE_MAX_DELAYED; ++i) {
        node_delayed *d = &node->delayed[i];
        jnet_status status;

        if (!d->used || now < d->due_ms) {
            continue;
        }
        status = jnet_node_send_channel(node, &d->dst, d->channel, d->data,
                                        d->len);
        if (status == JNET_ERR_AGAIN || status == JNET_ERR_FULL) {
            d->due_ms = now + 20u;
            continue;
        }
        if (d->data != NULL) {
            free(d->data);
        }
        memset(d, 0, sizeof(*d));
    }
}

void node_cover_tick(jnet_node *node, jnet_time_ms now)
{
    size_t interval = (size_t)node->cfg.cover_interval_ms;
    size_t size;
    size_t i;

    if (interval == 0) {
        return;
    }
    if (node->last_cover_ms != 0 && now - node->last_cover_ms < interval) {
        return;
    }
    size = node->cfg.cover_size != 0 ? node->cfg.cover_size : 512u;
    if (size > JNET_SESSION_MAX_PAYLOAD - JNET_CHANNEL_HEADER_SIZE) {
        size = JNET_SESSION_MAX_PAYLOAD - JNET_CHANNEL_HEADER_SIZE;
    }
    for (i = 0; i < JNET_NODE_MAX_LINKS; ++i) {
        node_link *link = &node->links[i];
        uint8_t *payload;

        if (!link->used || !link->up || !link->has_peer ||
            (!node->cfg.disable_e2e &&
             !jnet_node_session_is_established(node, &link->peer))) {
            continue;
        }
        payload = (uint8_t *)malloc(size != 0 ? size : 1u);
        if (payload == NULL) {
            continue;
        }
        if (jnet_crypto_random(payload, size) != JNET_OK) {
            memset(payload, 0, size);
        }
        (void)jnet_node_send_channel(node, &link->peer,
                                     JNET_NODE_CHANNEL_COVER, payload, size);
        free(payload);
    }
    node->last_cover_ms = now;
}
