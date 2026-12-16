#include "node_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static jnet_time_ms node_delivery_timeout(const jnet_node *node)
{
    return node->cfg.delivery_timeout_ms != 0
               ? node->cfg.delivery_timeout_ms
               : (jnet_time_ms)NODE_DELIVERY_TIMEOUT_MS;
}

jnet_status jnet_node_send_channel_delayed(jnet_node *node,
                                           const jnet_node_id *dst,
                                           jnet_channel channel,
                                           const uint8_t *data, size_t len,
                                           jnet_time_ms delay_ms)
{
    size_t i;
    node_delayed *slot = NULL;
    uint8_t *copy;

    if (node == NULL || dst == NULL || (data == NULL && len != 0) ||
        channel == JNET_CHANNEL_RAW || channel == JNET_NODE_CHANNEL_COVER ||
        len > JNET_NODE_DELAY_MAX) {
        return JNET_ERR_INVALID;
    }
    if (delay_ms == 0) {
        return jnet_node_send_channel(node, dst, channel, data, len);
    }
    for (i = 0; i < JNET_NODE_MAX_DELAYED; ++i) {
        if (!node->delayed[i].used) {
            slot = &node->delayed[i];
            break;
        }
    }
    if (slot == NULL) {
        return JNET_ERR_FULL;
    }
    copy = (uint8_t *)malloc(len != 0 ? len : 1u);
    if (copy == NULL) {
        return JNET_ERR_NOMEM;
    }
    if (len != 0) {
        memcpy(copy, data, len);
    }
    slot->used = 1;
    slot->dst = *dst;
    slot->channel = channel;
    slot->data = copy;
    slot->len = len;
    slot->due_ms = node_now(node) + delay_ms;
    return JNET_OK;
}

static node_delivery *node_delivery_find(jnet_node *node, uint64_t id)
{
    size_t i;

    for (i = 0; i < NODE_MAX_DELIVERY; ++i) {
        if (node->deliveries[i].used && node->deliveries[i].id == id) {
            return &node->deliveries[i];
        }
    }
    return NULL;
}

static void node_delivery_clear(node_delivery *d)
{
    memset(d, 0, sizeof(*d));
}

static void node_queue_receipt(jnet_node *node, const jnet_node_id *origin,
                               uint64_t id)
{
    size_t i;

    for (i = 0; i < NODE_MAX_DELIVERY; ++i) {
        if (!node->receipts[i].used) {
            node->receipts[i].used = 1;
            node->receipts[i].origin = *origin;
            node->receipts[i].id = id;
            return;
        }
    }
}

int node_track_input(jnet_node *node, const jnet_node_id *peer,
                            const uint8_t *data, size_t len)
{
    if (data == NULL || len < 12u) {
        return 1;
    }
    if (data[0] == NODE_RECEIPT_MAGIC0 && data[1] == NODE_RECEIPT_MAGIC1 &&
        data[2] == NODE_RECEIPT_MAGIC2 && data[3] == NODE_RECEIPT_MAGIC3) {
        uint64_t id = node_read_u64(data + 4);
        node_delivery *d = node_delivery_find(node, id);

        if (d != NULL && len == 12u && peer != NULL &&
            jnet_node_id_equal(peer, &d->dst)) {
            jnet_node_delivery_cb cb = d->cb;
            void *ctx = d->ctx;
            jnet_node_id dst = d->dst;

            node_delivery_clear(d);
            if (cb != NULL) {
                cb(ctx, &dst, id, JNET_OK);
            }
        }
        return 1;
    }
    if (data[0] == NODE_TRACK_MAGIC0 && data[1] == NODE_TRACK_MAGIC1 &&
        data[2] == NODE_TRACK_MAGIC2 && data[3] == NODE_TRACK_MAGIC3) {
        jnet_node_id origin;
        jnet_channel channel;
        uint64_t id;
        size_t pos = 4;
        size_t plen;

        if (len < 4u + JNET_NODE_ID_SIZE + 8u + 2u) {
            return 1;
        }
        memcpy(origin.bytes, data + pos, JNET_NODE_ID_SIZE);
        pos += JNET_NODE_ID_SIZE;
        id = node_read_u64(data + pos);
        pos += 8;
        channel = (jnet_channel)(((uint16_t)data[pos] << 8) | data[pos + 1]);
        pos += 2;
        plen = len - pos;
        if (plen > JNET_NODE_TRACKED_MAX || peer == NULL ||
            !jnet_node_id_equal(&origin, peer)) {
            return 1;
        }
        if (node->cfg.on_channel_message != NULL) {
            node->cfg.on_channel_message(node->cfg.ctx, &origin, channel,
                                         data + pos, plen);
        }
        node_queue_receipt(node, &origin, id);
        return 1;
    }
    return 1;
}

void node_receipt_tick(jnet_node *node)
{
    size_t i;

    for (i = 0; i < NODE_MAX_DELIVERY; ++i) {
        node_receipt *r = &node->receipts[i];
        uint8_t receipt[12];
        jnet_status status;

        if (!r->used) {
            continue;
        }
        receipt[0] = NODE_RECEIPT_MAGIC0;
        receipt[1] = NODE_RECEIPT_MAGIC1;
        receipt[2] = NODE_RECEIPT_MAGIC2;
        receipt[3] = NODE_RECEIPT_MAGIC3;
        node_write_u64(receipt + 4, r->id);
        status = jnet_node_send_channel(node, &r->origin,
                                        JNET_NODE_CHANNEL_RECEIPT, receipt,
                                        sizeof(receipt));
        if (status == JNET_ERR_AGAIN || status == JNET_ERR_FULL) {
            continue;
        }
        memset(r, 0, sizeof(*r));
    }
}

void node_delivery_tick(jnet_node *node, jnet_time_ms now)
{
    size_t i;

    for (i = 0; i < NODE_MAX_DELIVERY; ++i) {
        node_delivery *d = &node->deliveries[i];

        if (!d->used || now < d->expires) {
            continue;
        }
        {
            jnet_node_delivery_cb cb = d->cb;
            void *ctx = d->ctx;
            jnet_node_id dst = d->dst;
            uint64_t id = d->id;

            node_delivery_clear(d);
            if (cb != NULL) {
                cb(ctx, &dst, id, JNET_ERR_TIMEOUT);
            }
        }
    }
}

jnet_status jnet_node_send_channel_tracked(
    jnet_node *node, const jnet_node_id *dst, jnet_channel channel,
    const uint8_t *data, size_t len, uint64_t *message_id,
    jnet_node_delivery_cb cb, void *cb_ctx)
{
    uint8_t *frame;
    size_t total;
    uint64_t id;
    node_delivery *slot = NULL;
    jnet_status status;

    if (message_id != NULL) {
        *message_id = 0;
    }
    if (node == NULL || dst == NULL || (data == NULL && len != 0) ||
        len > JNET_NODE_TRACKED_MAX || channel == JNET_CHANNEL_RAW ||
        channel == JNET_NODE_CHANNEL_COVER ||
        channel == JNET_NODE_CHANNEL_PATH ||
        channel == JNET_NODE_CHANNEL_RECEIPT ||
        channel == JNET_NODE_CHANNEL_STREAM) {
        return JNET_ERR_INVALID;
    }
    id = ++node->next_delivery_id;
    if (id == 0) {
        id = ++node->next_delivery_id;
    }
    if (cb != NULL) {
        size_t i;

        for (i = 0; i < NODE_MAX_DELIVERY; ++i) {
            if (!node->deliveries[i].used) {
                slot = &node->deliveries[i];
                break;
            }
        }
        if (slot == NULL) {
            return JNET_ERR_FULL;
        }
        slot->used = 1;
        slot->dst = *dst;
        slot->id = id;
        slot->expires = node_now(node) + node_delivery_timeout(node);
        slot->cb = cb;
        slot->ctx = cb_ctx;
    }
    total = 4u + JNET_NODE_ID_SIZE + 8u + 2u + len;
    frame = (uint8_t *)malloc(total);
    if (frame == NULL) {
        if (slot != NULL) {
            node_delivery_clear(slot);
        }
        return JNET_ERR_NOMEM;
    }
    frame[0] = NODE_TRACK_MAGIC0;
    frame[1] = NODE_TRACK_MAGIC1;
    frame[2] = NODE_TRACK_MAGIC2;
    frame[3] = NODE_TRACK_MAGIC3;
    memcpy(frame + 4, node->self.bytes, JNET_NODE_ID_SIZE);
    node_write_u64(frame + 4 + JNET_NODE_ID_SIZE, id);
    frame[4 + JNET_NODE_ID_SIZE + 8] = (uint8_t)(channel >> 8);
    frame[4 + JNET_NODE_ID_SIZE + 9] = (uint8_t)channel;
    if (len != 0) {
        memcpy(frame + 4 + JNET_NODE_ID_SIZE + 10, data, len);
    }
    status = jnet_node_send_channel(node, dst, JNET_NODE_CHANNEL_RECEIPT,
                                    frame, total);
    free(frame);
    if (status != JNET_OK && slot != NULL) {
        node_delivery_clear(slot);
    }
    if (message_id != NULL) {
        *message_id = id;
    }
    return status;
}

static jnet_time_ms node_path_delay(const jnet_node *node)
{
    uint32_t r = 0;
    jnet_time_ms max = node->cfg.path_delay_max_ms;

    if (max == 0) {
        return 0;
    }
    if (jnet_crypto_random((uint8_t *)&r, sizeof(r)) != JNET_OK) {
        return 0;
    }
    if (max >= (jnet_time_ms)UINT32_MAX) {
        /* Avoid max+1 wrapping to zero in uint32_t. */
        return (jnet_time_ms)((uint64_t)r % ((uint64_t)UINT32_MAX + 1u));
    }
    return (jnet_time_ms)(r % ((uint32_t)max + 1u));
}

static jnet_status node_path_send(jnet_node *node,
                                  const jnet_node_id *path, size_t path_len,
                                  const jnet_node_id *origin,
                                  uint64_t track_id, jnet_channel channel,
                                  const uint8_t *data, size_t len,
                                  int allow_delay)
{
    uint8_t frame[NODE_PATH_HEADER + JNET_NODE_MAX_PATH * JNET_NODE_ID_SIZE +
                  4u + JNET_NODE_PATH_MAX];
    size_t pos = 0;
    size_t i;

    if (path_len == 0 || path_len > JNET_NODE_MAX_PATH ||
        len > JNET_NODE_PATH_MAX || (data == NULL && len != 0)) {
        return JNET_ERR_INVALID;
    }
    frame[pos++] = NODE_PATH_MAGIC0;
    frame[pos++] = NODE_PATH_MAGIC1;
    frame[pos++] = NODE_PATH_MAGIC2;
    frame[pos++] = NODE_PATH_MAGIC3;
    frame[pos++] = 2u;
    memcpy(frame + pos, origin->bytes, JNET_NODE_ID_SIZE);
    pos += JNET_NODE_ID_SIZE;
    node_write_u64(frame + pos, track_id);
    pos += 8;
    frame[pos++] = (uint8_t)path_len;
    for (i = 0; i < path_len; ++i) {
        memcpy(frame + pos, path[i].bytes, JNET_NODE_ID_SIZE);
        pos += JNET_NODE_ID_SIZE;
    }
    frame[pos++] = (uint8_t)(channel >> 8);
    frame[pos++] = (uint8_t)channel;
    frame[pos++] = (uint8_t)(len >> 8);
    frame[pos++] = (uint8_t)len;
    if (len != 0) {
        memcpy(frame + pos, data, len);
        pos += len;
    }
    if (allow_delay) {
        jnet_time_ms delay = node_path_delay(node);

        if (delay != 0 &&
            jnet_node_send_channel_delayed(node, &path[0], JNET_NODE_CHANNEL_PATH,
                                           frame, pos, delay) == JNET_OK) {
            return JNET_OK;
        }
    }
    return jnet_node_send_channel(node, &path[0], JNET_NODE_CHANNEL_PATH,
                                  frame, pos);
}

int node_path_input(jnet_node *node, const jnet_node_id *peer,
                           const uint8_t *data, size_t len)
{
    jnet_node_id path[JNET_NODE_MAX_PATH];
    jnet_node_id origin;
    uint64_t track_id;
    jnet_channel channel;
    size_t path_len;
    size_t pos = 0;
    size_t plen;
    size_t i;

    if (peer == NULL || len < NODE_PATH_HEADER || data == NULL ||
        data[0] != NODE_PATH_MAGIC0 || data[1] != NODE_PATH_MAGIC1 ||
        data[2] != NODE_PATH_MAGIC2 || data[3] != NODE_PATH_MAGIC3 ||
        data[4] != 2u) {
        return 1;
    }
    pos = 5;
    memcpy(origin.bytes, data + pos, JNET_NODE_ID_SIZE);
    pos += JNET_NODE_ID_SIZE;
    track_id = node_read_u64(data + pos);
    pos += 8;
    path_len = data[pos++];
    if (path_len == 0 || path_len > JNET_NODE_MAX_PATH ||
        pos + path_len * JNET_NODE_ID_SIZE + 4u > len) {
        return 1;
    }
    for (i = 0; i < path_len; ++i) {
        memcpy(path[i].bytes, data + pos, JNET_NODE_ID_SIZE);
        pos += JNET_NODE_ID_SIZE;
        if (i != 0 && jnet_node_id_equal(&path[i], &node->self)) {
            return 1;
        }
    }
    channel = (jnet_channel)(((uint16_t)data[pos] << 8) | data[pos + 1]);
    pos += 2;
    plen = ((size_t)data[pos] << 8) | data[pos + 1];
    pos += 2;
    if (plen != len - pos || plen > JNET_NODE_PATH_MAX) {
        return 1;
    }
    if (!jnet_node_id_equal(&path[0], &node->self) ||
        jnet_node_id_equal(&origin, &node->self)) {
        return 1;
    }
    if (path_len == 1) {
        if (node->cfg.on_channel_message != NULL) {
            node->cfg.on_channel_message(node->cfg.ctx, &origin, channel,
                                         data + pos, plen);
        }
        if (track_id != 0) {
            node_queue_receipt(node, &origin, track_id);
        }
        return 1;
    }
    (void)node_path_send(node, path + 1, path_len - 1, &origin, track_id,
                         channel, data + pos, plen, 1);
    return 1;
}

jnet_status jnet_node_send_path_tracked(
    jnet_node *node, const jnet_node_id *path, size_t path_len,
    jnet_channel channel, const uint8_t *data, size_t len,
    uint64_t *message_id, jnet_node_delivery_cb cb, void *cb_ctx)
{
    uint64_t id;
    node_delivery *slot = NULL;
    jnet_status status;

    if (message_id != NULL) {
        *message_id = 0;
    }
    if (node == NULL || path == NULL || path_len == 0 ||
        path_len > JNET_NODE_MAX_PATH ||
        channel == JNET_CHANNEL_RAW ||
        channel == JNET_NODE_CHANNEL_COVER ||
        channel == JNET_NODE_CHANNEL_PATH ||
        channel == JNET_NODE_CHANNEL_RECEIPT ||
        channel == JNET_NODE_CHANNEL_STREAM ||
        len > JNET_NODE_PATH_MAX || (data == NULL && len != 0)) {
        return JNET_ERR_INVALID;
    }
    id = ++node->next_delivery_id;
    if (id == 0) {
        id = ++node->next_delivery_id;
    }
    if (cb != NULL) {
        size_t i;

        for (i = 0; i < NODE_MAX_DELIVERY; ++i) {
            if (!node->deliveries[i].used) {
                slot = &node->deliveries[i];
                break;
            }
        }
        if (slot == NULL) {
            return JNET_ERR_FULL;
        }
        slot->used = 1;
        slot->dst = path[path_len - 1];
        slot->id = id;
        slot->expires = node_now(node) + node_delivery_timeout(node);
        slot->cb = cb;
        slot->ctx = cb_ctx;
    }
    status = node_path_send(node, path, path_len, &node->self,
                            cb != NULL ? id : 0, channel, data, len, 0);
    if (status != JNET_OK && slot != NULL) {
        node_delivery_clear(slot);
    }
    if (message_id != NULL) {
        *message_id = id;
    }
    return status;
}

jnet_status jnet_node_send_path(jnet_node *node, const jnet_node_id *path,
                                size_t path_len, jnet_channel channel,
                                const uint8_t *data, size_t len)
{
    if (node == NULL || path == NULL || path_len == 0 ||
        path_len > JNET_NODE_MAX_PATH ||
        channel == JNET_CHANNEL_RAW ||
        channel == JNET_NODE_CHANNEL_COVER ||
        channel == JNET_NODE_CHANNEL_PATH ||
        channel == JNET_NODE_CHANNEL_RECEIPT ||
        channel == JNET_NODE_CHANNEL_STREAM ||
        len > JNET_NODE_PATH_MAX || (data == NULL && len != 0)) {
        return JNET_ERR_INVALID;
    }
    return node_path_send(node, path, path_len, &node->self, 0, channel, data,
                          len, 0);
}

void node_deliver_cb(void *ctx, const jnet_node_id *src,
                            const jnet_node_id *dst, const uint8_t *data,
                            size_t len)
{
    jnet_node *node = (jnet_node *)ctx;

    if (src != NULL && jnet_node_peer_blocked(node, src)) {
        return;
    }
    node_event_emit(node, JNET_NODE_EVENT_DELIVER, src, dst, 0, 0, len,
                    node_packet_class(data, len));
    if (node_channel_dispatch(node, src, data, len)) {
        return;
    }
    if (node_handle_app(node, src, dst, data, len, 0)) {
        return;
    }
    if (!node->cfg.disable_sessions && src != NULL && len >= NODE_FRAG_HEADER &&
        data[0] == NODE_FRAG_MAGIC0 && data[1] == NODE_FRAG_MAGIC1 &&
        data[2] == NODE_FRAG_MAGIC2 && data[3] == NODE_FRAG_MAGIC3) {
        node_handle_payload(node, src, data, len, node_now(node));
        return;
    }
    if (node->cfg.on_message != NULL) {
        node->cfg.on_message(node->cfg.ctx, src, dst, data, len);
    }
}
