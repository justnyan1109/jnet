#include "node_internal.h"

#include <string.h>

static void node_batch_input(jnet_node *node, const jnet_node_id *peer,
                             const uint8_t *data, size_t len)
{
    size_t pos = NODE_BATCH_HEADER;
    uint16_t count;
    uint16_t i;

    if (node == NULL || peer == NULL || data == NULL ||
        len < NODE_BATCH_HEADER || data[0] != NODE_BATCH_MAGIC0 ||
        data[1] != NODE_BATCH_MAGIC1 || data[2] != NODE_BATCH_MAGIC2 ||
        data[3] != NODE_BATCH_MAGIC3) {
        return;
    }
    count = node_u16(data + 4);
    if (count == 0 || count > NODE_BATCH_MAX) {
        return;
    }
    /* Validate the whole batch before dispatching any callback. */
    for (i = 0; i < count; ++i) {
        uint16_t channel;
        uint16_t item_len;

        if (pos > len || len - pos < 4u) {
            return;
        }
        channel = node_u16(data + pos);
        item_len = node_u16(data + pos + 2u);
        pos += 4u;
        if (channel == JNET_CHANNEL_RAW ||
            channel == JNET_NODE_CHANNEL_BATCH ||
            item_len > len - pos) {
            return;
        }
        pos += item_len;
    }
    if (pos != len) {
        return;
    }
    pos = NODE_BATCH_HEADER;
    for (i = 0; i < count; ++i) {
        uint16_t channel = node_u16(data + pos);
        uint16_t item_len = node_u16(data + pos + 2u);

        pos += 4u;
        (void)node_channel_payload(node, peer, channel, data + pos, item_len);
        pos += item_len;
    }
}

int node_channel_payload(jnet_node *node, const jnet_node_id *peer,
                                jnet_channel channel, const uint8_t *data,
                                size_t len)
{
    if (channel == JNET_NODE_CHANNEL_BATCH) {
        node_batch_input(node, peer, data, len);
        return 1;
    }
    if (channel == JNET_NODE_CHANNEL_COVER) {
        return 1;
    }
    if (channel == JNET_NODE_CHANNEL_PATH) {
        (void)node_path_input(node, peer, data, len);
        return 1;
    }
    if (channel == JNET_NODE_CHANNEL_RECEIPT) {
        (void)node_track_input(node, peer, data, len);
        return 1;
    }
    if (channel == JNET_NODE_CHANNEL_STREAM) {
        (void)node_stream_input(node, peer, data, len);
        return 1;
    }
    if (channel == JNET_NODE_CHANNEL_CANDIDATE) {
        node_nat_input(node, peer, data, len);
        return 1;
    }
    if (channel == JNET_NODE_CHANNEL_PING) {
        (void)jnet_node_send_channel(node, peer, JNET_NODE_CHANNEL_PONG, data,
                                     len);
        return 1;
    }
    if (channel == JNET_NODE_CHANNEL_PONG) {
        return 1;
    }
    if (node->cfg.on_channel_message != NULL && peer != NULL) {
        node->cfg.on_channel_message(node->cfg.ctx, peer, channel, data, len);
    }
    return 1;
}

int node_channel_dispatch(jnet_node *node, const jnet_node_id *peer,
                                 const uint8_t *data, size_t len)
{
    jnet_channel channel;

    if (len < NODE_CHANNEL_HEADER || data == NULL ||
        data[0] != NODE_CHANNEL_MAGIC0 ||
        data[1] != NODE_CHANNEL_MAGIC1 ||
        data[2] != NODE_CHANNEL_MAGIC2 ||
        data[3] != NODE_CHANNEL_MAGIC3) {
        return 0;
    }
    channel = (jnet_channel)(((uint16_t)data[4] << 8) | data[5]);
    return node_channel_payload(node, peer, channel,
                                data + NODE_CHANNEL_HEADER,
                                len - NODE_CHANNEL_HEADER);
}
