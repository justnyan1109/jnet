#include "jnet/dht_msg.h"

#include <string.h>

static void put_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static uint16_t get_u16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

jnet_status jnet_dht_msg_find_node(const jnet_node_id *origin,
                                   const jnet_node_id *target,
                                   uint8_t *out, size_t *out_len)
{
    if (origin == NULL || target == NULL || out == NULL || out_len == NULL) {
        return JNET_ERR_INVALID;
    }
    if (*out_len < 1 + 2 * JNET_NODE_ID_SIZE) {
        *out_len = 1 + 2 * JNET_NODE_ID_SIZE;
        return JNET_ERR_LIMIT;
    }
    out[0] = JNET_DHT_MSG_FIND_NODE;
    memcpy(out + 1, origin->bytes, JNET_NODE_ID_SIZE);
    memcpy(out + 1 + JNET_NODE_ID_SIZE, target->bytes, JNET_NODE_ID_SIZE);
    *out_len = 1 + 2 * JNET_NODE_ID_SIZE;
    return JNET_OK;
}

jnet_status jnet_dht_msg_nodes(const jnet_node_id *origin,
                               const jnet_node_id *target,
                               const jnet_node_id *ids, size_t count,
                               uint8_t *out, size_t *out_len)
{
    size_t needed;
    size_t i;

    if (origin == NULL || target == NULL || (ids == NULL && count != 0) ||
        out == NULL || out_len == NULL ||
        count > JNET_DHT_MSG_MAX_NODES) {
        return JNET_ERR_INVALID;
    }
    needed = 1 + 2 * JNET_NODE_ID_SIZE + 2 + count * JNET_NODE_ID_SIZE;
    if (*out_len < needed) {
        *out_len = needed;
        return JNET_ERR_LIMIT;
    }
    out[0] = JNET_DHT_MSG_NODES;
    memcpy(out + 1, origin->bytes, JNET_NODE_ID_SIZE);
    memcpy(out + 1 + JNET_NODE_ID_SIZE, target->bytes, JNET_NODE_ID_SIZE);
    put_u16(out + 1 + 2 * JNET_NODE_ID_SIZE, (uint16_t)count);
    for (i = 0; i < count; ++i) {
        memcpy(out + 3 + 2 * JNET_NODE_ID_SIZE + i * JNET_NODE_ID_SIZE,
               ids[i].bytes, JNET_NODE_ID_SIZE);
    }
    *out_len = needed;
    return JNET_OK;
}

jnet_status jnet_dht_msg_parse(const uint8_t *data, size_t len,
                               uint8_t *type, jnet_node_id *origin,
                               jnet_node_id *target,
                               jnet_node_id *ids, size_t *count)
{
    uint16_t n;
    size_t i;

    if (data == NULL || type == NULL || origin == NULL || target == NULL ||
        ids == NULL || count == NULL || len < 1 + 2 * JNET_NODE_ID_SIZE) {
        return JNET_ERR_PROTOCOL;
    }
    *type = data[0];
    memcpy(origin->bytes, data + 1, JNET_NODE_ID_SIZE);
    memcpy(target->bytes, data + 1 + JNET_NODE_ID_SIZE, JNET_NODE_ID_SIZE);
    if (*type == JNET_DHT_MSG_FIND_NODE) {
        if (len != 1 + 2 * JNET_NODE_ID_SIZE) {
            return JNET_ERR_PROTOCOL;
        }
        *count = 0;
        return JNET_OK;
    }
    if (*type != JNET_DHT_MSG_NODES || len < 3 + 2 * JNET_NODE_ID_SIZE) {
        return JNET_ERR_PROTOCOL;
    }
    n = get_u16(data + 1 + 2 * JNET_NODE_ID_SIZE);
    if (n > JNET_DHT_MSG_MAX_NODES ||
        len != 3 + 2 * JNET_NODE_ID_SIZE + (size_t)n * JNET_NODE_ID_SIZE) {
        return JNET_ERR_PROTOCOL;
    }
    for (i = 0; i < n; ++i) {
        memcpy(ids[i].bytes,
               data + 3 + 2 * JNET_NODE_ID_SIZE + i * JNET_NODE_ID_SIZE,
               JNET_NODE_ID_SIZE);
    }
    *count = n;
    return JNET_OK;
}
